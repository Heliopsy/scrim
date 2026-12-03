// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package execbroker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/policy"
)

// The test binary stands in for an interpreter: started with a script as
// its first argument and SCRIM_EXEC_HELPER=1 in its fixed environment, it
// runs the helper actions that follow, so a script that reached it shows
// up in "argv".

type scriptRig struct {
	*rig
	dir  string // a directory only the test's user can write
	self string // the test binary, the stand-in interpreter
}

func newScriptRig(t *testing.T, rules []policy.RuleSpec) *scriptRig {
	t.Helper()
	r := &scriptRig{rig: newRig(t, rules)}
	var err error
	if r.self, err = os.Executable(); err != nil {
		t.Fatal(err)
	}
	if r.self, err = filepath.EvalSymlinks(r.self); err != nil {
		t.Fatal(err)
	}
	if r.dir, err = filepath.EvalSymlinks(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := trustedPath(r.self); err != nil {
		t.Skipf("the test binary is not in a trusted path: %v", err)
	}
	// "interp" in exec.path, for #!/usr/bin/env interp.
	if err := os.Symlink(r.self, filepath.Join(r.dir, "interp")); err != nil {
		t.Fatal(err)
	}
	r.cfg.Path = r.dir + ":/usr/bin:/bin"
	return r
}

// script writes an executable file and returns its path.
func (r *scriptRig) script(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(r.dir, name)
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil { //nolint:gosec // an executable test script
		t.Fatal(err)
	}
	return p
}

// entry allow-lists path as "send-mail", run by interpreter.
func (r *scriptRig) entry(path, interpreter string) {
	r.cfg.Commands["send-mail"] = &Command{Name: "send-mail", Path: path, Interpreter: interpreter, Secrets: []string{"bao://kv/agents/github*"},
		Inject: []Location{InEnv}, EnvNames: []string{"TOKEN"}, Env: map[string]string{"SCRIM_EXEC_HELPER": "1"}}
}

func (r *scriptRig) run(t *testing.T, name string) (Result, error) {
	t.Helper()
	res, err := r.b.Run(context.Background(), agent(), Request{
		Command: []string{name, "argv", "hash=TOKEN:" + sum(r.val)}, Env: map[string]string{"TOKEN": formGH},
	})
	r.leakCheck(t, res, err)
	return res, err
}

func TestScriptRunsWithItsInterpreter(t *testing.T) {
	cases := []struct {
		name, shebang, interpreter, argv string
	}{
		{"absolute", "#!SELF\n", "SELF", "argv execbroker.test mail.py argv hash=TOKEN:HASH"},
		{"absolute with argument", "#!SELF   -u  \n", "SELF", "argv execbroker.test -u mail.py argv hash=TOKEN:HASH"},
		{"env", "#!/usr/bin/env interp\n", "SELF", "argv interp mail.py argv hash=TOKEN:HASH"},
		{"entry names the link", "#! /usr/bin/env interp\n", "DIR/interp", "argv interp mail.py argv hash=TOKEN:HASH"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newScriptRig(t, nil)
			repl := strings.NewReplacer("SELF", r.self, "DIR", r.dir)
			r.entry(r.script(t, "mail.py", repl.Replace(tc.shebang)+"print('the interpreter skips this')\n"), repl.Replace(tc.interpreter))
			res, err := r.run(t, "send-mail")
			if err != nil {
				t.Fatal(err)
			}
			want := strings.ReplaceAll(tc.argv, "HASH", sum(r.val)) + "\nmatch TOKEN\n"
			if filepath.Base(r.self) != "execbroker.test" {
				want = strings.ReplaceAll(want, "execbroker.test", filepath.Base(r.self))
			}
			if res.Stdout != want || res.ExitCode != 0 {
				t.Fatalf("result = %+v, want stdout %q", res, want)
			}
			if e := r.audit.last(); !strings.Contains(e.Detail, "script run by ") {
				t.Fatalf("audit = %+v", e)
			}
		})
	}
}

// TestScriptRefusals: each script would run if the kernel were handed it
// (or fail in some other way); the broker refuses it before anything runs.
func TestScriptRefusals(t *testing.T) {
	cases := []struct {
		name        string
		body        string // SELF, DIR replaced
		interpreter string // "" leaves the entry without one; "-" makes no entry
		setup       func(t *testing.T, r *scriptRig, path string)
		code        agenttools.Code
		msg         string
		transform   bool
	}{
		{name: "entry without interpreter", body: "#!SELF\n", code: agenttools.CodeDenied, msg: "set exec.commands.send-mail.interpreter"},
		{name: "other interpreter than the entry's", body: "#!SELF\n", interpreter: "DIR/other",
			setup: func(t *testing.T, r *scriptRig, _ string) { r.script(t, "other", "not an interpreter\n") },
			code:  agenttools.CodeDenied, msg: "interpreter allows"},
		{name: "env finds another interpreter", body: "#!/usr/bin/env interp\n", interpreter: "DIR/other",
			setup: func(t *testing.T, r *scriptRig, _ string) { r.script(t, "other", "not an interpreter\n") },
			code:  agenttools.CodeDenied, msg: "interpreter allows"},
		{name: "shell", body: "#!/bin/sh\n", interpreter: "/bin/sh", code: agenttools.CodeDenied, msg: "never run by the exec broker", transform: true},
		{name: "env shell", body: "#!/usr/bin/env sh\n", interpreter: "/bin/sh", code: agenttools.CodeDenied, msg: "never run by the exec broker", transform: true},
		{name: "env -S", body: "#!/usr/bin/env -S interp -u\n", interpreter: "SELF", code: agenttools.CodeDenied, msg: "env with options"},
		{name: "env -i", body: "#!/usr/bin/env -i interp\n", interpreter: "SELF", code: agenttools.CodeDenied, msg: "env with options"},
		{name: "env assignment", body: "#!/usr/bin/env PYTHONPATH=/tmp interp\n", interpreter: "SELF", code: agenttools.CodeDenied, msg: "env with options"},
		{name: "env path", body: "#!/usr/bin/env SELF\n", interpreter: "SELF", code: agenttools.CodeDenied, msg: "env with options"},
		{name: "env not found", body: "#!/usr/bin/env no-such-interp\n", interpreter: "SELF", code: agenttools.CodeNotFound, msg: "not in exec.path"},
		{name: "relative interpreter", body: "#!interp\n", interpreter: "SELF", code: agenttools.CodeDenied, msg: "not an absolute, clean path"},
		{name: "dot interpreter", body: "#!./interp\n", interpreter: "SELF", code: agenttools.CodeDenied, msg: "not an absolute, clean path"},
		{name: "unclean interpreter", body: "#!DIR/../interp\n", interpreter: "SELF", code: agenttools.CodeDenied, msg: "not an absolute, clean path"},
		{name: "empty", body: "#!\n", interpreter: "SELF", code: agenttools.CodeDenied, msg: "names no interpreter"},
		{name: "missing interpreter", body: "#!DIR/gone\n", interpreter: "DIR/gone", code: agenttools.CodeNotFound, msg: "does not exist"},
		{name: "interpreter is a script", body: "#!DIR/inner\n", interpreter: "DIR/inner",
			setup: func(t *testing.T, r *scriptRig, _ string) { r.script(t, "inner", "#!"+r.self+"\n") },
			code:  agenttools.CodeDenied, msg: "itself a script"},
		{name: "line too long", body: "#!SELF " + strings.Repeat("x", 300) + "\n", interpreter: "SELF", code: agenttools.CodeDenied, msg: "longer than"},
		{name: "script writable by others", body: "#!SELF\n", interpreter: "SELF",
			setup: func(t *testing.T, _ *scriptRig, path string) {
				if err := os.Chmod(path, 0o777); err != nil { //nolint:gosec // the point of the test
					t.Fatal(err)
				}
			},
			code: agenttools.CodeDenied, msg: "writable by other users"},
		{name: "directory writable by others", body: "#!SELF\n", interpreter: "SELF",
			setup: func(t *testing.T, r *scriptRig, _ string) {
				if err := os.Chmod(r.dir, 0o777); err != nil { //nolint:gosec // the point of the test
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(r.dir, 0o700) })
			},
			code: agenttools.CodeDenied, msg: "writable by other users"},
		{name: "not a script but interpreter set", body: "\x7fELF", interpreter: "SELF", code: agenttools.CodeDenied, msg: "is not a script"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newScriptRig(t, nil)
			repl := strings.NewReplacer("SELF", r.self, "DIR", r.dir)
			path := r.script(t, "mail.py", repl.Replace(tc.body))
			r.entry(path, repl.Replace(tc.interpreter))
			if tc.setup != nil {
				tc.setup(t, r, path)
			}
			res, err := r.run(t, "send-mail")
			if agenttools.CodeOf(err) != tc.code || !strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("res = %+v, err = %v; want %s %q", res, err, tc.code, tc.msg)
			}
			want := "refused script: send-mail"
			if tc.transform {
				want = "blocked transform: send-mail"
			}
			if e := r.audit.last(); !strings.HasPrefix(e.Detail, want) {
				t.Fatalf("audit = %+v", e)
			}
		})
	}
}

// TestScriptOnExecPath: a script that is not allow-listed and is found in
// exec.path is its interpreter as far as the refusals go, so a rule that
// allows every exec does not run python or sh through a script.
func TestScriptOnExecPath(t *testing.T) {
	for _, tc := range []struct{ name, body, msg string }{
		{"python", "#!/usr/bin/python3\n", "interpreter"},
		{"env python", "#!/usr/bin/env python3\n", "interpreter"},
		{"sh", "#!/bin/sh\n", "shell"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newScriptRig(t, []policy.RuleSpec{{Name: "anything", Decision: "allow", When: `op == "exec"`}})
			if _, err := os.Stat("/usr/bin/python3"); err != nil && strings.Contains(tc.body, "python") {
				t.Skip("no /usr/bin/python3")
			}
			r.script(t, "tool", tc.body)
			res, err := r.run(t, "tool")
			if agenttools.CodeOf(err) != agenttools.CodeDenied || !strings.Contains(err.Error(), "never run by the exec broker") ||
				!strings.Contains(err.Error(), tc.msg) {
				t.Fatalf("res = %+v, err = %v", res, err)
			}
			if e := r.audit.last(); !strings.HasPrefix(e.Detail, "blocked transform: tool ("+tc.msg+" via #!)") {
				t.Fatalf("audit = %+v", e)
			}
		})
	}
	// A script whose interpreter is no transform runs, through that
	// interpreter.
	r := newScriptRig(t, []policy.RuleSpec{{Name: "anything", Decision: "allow", When: `op == "exec"`}})
	r.script(t, "tool", "#!/usr/bin/env interp\n")
	res, err := r.b.Run(context.Background(), agent(), Request{Command: []string{"tool", "argv"},
		Env: map[string]string{"TOKEN": formGH, "SCRIM_EXEC_HELPER": "1"}})
	r.leakCheck(t, res, err)
	if err != nil || res.Stdout != "argv interp tool argv\n" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if e := r.audit.last(); !strings.Contains(e.Detail, "script run by "+filepath.Join(r.dir, "interp")) {
		t.Fatalf("audit = %+v", e)
	}
}

func TestTrustedPath(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, nil, 0o755); err != nil { //nolint:gosec // test
		t.Fatal(err)
	}
	if err := trustedPath(f); err != nil {
		t.Skipf("the temporary directory is not trusted here: %v", err)
	}
	if err := os.Chmod(f, 0o757); err != nil { //nolint:gosec // the point of the test
		t.Fatal(err)
	}
	if err := trustedPath(f); err == nil {
		t.Error("a file writable by others was trusted")
	}
}

func TestConfigInterpreterAndReadOnlyDirs(t *testing.T) {
	ok := map[string]any{"path": "/opt/mail/mail.py", "secrets": "smtp", "interpreter": "/usr/bin/python3"}
	c, err := commandOf(instance("send-mail", ok))
	if err != nil || c.Interpreter != "/usr/bin/python3" {
		t.Fatalf("c = %+v, err = %v", c, err)
	}
	for _, f := range []map[string]any{
		{"path": "/opt/mail/mail.py", "secrets": "smtp", "interpreter": "python3"},
		{"path": "/opt/mail/mail.py", "secrets": "smtp", "interpreter": "/bin/sh"},
		{"path": "/opt/mail/mail.py", "secrets": "smtp", "interpreter": "/usr/bin/env"},
		{"path": "/opt/mail/mail.py", "secrets": "smtp", "interpreter": "/usr/bin/base64"},
		{"path": "/opt/mail/mail.py", "secrets": "smtp", "read-only-dirs": "relative"},
		{"path": "/opt/mail/mail.py", "secrets": "smtp", "read-only-dirs": "/home/*/mail"},
		{"path": "/opt/mail/mail.py", "secrets": "smtp", "read-only-dirs": "/home/a/../b"},
	} {
		if _, err := commandOf(instance("send-mail", f)); err == nil {
			t.Errorf("%v accepted", f)
		}
	}
	c, err = commandOf(instance("send-mail", map[string]any{"path": "/opt/mail/mail.py", "secrets": "smtp",
		"read-only-dirs": []any{"/srv/mail/templates", "/home/alice/outbox"}}))
	if readOnlyDirsSupported {
		if err != nil || len(c.ReadOnlyDirs) != 2 {
			t.Fatalf("c = %+v, err = %v", c, err)
		}
	} else if err == nil || !strings.Contains(err.Error(), "mount namespace") {
		t.Fatalf("read-only-dirs accepted on a platform without mount namespaces: %v", err)
	}
}
