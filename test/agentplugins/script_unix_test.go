// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

// The hook script is POSIX sh; the plugins run it on Linux and macOS.

package agentplugins

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/install"
)

// fakeScrim writes a `scrim` into a new directory that records its
// arguments and standard input, and answers `hooks run --help` with or
// without --plugin. It returns the directory, for PATH.
func fakeScrim(t *testing.T, withPlugin bool) (dir, argsFile string) {
	t.Helper()
	dir = t.TempDir()
	argsFile = filepath.Join(dir, "args")
	help := "      --plugin   run as the hook of the agent plugin"
	if !withPlugin {
		help = "      --fail-closed   deny"
	}
	script := "#!/bin/sh\n" +
		"for a in \"$@\"; do [ \"$a\" = --help ] && { echo '" + help + "'; exit 0; }; done\n" +
		"printf '%s\\n' \"$@\" > '" + argsFile + "'\n" +
		"cat > '" + argsFile + ".stdin'\n"
	if err := os.WriteFile(filepath.Join(dir, "scrim"), []byte(script), 0o755); err != nil { // #nosec G306 -- an executable for the test
		t.Fatal(err)
	}
	return dir, argsFile
}

// runScript runs a plugin's hook script as its agent would: sh, the
// script, the agent and the event, hook JSON on standard input.
func runScript(t *testing.T, path, agent, event, stdin string) (stdout string) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := map[string]string{install.AgentClaude: claudePlugin, install.AgentCodex: codexPlugin, install.AgentGemini: geminiExt}[agent]
	cmd := exec.Command(sh, filepath.Join(root, dir, "scripts", "scrim-hook"), agent, event) // #nosec G204 -- the plugin's own script
	cmd.Env = []string{"PATH=" + path, "HOME=" + t.TempDir()}
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %s: %v: %s", agent, event, err, errb.String())
	}
	return out.String()
}

// basePath keeps the tools the script uses (cat, grep, printf) and drops
// any real scrim.
func basePath(t *testing.T) string {
	t.Helper()
	var keep []string
	for _, d := range []string{"/usr/bin", "/bin"} {
		if _, err := os.Stat(filepath.Join(d, "scrim")); err == nil {
			t.Skipf("%s holds a scrim binary", d)
		}
		keep = append(keep, d)
	}
	return strings.Join(keep, ":")
}

// TestScriptRunsScrimHooksRunPlugin: the script hands each hook event to
// `scrim hooks run --agent A --event E --plugin` with the hook input
// unchanged, and the real command tree accepts that command line.
func TestScriptRunsScrimHooksRunPlugin(t *testing.T) {
	dir, argsFile := fakeScrim(t, true)
	path := dir + ":" + basePath(t)
	for _, p := range plugins {
		for _, ev := range install.EventsFor(p.agent) {
			input := `{"hook_event_name":"` + ev + `","tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":{"stdout":"synthetic"},"prompt":"synthetic"}`
			if out := runScript(t, path, p.agent, ev, input); out != "" {
				t.Errorf("%s %s: script printed %q", p.agent, ev, out)
			}
			b, err := os.ReadFile(argsFile)
			if err != nil {
				t.Fatal(err)
			}
			args := strings.Fields(string(b))
			want := []string{"hooks", "run", "--agent", p.agent, "--event", ev, "--plugin"}
			if strings.Join(args, " ") != strings.Join(want, " ") {
				t.Errorf("%s %s: scrim %v, want %v", p.agent, ev, args, want)
			}
			if in, _ := os.ReadFile(argsFile + ".stdin"); string(in) != input {
				t.Errorf("%s %s: hook input changed on the way: %q", p.agent, ev, in)
			}
			// The command line is one scrim knows: scrim is down here, so
			// it answers in the agent's protocol and exits 0.
			if res := runScrim(t, nil, input, args...); res.code != 0 {
				t.Errorf("%s %s: scrim %v: exit %d: %s", p.agent, ev, args, res.code, res.stderr)
			}
		}
	}
}

// TestScriptWithoutScrim: with no scrim on PATH the agent is never blocked:
// every hook exits 0, the tool hooks print nothing, and SessionStart says
// why in a systemMessage.
func TestScriptWithoutScrim(t *testing.T) {
	path := basePath(t)
	for _, p := range plugins {
		for _, ev := range install.EventsFor(p.agent) {
			if out := runScript(t, path, p.agent, ev, `{}`); out != "" {
				t.Errorf("%s %s without scrim printed %q", p.agent, ev, out)
			}
		}
		out := runScript(t, path, p.agent, "SessionStart", `{"hook_event_name":"SessionStart","source":"startup"}`)
		var msg struct {
			SystemMessage string `json:"systemMessage"`
		}
		if err := json.Unmarshal([]byte(out), &msg); err != nil || !strings.Contains(msg.SystemMessage, "not on PATH") {
			t.Errorf("%s SessionStart without scrim: %q (%v)", p.agent, out, err)
		}
	}
}

// TestScriptSessionStart: SessionStart is quiet with a scrim that knows
// --plugin and names one that does not.
func TestScriptSessionStart(t *testing.T) {
	dir, _ := fakeScrim(t, true)
	if out := runScript(t, dir+":"+basePath(t), install.AgentClaude, "SessionStart", `{}`); out != "" {
		t.Errorf("SessionStart with a current scrim printed %q", out)
	}
	old, _ := fakeScrim(t, false)
	out := runScript(t, old+":"+basePath(t), install.AgentClaude, "SessionStart", `{}`)
	var msg struct {
		SystemMessage string `json:"systemMessage"`
	}
	if err := json.Unmarshal([]byte(out), &msg); err != nil || !strings.Contains(msg.SystemMessage, "older than this plugin") {
		t.Errorf("SessionStart with an old scrim: %q (%v)", out, err)
	}
}
