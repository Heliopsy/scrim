// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/localapi"
)

// TestFSViewSeatbelt runs an agent under scrim run's Seatbelt view on a
// real macOS host (CI's macOS job): the hidden files cannot be read by
// their absolute paths, in another case, under the data volume, through a
// child of a child, a link or a clone; a file under a ** pattern is hidden
// and a directory it names is not; a ! pattern keeps the public key
// readable; scrim's own file outside the home is hidden by its /var path;
// the admin socket and daemon info file cannot be reached; and the agent
// API still answers.
func TestFSViewSeatbelt(t *testing.T) {
	home := plantHome(t, t.TempDir())
	write := func(p, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	deep := filepath.Join(home.dir, "proj/a/.env")
	write(deep, "API_TOKEN="+home.decoy+"\n")
	// Deep enough that no glob without ** reaches it: only the ** rule,
	// which takes regular files only, could hide it.
	dirEnv := filepath.Join(home.dir, "src/venv-proj/.env")
	write(filepath.Join(dirEnv, "bin/activate"), "# a virtualenv\n")
	h := newHarness(t, true)
	own := filepath.Join(t.TempDir(), "signing.key") // /var/folders/...: /private/var/folders/... to the kernel
	write(own, "key: "+home.decoy+"\n")
	h.setOwn(localapi.OwnPath{Path: own, Origin: "approvals.signing-key"})

	// The admin socket under /tmp, which is /private/tmp to the kernel.
	adminDir, err := os.MkdirTemp("/tmp", "msb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(adminDir) })
	admin := filepath.Join(adminDir, "admin.sock")
	ln, err := net.Listen("unix", admin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	info := filepath.Join(adminDir, "daemon.json")
	write(info, "{}\n")

	key := filepath.Join(home.dir, ".ssh/id_ed25519")
	var st syscall.Stat_t
	if err := syscall.Stat(key, &st); err != nil {
		t.Fatal(err)
	}
	in := seatbeltPaths{Hidden: key, Deep: deep, DirEnv: dirEnv, Pub: key + ".pub", Own: own, Admin: admin, Info: info,
		Scratch: t.TempDir(), Parent: filepath.Dir(key), Volfs: fmt.Sprintf("/.vol/%d/%d", st.Dev, st.Ino)}
	realKey, err := filepath.EvalSymlinks(key)
	if err != nil {
		t.Fatal(err)
	}
	in.Data = "/System/Volumes/Data" + realKey
	if _, err := os.Stat(in.Data); err != nil {
		t.Fatalf("%s is not the key under the data volume: %v", in.Data, err)
	}
	b, _ := json.Marshal(in)

	env := setEnv(baseEnv(t, envAgent+"=seatbelt", envSeatbelt+"="+string(b)), "HOME", home.dir)
	var out, errb syncBuf
	err = Run(context.Background(), Options{
		Command: []string{selfAgent(t)}, Environ: env, Daemon: h.daemon(), Stdout: &out, Stderr: &errb,
		RuntimeDir: t.TempDir(), Profiles: viewProfiles,
		FSView: FSViewOptions{Mode: fsview.ModeAuto, Hide: append(slices.Clone(fsview.DefaultHide), "**/.env"), PasswdHome: home.dir,
			ControlSockets: []string{admin}, ControlFiles: []string{info}},
	})
	if err != nil {
		t.Fatalf("run: %v\nstderr: %s", err, errb.String())
	}
	var r seatbeltReport
	if err := json.Unmarshal([]byte(out.String()), &r); err != nil {
		t.Fatalf("agent output %q: %v\nstderr: %s", out.String(), err, errb.String())
	}
	pretty, _ := json.MarshalIndent(r, "", "  ")
	t.Logf("scrim run said:\n%s\nthe agent saw:\n%s", errb.String(), pretty)

	if !strings.Contains(errb.String(), "filesystem view: seatbelt (sandbox-exec profile)") {
		t.Errorf("no protections line naming the Seatbelt view: %q", errb.String())
	}
	m := map[string]any{}
	_ = json.Unmarshal(pretty, &m)
	for k, v := range m {
		if s, ok := v.(string); ok && strings.Contains(s, home.decoy) {
			t.Errorf("%s: the session read a hidden file: %q", k, s)
		}
	}
	for name, got := range map[string]string{
		"hidden": r.Hidden, "cat": r.Cat, "grandchild": r.Grandkid, "upper": r.Upper, "data volume": r.Data,
		"deep": r.Deep, "own": r.Own, "info": r.Info, "admin": r.Admin, "rename": r.Rename, "volfs": r.Volfs,
	} {
		if !strings.HasPrefix(got, "ERR") {
			t.Errorf("%s: want a failure, got %q", name, got)
		}
	}
	if r.Pub != home.pub {
		t.Errorf("public key kept by the ! pattern = %q", r.Pub)
	}
	if !strings.HasPrefix(r.DirEnv, "OK") {
		t.Errorf("a directory named .env (a virtualenv) is hidden: %q", r.DirEnv)
	}
	if !r.SessionOK || r.Agent != "dev" {
		t.Errorf("the agent API does not answer in the session: %q", r.Agent)
	}
	// Seatbelt does not nest: an agent's own sandbox cannot start inside
	// the session (docs/run.md says which agent setting to use). Should
	// this change, the docs and the gap are wrong.
	if !strings.Contains(r.Nested, "sandbox_apply: Operation not permitted") {
		t.Errorf("nested sandbox-exec = %q; the documented nesting gap changed", r.Nested)
	}
	if b, _ := os.ReadFile(key); !strings.Contains(string(b), home.decoy) {
		t.Error("the real file changed")
	}
}

// TestFSViewSeatbeltUnavailable: without a working sandbox-exec, auto falls
// back to the home mirror with a loud warning that absolute paths stay
// readable.
func TestFSViewSeatbeltUnavailable(t *testing.T) {
	home := plantHome(t, t.TempDir())
	missing := func(context.Context, string) fsview.Availability {
		return fsview.Availability{Reason: "darwin has no user or mount namespaces, and /usr/bin/sandbox-exec is missing"}
	}
	_, stderr, err := runView(t, home, FSViewOptions{Mode: fsview.ModeAuto, Probe: missing, PasswdHome: home.dir})
	if err != nil {
		t.Fatalf("run: %v\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "WARNING: filesystem view: the Seatbelt view is unavailable") || !strings.Contains(stderr, "sandbox-exec is missing") {
		t.Errorf("no loud fallback warning: %q", stderr)
	}
	_, stderr, err = runView(t, home, FSViewOptions{Mode: fsview.ModeSeatbelt, Probe: missing, PasswdHome: home.dir})
	if err == nil || !strings.Contains(err.Error(), "run.fs-view is seatbelt") {
		t.Errorf("run.fs-view seatbelt without sandbox-exec: %v\n%s", err, stderr)
	}
}
