// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package fsview

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func requireUserns(t *testing.T) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if a := Probe(context.Background(), exe); !a.Namespace {
		if os.Getenv("SCRIM_TEST_REQUIRE_USERNS") == "1" {
			t.Fatalf("user namespaces required: %s", a.Reason)
		}
		t.Skipf("no unprivileged user namespace here: %s", a.Reason)
	}
}

// vanishPlan builds and prepares a namespace view of a home holding a key
// and three dotenv files, each in a directory of its own.
func vanishPlan(t *testing.T) (dir string, p *Plan) {
	t.Helper()
	dir, sess := t.TempDir(), t.TempDir()
	write(t, filepath.Join(dir, ".ssh/id_ed25519"), "key")
	for _, d := range []string{"keep", "gone", "later"} {
		write(t, filepath.Join(dir, d, ".env"), "TOKEN=real")
	}
	p, err := Build(Input{Mode: ModeNamespace, Available: yes, Home: dir, PasswdHome: dir, SessionDir: sess, Hide: DefaultHide})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Prepare(); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{".ssh/id_ed25519", "keep/.env", "gone/.env", "later/.env"} {
		if !slices.ContainsFunc(p.Entries, func(e Entry) bool { return e.Target == filepath.Join(dir, rel) }) {
			t.Fatalf("%s is not in the plan: %v", rel, p.Entries)
		}
	}
	return dir, p
}

// readCheck is a shell line printing, for each path, whether the session
// reads it.
func readCheck(paths ...string) string {
	var b strings.Builder
	for _, p := range paths {
		b.WriteString("if cat '" + p + "' >/dev/null 2>&1; then echo READ; else echo HIDDEN; fi; ")
	}
	return b.String()
}

// TestViewSkipsVanishedEntry: a covered file whose directory is removed
// between planning the view and mounting it is skipped and reported, the
// session starts, and the files that still exist stay hidden. The keeper
// skips a target that has gone too, and the session goes on.
func TestViewSkipsVanishedEntry(t *testing.T) {
	requireUserns(t)
	dir, p := vanishPlan(t)
	if err := os.RemoveAll(filepath.Join(dir, "gone")); err != nil {
		t.Fatal(err)
	}
	keep, key, later := filepath.Join(dir, "keep/.env"), filepath.Join(dir, ".ssh/id_ed25519"), filepath.Join(dir, "later/.env")
	exe, _ := os.Executable()
	cmd := exec.Command("/bin/sh", "-c", "read x; "+readCheck(keep, key))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	l, err := Wrap(cmd, exe, p, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := l.Started(); err != nil {
		_ = cmd.Wait()
		t.Fatalf("the session did not start: %v\n%s", err, errb.String())
	}
	if got, want := l.Skipped(), []string{filepath.Join(dir, "gone/.env")}; !slices.Equal(got, want) {
		t.Errorf("skipped = %v, want %v", got, want)
	}
	if got := l.Skipped(); got != nil {
		t.Errorf("Skipped did not forget what it returned: %v", got)
	}

	// While the session runs, another covered file's directory goes away:
	// re-covering it is not an error.
	if err := os.RemoveAll(filepath.Join(dir, "later")); err != nil {
		t.Fatal(err)
	}
	var es []Entry
	for _, e := range p.Entries {
		if e.Target == later || e.Target == keep {
			es = append(es, e)
		}
	}
	if err := l.Ensure(es); err != nil {
		t.Fatalf("ensure over a vanished target: %v", err)
	}
	if got := l.Skipped(); !slices.Equal(got, []string{later}) {
		t.Errorf("keeper skipped = %v, want [%s]", got, later)
	}

	_, _ = stdin.Write([]byte("go\n"))
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("agent: %v\n%s", err, errb.String())
	}
	if got := strings.Fields(out.String()); !slices.Equal(got, []string{"HIDDEN", "HIDDEN"}) {
		t.Errorf("keep/.env and the key in the session: %v, want both hidden", got)
	}
}

// TestViewMountErrorStillFailsClosed: a mount that fails for a target that
// still exists (here a directory where the planned file was) refuses the
// start; only a target that is gone is skipped.
func TestViewMountErrorStillFailsClosed(t *testing.T) {
	requireUserns(t)
	dir, p := vanishPlan(t)
	gone := filepath.Join(dir, "gone/.env")
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(gone, 0o700); err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	cmd := exec.Command("/bin/true")
	l, err := Wrap(cmd, exe, p, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	err = l.Started()
	_ = cmd.Wait()
	if err == nil || !strings.Contains(err.Error(), gone) {
		t.Fatalf("want the start refused over %s, got %v", gone, err)
	}
	if got := l.Skipped(); got != nil {
		t.Errorf("skipped %v, want nothing", got)
	}
}
