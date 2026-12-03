// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package execbroker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/heliopsy/scrim/internal/fsview"
)

func init() {
	// readproc=PID: what this process can read of another's /proc entry:
	// "environ <r>, cmdline <r>, fd <r>, mem <r>" with r read or denied.
	extraActions["readproc"] = func(pid string) {
		var out []string
		for _, f := range []string{"environ", "cmdline", "fd", "mem"} {
			p := "/proc/" + pid + "/" + f
			var err error
			switch f {
			case "fd":
				_, err = os.ReadDir(p)
			case "mem":
				var fh *os.File
				if fh, err = os.Open(p); err == nil { //nolint:gosec // test helper
					_ = fh.Close()
				}
			default:
				_, err = os.ReadFile(p) //nolint:gosec // test helper
			}
			r := "read"
			if err != nil {
				r = "denied"
			}
			out = append(out, f+" "+r)
		}
		fmt.Println(strings.Join(out, ", "))
	}
	// write=PATH: "write ok" or "write refused: <errno>".
	extraActions["write"] = func(p string) {
		report("write", os.WriteFile(p, []byte("x"), 0o600))
	}
	// read=PATH: "read <content>".
	extraActions["read"] = func(p string) {
		b, err := os.ReadFile(p) //nolint:gosec // test helper
		if err != nil {
			report("read", err)
			return
		}
		fmt.Println("read", string(b))
	}
	// remount=PATH: try to make PATH writable again, in this namespace and
	// then as root of a user and mount namespace of the command's own.
	extraActions["remount"] = func(p string) {
		report("remount", unix.Mount("", p, "", unix.MS_REMOUNT|unix.MS_BIND, ""))
		self, err := os.Executable()
		if err != nil {
			report("nested remount", err)
			return
		}
		cmd := exec.Command(self, "remount-here="+p) // #nosec G204 -- the test binary
		cmd.Env = []string{"SCRIM_EXEC_HELPER=1"}
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
			GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}}
		if err := cmd.Run(); err != nil {
			report("nested remount", err)
		}
	}
	extraActions["remount-here"] = func(p string) {
		err := unix.Mount("", p, "", unix.MS_REMOUNT|unix.MS_BIND, "")
		if err == nil {
			err = os.WriteFile(filepath.Join(p, "nested"), []byte("x"), 0o600)
		}
		report("nested remount", err)
	}
}

func report(what string, err error) {
	var errno syscall.Errno
	switch {
	case err == nil:
		fmt.Println(what, "ok")
	case errors.As(err, &errno):
		fmt.Println(what, "refused:", unix.ErrnoName(errno))
	default:
		fmt.Println(what, "refused:", err)
	}
}

// needNamespace skips where scrim's user cannot create a user and mount
// namespace, unless SCRIM_TEST_REQUIRE_USERNS=1.
func needNamespace(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if a := fsview.Probe(context.Background(), self); !a.Namespace {
		if os.Getenv("SCRIM_TEST_REQUIRE_USERNS") == "1" {
			t.Fatalf("no user namespace: %s", a.Reason)
		}
		t.Skipf("no user namespace: %s", a.Reason)
	}
}

// TestReadOnlyDirs: the command reads a read-only directory but cannot
// write in it, by a path relative to its working directory or an absolute
// one, cannot remount it writable, here or in a namespace of its own, and
// the rest of the file system is unchanged. Without read-only-dirs the
// same writes succeed.
func TestReadOnlyDirs(t *testing.T) {
	needNamespace(t)
	r := newRig(t, nil)
	ro, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ro, "template"), []byte("hello"), 0o644); err != nil { //nolint:gosec // test
		t.Fatal(err)
	}
	other := t.TempDir()
	h := r.cfg.Commands["helper"]
	h.Dirs = []string{ro}
	req := func() Request {
		return Request{Command: []string{"helper", "read=template", "write=new", "write=" + filepath.Join(ro, "abs"),
			"write=" + filepath.Join(other, "elsewhere"), "remount=" + ro, "hash=TOKEN:" + sum(r.val)},
			Env: map[string]string{"TOKEN": formGH}, Dir: ro}
	}

	// Control: without read-only-dirs the command writes there.
	res, err := r.b.Run(context.Background(), agent(), req())
	r.leakCheck(t, res, err)
	if err != nil || !strings.Contains(res.Stdout, "write ok\nwrite ok\nwrite ok\n") {
		t.Fatalf("control: res = %+v, err = %v", res, err)
	}
	for _, f := range []string{"new", "abs", "nested"} {
		_ = os.Remove(filepath.Join(ro, f))
	}

	h.ReadOnlyDirs = []string{ro}
	res, err = r.b.Run(context.Background(), agent(), req())
	r.leakCheck(t, res, err)
	if err != nil {
		t.Fatal(err)
	}
	want := "read hello\nwrite refused: EROFS\nwrite refused: EROFS\nwrite ok\nremount refused: EPERM\nnested remount refused: EPERM\nmatch TOKEN\n"
	if res.Stdout != want {
		t.Fatalf("stdout = %q, want %q", res.Stdout, want)
	}
	for _, f := range []string{"new", "abs", "nested"} {
		if _, err := os.Stat(filepath.Join(ro, f)); err == nil {
			t.Errorf("%s was written in the read-only directory", f)
		}
	}
}

// TestReadOnlyDirMissing: a read-only directory that does not exist stops
// the command; nothing runs without it.
func TestReadOnlyDirMissing(t *testing.T) {
	needNamespace(t)
	r := newRig(t, nil)
	r.cfg.Commands["helper"].ReadOnlyDirs = []string{filepath.Join(t.TempDir(), "gone")}
	res, err := r.b.Run(context.Background(), agent(), Request{Command: []string{"helper", "hash=TOKEN:" + sum(r.val)},
		Env: map[string]string{"TOKEN": formGH}})
	r.leakCheck(t, res, err)
	if err == nil || !strings.Contains(err.Error(), "could not be started") {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

// TestReadOnlyDirSwapped: the helper acts on the directory the broker
// resolved, never on what the path names by then; the same holds for the
// working directory it enters.
func TestReadOnlyDirSwapped(t *testing.T) {
	needNamespace(t)
	dir := t.TempDir()
	ref, err := dirRef(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	bad := ref
	bad.Ino++
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for name, refs := range map[string][2]fsview.DirRef{"read-only": {bad, ref}, "working directory": {ref, bad}} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(self, "uid") // #nosec G204 -- the test binary
			cmd.Env = []string{"SCRIM_EXEC_HELPER=1"}
			cmd.Dir = dir
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			view, err := fsview.WrapReadOnly(cmd, self, []fsview.DirRef{refs[0]}, &refs[1])
			if err != nil {
				t.Fatal(err)
			}
			defer view.Close()
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			err = view.Started()
			_ = cmd.Wait()
			if err == nil || !strings.Contains(err.Error(), "changed after it was checked") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}
