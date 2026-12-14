// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package fsview

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/heliopsy/scrim/internal/apparmor"
)

func restrictedHost(t *testing.T, on string) apparmor.Host {
	t.Helper()
	root := t.TempDir()
	p := filepath.Join(root, apparmor.RestrictSysctl)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(on+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return apparmor.Host{Root: root, Label: func() string { return "unconfined" }}
}

// A probe denied under Ubuntu's restriction names the cause and the fix;
// any other failure gets neither.
func TestUnavailableAppArmor(t *testing.T) {
	defer func(f func() bool) { seccompBlocksNamespaces = f }(seccompBlocksNamespaces)
	seccompBlocksNamespaces = func() bool { return false }
	const exe = "/home/bob/.local/bin/scrim"
	a := unavailable("making the mount tree private: permission denied", true, restrictedHost(t, "1"), exe)
	if a.Namespace || !strings.Contains(a.Reason, "making the mount tree private: permission denied (AppArmor restricts unprivileged user namespaces") ||
		!strings.HasPrefix(a.Fix, "sudo "+exe+" install --apparmor") {
		t.Errorf("unavailable = %+v", a)
	}
	for name, a := range map[string]Availability{
		"not a permission failure": unavailable("timed out", false, restrictedHost(t, "1"), exe),
		"restriction off":          unavailable("permission denied", true, restrictedHost(t, "0"), exe),
	} {
		if a.Fix != "" || strings.Contains(a.Reason, "AppArmor") {
			t.Errorf("%s: %+v", name, a)
		}
	}
}

func TestPermissionDenied(t *testing.T) {
	for _, c := range []struct {
		err    error
		stderr string
		want   bool
	}{
		{&os.PathError{Op: "fork/exec", Path: "/x", Err: syscall.EACCES}, "", true},
		{&os.PathError{Op: "fork/exec", Path: "/x", Err: syscall.EPERM}, "", true},
		{errors.New("exit status 1"), "making the mount tree private: permission denied\n", true},
		{errors.New("exit status 1"), "bind mount: operation not permitted\n", true},
		{&os.PathError{Op: "fork/exec", Path: "/x", Err: syscall.ENOSPC}, "", false},
		{errors.New("signal: killed"), "", false},
	} {
		if got := permissionDenied(c.err, c.stderr); got != c.want {
			t.Errorf("permissionDenied(%v, %q) = %v", c.err, c.stderr, got)
		}
	}
}
