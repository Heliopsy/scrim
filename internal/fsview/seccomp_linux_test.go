// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package fsview

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

const envSeccompChild = "SCRIM_FSVIEW_TEST_SECCOMP"

// dockerLikeFilter is the part of Docker's default seccomp profile (moby
// profiles seccomp/default.json, also containerd's RuntimeDefault) that
// matters to the namespace view, for a container without CAP_SYS_ADMIN:
// unshare refused, clone refused when any namespace flag in 0x7E020000 is
// set, clone3 answered with ENOSYS.
func dockerLikeFilter() ([]unix.SockFilter, bool) {
	var arch uint32
	switch runtime.GOARCH {
	case "amd64":
		arch = unix.AUDIT_ARCH_X86_64
	case "arm64":
		arch = unix.AUDIT_ARCH_AARCH64
	default:
		return nil, false
	}
	const (
		ld   = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		jeq  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		jset = unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K
		ret  = unix.BPF_RET | unix.BPF_K
	)
	return []unix.SockFilter{
		{Code: ld, K: 4},                                             // 0: arch
		{Code: jeq, K: arch, Jt: 0, Jf: 6},                           // 1: other arch: allow
		{Code: ld, K: 0},                                             // 2: syscall number
		{Code: jeq, K: unix.SYS_UNSHARE, Jt: 5},                      // 3: EPERM
		{Code: jeq, K: unix.SYS_CLONE3, Jt: 5},                       // 4: ENOSYS
		{Code: jeq, K: unix.SYS_CLONE, Jf: 2},                        // 5: not clone: allow
		{Code: ld, K: 16},                                            // 6: clone flags (low half of args[0])
		{Code: jset, K: 0x7E020000, Jt: 1},                           // 7: namespace flag: EPERM
		{Code: ret, K: unix.SECCOMP_RET_ALLOW},                       // 8
		{Code: ret, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},  // 9
		{Code: ret, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)}, // 10
	}, true
}

// seccompChild installs dockerLikeFilter on every thread of this test
// binary, then probes as scrim run and scrim doctor do and prints both
// results as JSON.
func seccompChild() int {
	inContainer = func() bool { return os.Getenv(envSeccompChild) == "container" }
	f, ok := dockerLikeFilter()
	if !ok {
		return 3
	}
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		fmt.Fprintln(os.Stderr, "no_new_privs:", err)
		return 1
	}
	//nolint:gosec // G103: the seccomp(2) argument is a pointer to the program
	if _, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog))); e != 0 {
		fmt.Fprintln(os.Stderr, "seccomp:", e)
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	out := map[string]Availability{
		"view":    Probe(context.Background(), exe),
		"network": ProbeNetwork(context.Background(), exe),
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		return 1
	}
	return 0
}

// Under the namespace part of Docker's default seccomp profile the probes
// fail, and the reason names the seccomp filter, not user namespaces in
// general, with a fix for the container's runtime.
func TestProbeUnderDockerSeccompProfile(t *testing.T) {
	if _, ok := dockerLikeFilter(); !ok {
		t.Skipf("no test filter for %s", runtime.GOARCH)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if a := Probe(context.Background(), exe); !a.Namespace {
		t.Skipf("no unprivileged user namespace here even without the filter: %s", a.Reason)
	}
	for where, fix := range map[string]string{
		"container": "podman's default profile",
		"host":      "RestrictNamespaces=",
	} {
		cmd := exec.Command(exe, "-test.run=^$") //nolint:gosec // the test binary itself
		cmd.Env = append(os.Environ(), envSeccompChild+"="+where)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: child: %v: %s", where, err, out)
		}
		var got map[string]Availability
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("%s: child output %q: %v", where, out, err)
		}
		for _, name := range []string{"view", "network"} {
			a := got[name]
			if a.Namespace {
				t.Fatalf("%s: %s: namespace available under the filter: %+v", where, name, a)
			}
			if !strings.Contains(a.Reason, "("+seccompCause+")") {
				t.Errorf("%s: %s: reason does not name seccomp: %q", where, name, a.Reason)
			}
			if !strings.Contains(a.Fix, "seccomp") || !strings.Contains(a.Fix, fix) {
				t.Errorf("%s: %s: fix does not say how to allow it (%q): %q", where, name, fix, a.Fix)
			}
			if strings.Contains(a.Reason, "AppArmor") {
				t.Errorf("%s: %s: seccomp failure blamed on AppArmor: %q", where, name, a.Reason)
			}
		}
	}
}

// Without a filter the check finds none, so other failures keep their own
// reasons.
func TestSeccompBlocksNamespacesUnfiltered(t *testing.T) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Skip(err)
	}
	if !strings.Contains(string(b), "\nSeccomp:\t0\n") {
		t.Skip("this test runs under a seccomp filter")
	}
	if seccompBlocksNamespaces() {
		t.Error("seccompBlocksNamespaces() = true without a filter")
	}
}
