// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

// Package seccomptest puts a process under the namespace part of Docker's
// default seccomp profile, so tests can check what scrim does in such a
// container without a container runtime.
//
// The filter is what moby's profiles/seccomp/default.json (also the base of
// containerd's RuntimeDefault) does for a container without CAP_SYS_ADMIN:
// unshare refused with EPERM, clone refused with EPERM when any namespace
// flag in 0x7E020000 is set, clone3 answered with ENOSYS. Everything else is
// allowed. A filter cannot be removed and is inherited across fork and exec,
// so install it only in a process started for the purpose.
package seccomptest

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Supported reports whether DockerLike has a filter for this architecture.
func Supported() bool {
	_, ok := auditArch()
	return ok
}

func auditArch() (uint32, bool) {
	switch runtime.GOARCH {
	case "amd64":
		return unix.AUDIT_ARCH_X86_64, true
	case "arm64":
		return unix.AUDIT_ARCH_AARCH64, true
	}
	return 0, false
}

// DockerLike returns the filter program.
func DockerLike() ([]unix.SockFilter, error) {
	arch, ok := auditArch()
	if !ok {
		return nil, fmt.Errorf("no seccomp test filter for %s", runtime.GOARCH)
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
	}, nil
}

// Install puts every thread of this process under DockerLike, with
// no_new_privs set as seccomp requires of an unprivileged process.
func Install() error {
	f, err := DockerLike()
	if err != nil {
		return err
	}
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	//nolint:gosec // G103: the seccomp(2) argument is a pointer to the program
	if _, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog))); e != 0 {
		return fmt.Errorf("seccomp: %w", e)
	}
	return nil
}
