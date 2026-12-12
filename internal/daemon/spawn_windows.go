// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// detach starts cmd without a console and in a process group of its own, so
// the console's Ctrl+C does not reach it.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true,
		CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP}
}

// processAlive reports whether a process with pid is still running.
func processAlive(pid int) bool {
	if pid <= 0 || pid > 1<<31-1 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

// lockFile is not implemented on Windows: two runs started at the same
// moment may both start a daemon, and the one that loses the listeners
// exits; spawn then uses the other.
func lockFile(context.Context, string) (func(), error) { return func() {}, nil }
