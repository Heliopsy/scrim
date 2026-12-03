// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package mcpbroker

import (
	"errors"
	"math"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"

	"github.com/heliopsy/scrim/internal/execbroker"
)

// startProcess starts a server in its own process group, as s.who, with
// nothing inherited but what s holds, killed when scrim dies (Linux).
func startProcess(s procSpec) (*process, error) {
	cmd := &exec.Cmd{Path: s.path, Args: strs(s.argv), Env: strs(s.env), Dir: s.dir}
	cmd.SysProcAttr = execbroker.ProcAttr(s.who)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid
	return &process{
		stdin: stdin, stdout: stdout, stderr: stderr,
		pid:  func() int { return pid },
		kill: func() { _ = syscall.Kill(-pid, syscall.SIGKILL) },
		wait: sync.OnceFunc(func() { _ = cmd.Wait() }),
	}, nil
}

// strs views buffers as strings without copying them, so the only copies a
// value has in this process are buffers the broker wipes (and the ones the
// runtime makes while forking). exec.Cmd reads Args and Env only in Start.
func strs(bufs [][]byte) []string {
	out := make([]string, len(bufs))
	for i, b := range bufs {
		if len(b) > 0 {
			out[i] = unsafe.String(&b[0], len(b)) //nolint:gosec // views of buffers wiped after Start
		}
	}
	return out
}

// scratchDir is a fresh, empty directory owned by who.
func scratchDir(who execbroker.Account) (string, error) {
	dir, err := os.MkdirTemp("", "scrim-mcp-")
	if err != nil {
		return "", err
	}
	if err := chown(dir, who); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// writeOwned writes a file only who (and scrim) may read.
func writeOwned(path string, data []byte, who execbroker.Account) error {
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	return chown(path, who)
}

func chown(path string, who execbroker.Account) error {
	if who.UID == uint32(os.Geteuid()) { //nolint:gosec // IDs are non-negative
		return nil
	}
	if who.UID > math.MaxInt32 || who.GID > math.MaxInt32 {
		return errors.New("exec.user has an out-of-range user or group ID")
	}
	return os.Chown(path, int(who.UID), int(who.GID))
}
