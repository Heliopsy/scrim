// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package execbroker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"github.com/heliopsy/scrim/internal/fsview"
)

// start runs a process to completion in its own process group, as who,
// with nothing inherited, and collects its output.
func start(ctx context.Context, s spec) (outcome, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.path)
	cmd.Args = strs(s.argv)
	cmd.Env = strs(s.env)
	cmd.Dir = s.dir
	cmd.Stdin = bytes.NewReader(s.stdin)
	stdout, stderr := &capped{limit: s.maxOutput}, &capped{limit: s.maxOutput}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.SysProcAttr = sysProcAttr(s.who)
	var view *fsview.Launch
	if len(s.readOnly) > 0 {
		var err error
		if view, err = readOnlyView(cmd, s); err != nil {
			return outcome{}, err
		}
		defer view.Close()
	}
	cmd.Cancel = func() error {
		// The whole group, so a child the command started dies with it.
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Start()
	if err == nil && view != nil {
		if err = view.Started(); err != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Wait()
			stdout.wipe()
			stderr.wipe()
			return outcome{}, err
		}
	}
	if err == nil {
		err = cmd.Wait()
	}
	out := outcome{exitCode: -1, bufs: []*capped{stdout, stderr}}
	if cmd.ProcessState == nil {
		out.wipe()
		return outcome{}, err
	}
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) && !errors.Is(err, exec.ErrWaitDelay) && ctx.Err() == nil {
		out.wipe()
		return outcome{}, err
	}
	out.exitCode = cmd.ProcessState.ExitCode()
	out.timedOut = ctx.Err() != nil
	out.stdoutOver, out.stderrOver = stdout.over, stderr.over
	if !stdout.over {
		out.stdout = stdout.b
	}
	if !stderr.over {
		out.stderr = stderr.b
	}
	return out, nil
}

// readOnlyView wraps cmd so that it starts in a mount namespace of its own
// in which s.readOnly are read-only (fsview.WrapReadOnly). Each directory
// is resolved here, and the helper checks it still finds the same one.
func readOnlyView(cmd *exec.Cmd, s spec) (*fsview.Launch, error) {
	refs := make([]fsview.DirRef, 0, len(s.readOnly))
	for _, d := range s.readOnly {
		ref, err := dirRef(d, true)
		if err != nil {
			return nil, fmt.Errorf("read-only directory %s: %w", d, err)
		}
		refs = append(refs, ref)
	}
	wd, err := dirRef(s.dir, false)
	if err != nil {
		return nil, fmt.Errorf("working directory %s: %w", s.dir, err)
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return fsview.WrapReadOnly(cmd, exe, refs, &wd)
}

// dirRef resolves a directory, following links when resolve is set.
func dirRef(path string, resolve bool) (fsview.DirRef, error) {
	if resolve {
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			return fsview.DirRef{}, err
		}
		path = real
	}
	st, err := os.Stat(path)
	if err != nil {
		return fsview.DirRef{}, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.IsDir() {
		return fsview.DirRef{}, errors.New("not a directory")
	}
	return fsview.DirRef{Path: path, Dev: uint64(sys.Dev), Ino: sys.Ino}, nil //nolint:unconvert // Dev is uint32 on some platforms
}

// sysProcAttr starts the process in a new process group, as who when that
// is another identity than scrim's, with no supplementary groups.
func sysProcAttr(who account) *syscall.SysProcAttr {
	a := &syscall.SysProcAttr{Setpgid: true}
	if who.UID != uint32(os.Geteuid()) || who.GID != uint32(os.Getegid()) { //nolint:gosec // IDs are non-negative
		a.Credential = &syscall.Credential{Uid: who.UID, Gid: who.GID, Groups: []uint32{}}
	}
	platformAttr(a)
	return a
}

// strs views buffers as strings without copying them, so the only copies a
// value has in this process are buffers the broker wipes (and the ones the
// runtime makes while forking, which are garbage once the child runs). The
// strings must not be used after the buffers are wiped: exec.Cmd reads
// Args and Env only in Start.
func strs(bufs [][]byte) []string {
	out := make([]string, len(bufs))
	for i, b := range bufs {
		if len(b) > 0 {
			out[i] = unsafe.String(&b[0], len(b)) //nolint:gosec // see the comment above: views of buffers wiped after Start
		}
	}
	return out
}
