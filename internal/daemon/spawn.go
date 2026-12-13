// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/runtimedir"
)

// SpawnOptions start a missing daemon as a process of its own, detached
// from the terminal and from the run that started it. `scrim run` uses it:
// a daemon hosted inside the first run's process would stop when that run
// exits, taking every other session's LLM proxy, forward proxy, DNS and
// egress with it. The spawned daemon serves every session of the user and
// exits once the last one ended (Options.ExitWhenIdle).
type SpawnOptions struct {
	// Command starts the daemon in the background and returns once it has:
	// `scrim proxy --detach --exit-when-idle=30s` and the run's config
	// flags. Its standard output is the daemon's process ID.
	Command []string
	// Env and Dir are the command's environment and working directory.
	Env []string
	Dir string
	// LogPath receives the daemon's logs (run-daemon.log), appended.
	LogPath string
	// LockPath is a file locked while a daemon is being started, so two
	// runs started together do not both start one.
	LockPath string
	// Timeout bounds the wait for the daemon to be ready; zero is two
	// minutes.
	Timeout time.Duration
}

// spawn starts the daemon o describes unless one answers by the time the
// lock is held, and waits until it is ready.
func spawn(ctx context.Context, cfg *config.Config, o *SpawnOptions) (Info, error) {
	if len(o.Command) == 0 {
		return Info{}, errors.New("daemon: no command to start the daemon with")
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if o.LockPath != "" {
		unlock, err := lockFile(ctx, o.LockPath)
		if err != nil {
			return Info{}, fmt.Errorf("daemon: locking %s: %w", o.LockPath, err)
		}
		defer unlock()
	}
	// Another run may have started one while this one waited for the lock.
	if in, err := Connect(ctx, cfg); err == nil {
		return waitReady(ctx, cfg, in, 0, nil)
	} else if !errors.Is(err, ErrNotRunning) {
		return Info{}, err
	}
	log, err := openLog(o.LogPath)
	if err != nil {
		return Info{}, err
	}
	defer func() { _ = log.Close() }()
	var from int64
	if fi, err := log.Stat(); err == nil {
		from = fi.Size()
	}
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, o.Command[0], o.Command[1:]...) //nolint:gosec // scrim's own executable
	cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = o.Env, o.Dir, &out, log
	if err := cmd.Run(); err != nil {
		return Info{}, fmt.Errorf("daemon: starting %s failed: %w%s", filepath.Base(o.Command[0]), err, logTail(o.LogPath, from))
	}
	pid, err := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil || pid <= 0 {
		return Info{}, fmt.Errorf("daemon: %s did not report the daemon's process ID%s", filepath.Base(o.Command[0]), logTail(o.LogPath, from))
	}
	in, err := waitReady(ctx, cfg, Info{}, pid, func() string { return logTail(o.LogPath, from) })
	if err != nil {
		return Info{}, err
	}
	return in, nil
}

// waitReady polls the admin API until a daemon answers ready. With pid set,
// it fails as soon as that process is gone, unless another daemon answers
// (a run started at the same moment won the listeners).
func waitReady(ctx context.Context, cfg *config.Config, in Info, pid int, tail func() string) (Info, error) {
	if in.Ready {
		return in, nil
	}
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		got, err := Connect(ctx, cfg)
		switch {
		case err == nil && got.Ready:
			return got, nil
		case err == nil:
			in = got
			if pid > 0 && got.PID == pid && cannotBind(got.Problems) {
				// Another program (often a daemon of another
				// configuration) holds a listener: the daemon this run
				// started will never be ready.
				stopProcess(pid)
				return Info{}, fmt.Errorf("daemon: the scrim daemon started in the background cannot serve: %v", got.Problems)
			}
		case !errors.Is(err, ErrNotRunning):
			return Info{}, err
		case pid == 0 && in.PID != 0:
			// The daemon found running went away before it was ready.
			return Info{}, fmt.Errorf("%w (pid %d)", errGone, in.PID)
		}
		if pid > 0 && !processAlive(pid) && (err != nil || got.PID == pid) {
			if got, err := Connect(ctx, cfg); err == nil && got.Ready {
				return got, nil
			}
			msg := ""
			if tail != nil {
				msg = tail()
			}
			return Info{}, fmt.Errorf("daemon: the scrim daemon started in the background (pid %d) exited%s", pid, msg)
		}
		select {
		case <-ctx.Done():
			if in.PID != 0 {
				return Info{}, fmt.Errorf("daemon %d is not ready: %v (%w)", in.PID, in.Problems, ctx.Err())
			}
			return Info{}, fmt.Errorf("daemon: the scrim daemon started in the background did not answer: %w", ctx.Err())
		case <-t.C:
		}
	}
}

// openLog opens path for appending, creating it (mode 0600) and its
// directory (0700). Without a path the output is discarded.
func openLog(path string) (*os.File, error) {
	if path == "" {
		return os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("daemon: creating the log directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // fixed name in the state directory
	if err != nil {
		return nil, fmt.Errorf("daemon: opening the log: %w", err)
	}
	return f, nil
}

// logTail is the last lines the daemon wrote to path after offset from, for
// an error message, with where the full log is. The logs are scrubbed.
func logTail(path string, from int64) string {
	if path == "" {
		return ""
	}
	f, err := os.Open(path) //nolint:gosec // the log this package opened
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	const most = 2048
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	start := max(from, fi.Size()-most)
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(f, most))
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > 5 {
		lines = lines[len(lines)-5:]
	}
	text := strings.TrimSpace(strings.Join(lines, "\n  "))
	if text == "" {
		return " (see " + path + ")"
	}
	return ":\n  " + text + "\n(full log: " + path + ")"
}

// StartDetached starts exe with args as a detached process (its own
// session, no controlling terminal) whose standard output and error go to
// out, and returns its process ID without waiting for it. It is
// `scrim proxy --detach`: the process that calls it exits right after, so
// the daemon is nobody's child, in particular not a descendant of the
// `scrim run` that wanted it, whose session would otherwise claim it.
func StartDetached(exe string, args, env []string, dir string, out *os.File) (int, error) {
	cmd := exec.Command(exe, args...) //nolint:gosec // scrim's own executable
	cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = env, dir, out, out
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	pid := cmd.Process.Pid
	_ = cmd.Process.Release()
	return pid, nil
}

// cannotBind reports whether a readiness problem is a listener another
// process holds.
func cannotBind(problems map[string]string) bool {
	for _, p := range problems {
		if strings.Contains(p, "cannot bind") || strings.Contains(p, "address already in use") {
			return true
		}
	}
	return false
}

// stopProcess asks pid to stop (SIGTERM; killed where signals do not exist).
func stopProcess(pid int) {
	p, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	if p.Signal(syscall.SIGTERM) != nil {
		_ = p.Kill()
	}
	_ = p.Release()
}

// SpawnLockPath is the lock scrim run holds while it starts the background
// daemon, in the user's runtime directory.
func SpawnLockPath() string { return filepath.Join(runtimedir.Dir(), "run-daemon.lock") }

// StopIdleBackground makes room for a daemon started by hand (`scrim
// proxy`), so that it never collides with one `scrim run` started in the
// background on the listeners or the state file:
//
//   - a background daemon with no session left is stopped and waited for;
//   - one that still serves sessions is an error that says so;
//   - one that no longer answers but is still exiting (its info file names
//     a live process) is waited for;
//   - anything else (no daemon, a daemon not started by scrim run) is left
//     to Start.
//
// It returns the PID it stopped or waited for, if any. When it does either,
// it holds the spawn lock scrim run takes (lockPath, see
// SpawnOptions.LockPath) from before the stop: call release once the
// caller's own daemon has started or failed to, so that no scrim run starts
// another background daemon meanwhile. A lock path that cannot be created
// means no scrim run can spawn there, and is not an error. On error nothing
// is held.
func StopIdleBackground(ctx context.Context, cfg *config.Config, lockPath string) (pid int, release func(), err error) {
	release = func() {}
	in, cerr := Connect(ctx, cfg)
	if cerr != nil {
		// Not answering: a background daemon may still be exiting.
		in, ok := exitingBackground(cfg)
		if !ok {
			return 0, release, nil
		}
		if release, err = spawnLock(ctx, lockPath); err != nil {
			return 0, func() {}, err
		}
		if err := waitExit(ctx, in.PID); err != nil {
			release()
			return 0, func() {}, err
		}
		return in.PID, release, nil
	}
	if !in.ExitWhenIdle || in.PID <= 0 {
		return 0, release, nil
	}
	if err := busy(in); err != nil {
		return 0, release, err
	}
	if release, err = spawnLock(ctx, lockPath); err != nil {
		return 0, func() {}, err
	}
	// Under the lock no run starts a daemon; one may have opened a session
	// on this one meanwhile.
	if again, err := Connect(ctx, cfg); err == nil && again.PID == in.PID {
		if err := busy(again); err != nil {
			release()
			return 0, func() {}, err
		}
	}
	stopProcess(in.PID)
	if err := waitExit(ctx, in.PID); err != nil {
		release()
		return 0, func() {}, err
	}
	return in.PID, release, nil
}

// busy refuses a background daemon that still serves sessions.
func busy(in Info) error {
	if n := in.Runtime.Sessions; n > 0 {
		return fmt.Errorf("the scrim daemon that scrim run started (pid %d) still serves %d session(s): "+
			"it exits once they have ended, or end them now", in.PID, n)
	}
	return nil
}

// exitingBackground reads the info file of the daemon behind cfg's admin
// address: a background daemon removes it only once it has closed its
// state, so one that names a live process is still exiting.
func exitingBackground(cfg *config.Config) (Info, bool) {
	b, err := os.ReadFile(InfoPath(approval.AdminURL.Get(cfg)))
	if err != nil {
		return Info{}, false
	}
	var in Info
	if json.Unmarshal(b, &in) != nil || !in.ExitWhenIdle || in.PID <= 0 || in.PID == os.Getpid() || !processAlive(in.PID) {
		return Info{}, false
	}
	return in, true
}

// spawnLock takes the spawn lock, waiting for a run that is starting a
// daemon. A lock that cannot be created (no usable runtime directory) is
// none: no run can start a daemon there either.
func spawnLock(ctx context.Context, path string) (func(), error) {
	if path == "" {
		return func() {}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return func() {}, nil //nolint:nilerr // no lock directory, no spawning run
	}
	lctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	unlock, err := lockFile(lctx, path)
	if err != nil {
		return nil, fmt.Errorf("waiting for a scrim run that is starting a daemon (%s): %w", path, err)
	}
	return unlock, nil
}

// waitExit waits until process pid has exited; the daemon's own shutdown
// takes at most 15s.
func waitExit(ctx context.Context, pid int) error {
	for i := 0; i < 400 && processAlive(pid); i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	if processAlive(pid) {
		return fmt.Errorf("the scrim daemon that scrim run started (pid %d) did not exit within 20s; "+
			"it holds the listeners and the state file", pid)
	}
	return nil
}
