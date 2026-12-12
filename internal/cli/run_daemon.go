// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/spf13/pflag"

	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/daemon"
	agentrun "github.com/heliopsy/scrim/internal/run"
	"github.com/heliopsy/scrim/internal/runtimedir"
)

// runDaemonFor adapts internal/daemon to scrim run's Daemon contract.
func runDaemonFor(e *Env) agentrun.Daemon { return runDaemonAdapter{e: e} }

type runDaemonAdapter struct {
	e *Env
	// inProcess starts a missing daemon in this process, for the run only
	// (--print-env, which mints no session). Otherwise a missing daemon is
	// started in the background and shared by every later run.
	inProcess bool
}

// scrimExecutable is the program the background daemon runs. Tests replace
// it with a built scrim binary.
var scrimExecutable = os.Executable

// Ensure reuses the daemon behind admin.url or starts one. A daemon started
// for scrim run runs in the background, detached from the terminal, logs to
// $XDG_STATE_HOME/scrim/run-daemon.log and serves every scrim run session
// of the user: the run that started it can exit while others continue. It
// exits run.daemon-idle-timeout after the last session ended.
func (a runDaemonAdapter) Ensure(ctx context.Context) (agentrun.Instance, error) {
	cfg, err := a.e.Config()
	if err != nil {
		return nil, err
	}
	logPath := ""
	if dir, err := cfg.StateDir(); err == nil {
		logPath = filepath.Join(dir, "run-daemon.log")
	}
	o := daemon.Options{Config: a.e.ConfigOptions(), Notices: a.e.Stderr}
	// The log file is opened on the first line, so a run that reuses a
	// running daemon (a user or system service) leaves no file behind.
	logw := &lazyLog{path: logPath}
	closeLog := logw.close
	if a.inProcess {
		o.LogOutput = logw
	} else {
		sp, err := a.spawnOptions(cfg, logPath)
		if err != nil {
			return nil, fmt.Errorf("scrim daemon: %w", err)
		}
		o.Spawn = sp
	}
	l, err := daemon.Acquire(ctx, o)
	if err != nil {
		closeLog()
		return nil, fmt.Errorf("scrim daemon: %w", err)
	}
	if l.Shared() {
		closeLog()
		closeLog = func() {}
	}
	return &runInstance{l: l, closeLog: closeLog}, nil
}

// spawnOptions is how scrim run starts the background daemon: `scrim
// proxy --detach` with this invocation's environment and config flags, so
// it reads the configuration this run reads.
func (a runDaemonAdapter) spawnOptions(cfg *config.Config, logPath string) (*daemon.SpawnOptions, error) {
	exe, err := scrimExecutable()
	if err != nil {
		return nil, fmt.Errorf("finding the scrim executable: %w", err)
	}
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	args := []string{exe}
	// VisitAll and Changed, not Visit: cobra parses the persistent flags
	// in the subcommand's flag set, which shares the flags but not the
	// root set's record of which were set.
	a.e.root.PersistentFlags().VisitAll(func(f *pflag.Flag) {
		if !f.Changed {
			return
		}
		v := f.Value.String()
		if f.Name == "config" {
			if abs, err := filepath.Abs(v); err == nil {
				v = abs
			}
		}
		args = append(args, "--"+f.Name+"="+v)
	})
	args = append(args, "proxy", "--detach", "--exit-when-idle="+daemon.RunIdleTimeout.Get(cfg).String())
	env := slices.Clone(a.e.Environ)
	for i, kv := range env {
		// The daemon keeps this run's working directory, but resolve
		// SCRIM_CONFIG anyway: it outlives the run.
		if v, ok := strings.CutPrefix(kv, config.EnvConfig+"="); ok && v != "" {
			parts := filepath.SplitList(v)
			for j, p := range parts {
				if abs, err := filepath.Abs(p); err == nil && p != "" {
					parts[j] = abs
				}
			}
			env[i] = config.EnvConfig + "=" + strings.Join(parts, string(os.PathListSeparator))
		}
	}
	return &daemon.SpawnOptions{Command: args, Env: env, Dir: dir, LogPath: logPath,
		LockPath: filepath.Join(runtimedir.Dir(), "run-daemon.lock")}, nil
}

// lazyLog appends to path, creating it (and its directory, 0700) on the
// first write. Without a path, or when it cannot be opened, lines are
// dropped.
type lazyLog struct {
	path string
	mu   sync.Mutex
	f    *os.File
	err  bool
}

func (l *lazyLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil && !l.err && l.path != "" {
		if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err == nil {
			l.f, _ = os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) //nolint:gosec // fixed name in the state directory
		}
		l.err = l.f == nil
	}
	if l.f == nil {
		return len(p), nil
	}
	return l.f.Write(p)
}

func (l *lazyLog) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
}

type runInstance struct {
	l        *daemon.Lease
	closeLog func()
}

func (r *runInstance) Endpoints() agentrun.Endpoints {
	ep := r.l.Endpoints()
	return agentrun.Endpoints{APISocket: ep.APISocket, LLMBaseURL: ep.LLMBaseURL, Routes: ep.Routes,
		ForwardProxy: ep.ForwardProxy, CACertPEM: ep.CACertPEM, Bypass: ep.Bypass, UpstreamProxy: ep.UpstreamProxy,
		Credentials: ep.Credentials, AdminSocket: ep.AdminSocket, InfoFile: ep.InfoFile}
}

func (r *runInstance) Ready(ctx context.Context) error { return r.l.Ready(ctx) }

func (r *runInstance) Release(ctx context.Context) error {
	err := r.l.Release(ctx)
	r.closeLog()
	return err
}
