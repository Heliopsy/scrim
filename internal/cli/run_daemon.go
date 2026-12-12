// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/heliopsy/scrim/internal/agentapi"
	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/daemon"
	agentrun "github.com/heliopsy/scrim/internal/run"
)

// runDaemonFor adapts internal/daemon to scrim run's Daemon contract.
func runDaemonFor(e *Env) agentrun.Daemon { return runDaemonAdapter{e: e} }

type runDaemonAdapter struct{ e *Env }

// Ensure reuses the daemon behind admin.url or starts one in this process.
// A daemon started here logs to $XDG_STATE_HOME/scrim/run-daemon.log, so
// its lines do not mix with the agent's terminal; operator notices (entry
// page links) still go to standard error.
func (a runDaemonAdapter) Ensure(ctx context.Context) (agentrun.Instance, error) {
	cfg, err := a.e.Config()
	if err != nil {
		return nil, err
	}
	// The log file is opened on the first line, so a run that reuses a
	// running daemon (a user or system service) leaves no file behind.
	logw := &lazyLog{}
	if dir, err := cfg.StateDir(); err == nil {
		logw.path = filepath.Join(dir, "run-daemon.log")
	}
	closeLog := logw.close
	dir, _ := os.Getwd()
	opts, err := runDaemonOptions(a.e.ConfigOptions(), dir)
	if err != nil {
		closeLog()
		return nil, err
	}
	l, err := daemon.Acquire(ctx, daemon.Options{Config: opts, LogOutput: logw, Notices: a.e.Stderr})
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

// runDaemonOptions is the configuration of the daemon a run started in dir
// looks for, or starts in its process. The daemon serves every session of
// the user: it runs on the user/global configuration only, never on the
// repository's files the run was started with, which reach it at mint
// (docs/run.md, "Configuration per repository"). Files that point the run
// at another daemon (admin.url or api.socket set to another value) are that
// daemon's configuration and are used whole, as they were before.
func runDaemonOptions(o config.Options, dir string) (config.Options, error) {
	sess, err := config.ResolveSession(o.ConfigPaths, envOf(o.Environ), dir, o.SystemDir)
	if err != nil {
		return o, err
	}
	base := o
	base.ConfigPaths, base.BaseOnly, base.Environ = nil, true, config.WithoutConfigEnv(o.Environ)
	if len(sess.Project) == 0 {
		return base, nil
	}
	bcfg, err := config.Build(base)
	if err != nil {
		return o, err
	}
	scfg, err := config.Build(sess.Options(o))
	if err != nil {
		return o, err
	}
	if approval.AdminURL.Get(bcfg) != approval.AdminURL.Get(scfg) || agentapi.Socket.Get(bcfg) != agentapi.Socket.Get(scfg) {
		return o, nil
	}
	return base, nil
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
