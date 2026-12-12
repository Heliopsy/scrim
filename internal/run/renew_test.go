// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/localapi/localapitest"
	"github.com/heliopsy/scrim/internal/secret"
)

// syncBuffer is a log sink safe for the renewal goroutine.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestRunRenewsItsSession: with a session.ttl far shorter than the agent
// runs, the session stays valid while `scrim run` renews it, and expires
// once renewal stops.
func TestRunRenewsItsSession(t *testing.T) {
	const ttl = 400 * time.Millisecond
	srv := localapitest.StartWith(t, func(s *localapi.Server) {
		mgr := identity.NewManager(identity.NewMemorySessions(), identity.ManagerOptions{DefaultTTL: ttl, MaxTTL: time.Hour})
		s.Sessions, s.Resolver.Sessions = mgr, mgr
	})
	peer := localapi.NewClient(srv.Socket, secret.Value{})
	defer peer.Close()
	m, err := peer.Mint(context.Background(), localapi.MintInput{Name: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	c := localapi.NewClient(srv.Socket, m.Token)
	defer c.Close()
	var logs syncBuffer
	r := startRenewal(c, m.Session, 0, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	deadline := time.Now().Add(4 * ttl)
	for time.Now().Before(deadline) {
		if _, err := c.WhoAmI(context.Background()); err != nil {
			r.stop()
			t.Fatalf("session refused while renewed, %v after mint: %v\n%s", time.Since(m.Session.CreatedAt), err, logs.String())
		}
		time.Sleep(ttl / 8)
	}
	r.stop()
	r.stop() // idempotent
	time.Sleep(ttl + 50*time.Millisecond)
	if _, err := c.WhoAmI(context.Background()); err == nil {
		t.Fatal("the session outlived its TTL after renewal stopped")
	}
	var nilRenewal *renewal
	nilRenewal.stop() // Close on a session that never minted
}

// fakeRenewer answers every renewal with err.
type fakeRenewer struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (f *fakeRenewer) RenewSession(context.Context, time.Duration) (localapi.SessionInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return localapi.SessionInfo{}, f.err
}

// TestRunRenewalAgainstAnOlderDaemon: a daemon without the renewal route
// does not break `scrim run`: it says so once and stops trying.
func TestRunRenewalAgainstAnOlderDaemon(t *testing.T) {
	f := &fakeRenewer{err: &agenttools.Error{Code: agenttools.CodeNotFound, Message: "no such route in API v1"}}
	now := time.Now().UTC()
	var logs syncBuffer
	r := startRenewal(f, localapi.SessionInfo{ID: "s1", CreatedAt: now.Add(-time.Second), ExpiresAt: now.Add(100 * time.Millisecond)},
		0, slog.New(slog.NewTextHandler(&logs, nil)))
	time.Sleep(400 * time.Millisecond)
	r.stop()
	f.mu.Lock()
	calls := f.calls
	f.mu.Unlock()
	if calls != 1 {
		t.Errorf("%d renewal calls to an older daemon, want 1", calls)
	}
	if n := strings.Count(logs.String(), "cannot renew"); n != 1 {
		t.Errorf("%d log lines about it, want 1:\n%s", n, logs.String())
	}
}

// TestRunRenewalKeepsTryingWhileTheDaemonIsAway: a daemon that is briefly
// unreachable (restarting) does not end renewal, and is reported once per
// outage, not once per attempt.
func TestRunRenewalKeepsTryingWhileTheDaemonIsAway(t *testing.T) {
	f := &fakeRenewer{err: &agenttools.Error{Code: agenttools.CodeUnavailable, Message: "cannot reach scrim"}}
	now := time.Now().UTC()
	var logs syncBuffer
	r := startRenewal(f, localapi.SessionInfo{ID: "s1", CreatedAt: now.Add(-time.Second), ExpiresAt: now.Add(100 * time.Millisecond)},
		0, slog.New(slog.NewTextHandler(&logs, nil)))
	time.Sleep(400 * time.Millisecond)
	r.stop()
	f.mu.Lock()
	calls := f.calls
	f.mu.Unlock()
	if calls < 3 {
		t.Errorf("%d renewal attempts while the daemon was away, want several", calls)
	}
	if n := strings.Count(logs.String(), "renewing the session failed"); n != 1 {
		t.Errorf("%d warnings, want 1:\n%s", n, logs.String())
	}
}
