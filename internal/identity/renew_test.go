// SPDX-License-Identifier: AGPL-3.0-only

package identity

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/secret"
)

// TestRenewKeepsASessionPastItsTTL: the `scrim run` that minted a session
// renews it while its agent runs, so the session outlives session.ttl; once
// renewal stops, it expires one TTL after the last renewal.
func TestRenewKeepsASessionPastItsTTL(t *testing.T) {
	mgr, clk := newManager(t, machine())
	ctx := context.Background()
	m, err := mgr.Mint(ctx, peerID("dev", 1000, 200), MintRequest{TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	tok := expose(t, m.Token)
	root, agent := Peer{UID: 1000, PID: 200}, Peer{UID: 1000, PID: 201}
	for range 30 { // 25 hours of renewals every 50 minutes
		clk.t = clk.t.Add(50 * time.Minute)
		s, err := mgr.Renew(ctx, root, tok, time.Hour)
		if err != nil {
			t.Fatalf("renew at %v: %v", clk.t, err)
		}
		if !s.ExpiresAt.Equal(clk.t.Add(time.Hour)) {
			t.Fatalf("renewed expiry = %v, want %v", s.ExpiresAt, clk.t.Add(time.Hour))
		}
		if _, err := mgr.Verify(ctx, agent, tok); err != nil {
			t.Fatalf("agent at %v: %v", clk.t, err)
		}
	}
	got, _ := mgr.Get(ctx, m.Session.ID)
	if !got.ExpiresAt.Equal(clk.t.Add(time.Hour)) || !got.CreatedAt.Equal(m.Session.CreatedAt) {
		t.Fatalf("stored session = %+v", got)
	}
	// Renewal stops: the session expires one TTL after the last renewal.
	clk.t = clk.t.Add(59 * time.Minute)
	if _, err := mgr.Verify(ctx, agent, tok); err != nil {
		t.Fatalf("before the renewed expiry: %v", err)
	}
	clk.t = clk.t.Add(time.Minute)
	if _, err := mgr.Verify(ctx, agent, tok); refusal(t, err) != RefusedExpired {
		t.Fatalf("after the renewed expiry: %v", err)
	}
}

// TestRenewAfterSuspend: a laptop that slept past the session's expiry
// wakes with `scrim run` and its agent still running. The root proves it is
// alive and renews the expired session; nothing else can.
func TestRenewAfterSuspend(t *testing.T) {
	mgr, clk := newManager(t, machine())
	ctx := context.Background()
	m, _ := mgr.Mint(ctx, peerID("dev", 1000, 200), MintRequest{TTL: time.Hour})
	tok := expose(t, m.Token)
	clk.t = clk.t.Add(10 * time.Hour)
	if _, err := mgr.Renew(ctx, Peer{UID: 1000, PID: 201}, tok, time.Hour); refusal(t, err) != RefusedNotRoot {
		t.Fatalf("agent renewing an expired session: %v", err)
	}
	if _, err := mgr.Renew(ctx, Peer{UID: 1000, PID: 200}, tok, time.Hour); err != nil {
		t.Fatalf("root renewing after suspend: %v", err)
	}
	if _, err := mgr.Verify(ctx, Peer{UID: 1000, PID: 201}, tok); err != nil {
		t.Fatalf("agent after the renewal: %v", err)
	}
}

// TestRenewIsCappedByMaxTTL: renewal never takes a session past
// session.max-ttl from its creation.
func TestRenewIsCappedByMaxTTL(t *testing.T) {
	c := &clock{t: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)}
	mgr := NewManager(NewMemorySessions(), ManagerOptions{Procs: machine(), Now: c.now, MaxTTL: 3 * time.Hour})
	ctx := context.Background()
	m, _ := mgr.Mint(ctx, peerID("dev", 1000, 200), MintRequest{TTL: time.Hour})
	tok := expose(t, m.Token)
	root := Peer{UID: 1000, PID: 200}
	c.t = c.t.Add(150 * time.Minute)
	s, err := mgr.Renew(ctx, root, tok, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if want := m.Session.CreatedAt.Add(3 * time.Hour); !s.ExpiresAt.Equal(want) {
		t.Fatalf("expiry = %v, want the cap %v", s.ExpiresAt, want)
	}
	c.t = m.Session.CreatedAt.Add(3 * time.Hour)
	if _, err := mgr.Renew(ctx, root, tok, time.Hour); refusal(t, err) != RefusedExpired {
		t.Fatalf("renewal at the cap: %v", err)
	}
}

// TestRenewRefusals: only the live root process of the session, as the
// session's user, with the session's token, renews it.
func TestRenewRefusals(t *testing.T) {
	procs := machine()
	mgr, _ := newManager(t, procs)
	ctx := context.Background()
	m, _ := mgr.Mint(ctx, peerID("dev", 1000, 200), MintRequest{TTL: time.Hour})
	other, _ := mgr.Mint(ctx, peerID("dev", 1000, 300), MintRequest{TTL: time.Hour})
	tok := expose(t, m.Token)
	cases := []struct {
		name  string
		peer  Peer
		token []byte
		want  RefusalReason
	}{
		{"agent in the tree", Peer{UID: 1000, PID: 201}, tok, RefusedNotRoot},
		{"other session's root", Peer{UID: 1000, PID: 300}, tok, RefusedWrongTree},
		{"other session's token", Peer{UID: 1000, PID: 200}, expose(t, other.Token), RefusedWrongTree},
		{"other user", Peer{UID: 1001, PID: 200}, tok, RefusedWrongUser},
		{"malformed", Peer{UID: 1000, PID: 200}, []byte("scrim_st_nope"), RefusedMalformed},
	}
	for _, c := range cases {
		if _, err := mgr.Renew(ctx, c.peer, c.token, time.Hour); refusal(t, err) != c.want {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	// The root's PID reused by another process.
	procs.set(Proc{PID: 200, PPID: 100, Start: 999})
	if _, err := mgr.Renew(ctx, Peer{UID: 1000, PID: 200}, tok, time.Hour); refusal(t, err) != RefusedNotRoot {
		t.Errorf("reused root PID: %v", err)
	}
	procs.set(Proc{PID: 200, PPID: 100, Start: 20})
	if err := mgr.Revoke(ctx, m.Session.ID, RevokeEnded); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Renew(ctx, Peer{UID: 1000, PID: 200}, tok, time.Hour); refusal(t, err) != RefusedRevoked {
		t.Errorf("revoked: %v", err)
	}
}

// TestRenewKeepsTheTokenRedacted: the daemon holds a session token in the
// redaction set until the session expires (OnMint). A renewal hands it the
// token again with the new expiry, so a renewed token is never dropped
// from the set while it is valid, also after the set pruned it.
func TestRenewKeepsTheTokenRedacted(t *testing.T) {
	c := &clock{t: time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)}
	var got []Session
	var toks [][]byte
	mgr := NewManager(NewMemorySessions(), ManagerOptions{Procs: machine(), Now: c.now, OnMint: func(s Session, v secret.Value) {
		got = append(got, s)
		toks = append(toks, expose(t, v))
		v.Wipe()
	}})
	ctx := context.Background()
	m, _ := mgr.Mint(ctx, peerID("dev", 1000, 200), MintRequest{TTL: time.Hour})
	tok := expose(t, m.Token)
	c.t = c.t.Add(40 * time.Minute)
	s, err := mgr.Renew(ctx, Peer{UID: 1000, PID: 200}, tok, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1].ID != m.Session.ID || !got[1].ExpiresAt.Equal(s.ExpiresAt) || !bytes.Equal(toks[1], tok) {
		t.Fatalf("OnMint calls = %+v", got)
	}
	if _, err := mgr.Renew(ctx, Peer{UID: 1000, PID: 201}, tok, time.Hour); err == nil || len(got) != 2 {
		t.Fatalf("a refused renewal reached OnMint: %v, %d calls", err, len(got))
	}
}
