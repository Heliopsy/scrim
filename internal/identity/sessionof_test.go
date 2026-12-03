// SPDX-License-Identifier: AGPL-3.0-only

package identity

import (
	"context"
	"errors"
	"testing"
)

// failing is a process table that cannot read some processes.
type failing struct {
	*tree
	broken map[int32]bool
}

func (f failing) Lookup(pid int32) (Proc, error) {
	if f.broken[pid] {
		return Proc{}, ErrNoProcessInfo
	}
	return f.tree.Lookup(pid)
}

// SessionOf is the operator-only surfaces' check: a session's root and every
// descendant belong to it, an unrelated process of the same user does not, a
// process that reused the root's PID does not, and anything it cannot read
// while a session is active is an error, never "outside".
func TestSessionOf(t *testing.T) {
	ctx := context.Background()
	procs := failing{tree: machine(), broken: map[int32]bool{}}
	mgr, _ := newManager(t, procs)

	// No session yet: nothing is read, so even an unreadable process is
	// outside.
	procs.broken[201] = true
	if _, in, err := mgr.SessionOf(ctx, 201); err != nil || in {
		t.Fatalf("no sessions: in=%v err=%v, want outside", in, err)
	}
	if _, in, err := mgr.SessionOf(ctx, 0); err != nil || in {
		t.Fatalf("no sessions, no pid: in=%v err=%v, want outside", in, err)
	}
	delete(procs.broken, 201)

	// scrim run A (200) mints, as the launcher does before it starts the
	// agent (201), which starts scrim mcp (202).
	m, err := mgr.Mint(ctx, peerID("alice", 1000, 200), MintRequest{Name: "a"})
	if err != nil {
		t.Fatal(err)
	}
	m.Token.Wipe()
	sid := m.Session.ID

	for _, tc := range []struct {
		name string
		pid  int32
		in   bool
	}{
		{"session root (scrim run)", 200, true},
		{"child (the agent)", 201, true},
		{"grandchild", 202, true},
		{"unrelated process of the same user", 301, false},
		{"another scrim run without a session", 300, false},
		{"the shell that started scrim run", 100, false},
	} {
		s, in, err := mgr.SessionOf(ctx, tc.pid)
		if err != nil || in != tc.in || (in && s.ID != sid) {
			t.Errorf("%s (pid %d): session=%q in=%v err=%v, want in=%v", tc.name, tc.pid, s.ID, in, err, tc.in)
		}
	}

	// Any user: a session process that became root is still the session.
	procs.set(Proc{PID: 203, PPID: 202, Start: 23})
	if _, in, err := mgr.SessionOf(ctx, 203); err != nil || !in {
		t.Fatalf("descendant: in=%v err=%v", in, err)
	}

	// A lookup failure on the way up, a process that is gone and an
	// unreported PID are errors while a session is active.
	procs.broken[201] = true
	if _, in, err := mgr.SessionOf(ctx, 202); !errors.Is(err, ErrSessionUnchecked) || in {
		t.Fatalf("unreadable parent: in=%v err=%v, want ErrSessionUnchecked", in, err)
	}
	delete(procs.broken, 201)
	if _, _, err := mgr.SessionOf(ctx, 999); !errors.Is(err, ErrSessionUnchecked) {
		t.Fatalf("gone process: err=%v, want ErrSessionUnchecked", err)
	}
	if _, _, err := mgr.SessionOf(ctx, 0); !errors.Is(err, ErrSessionUnchecked) {
		t.Fatalf("no pid: err=%v, want ErrSessionUnchecked", err)
	}

	// A token-less process of the session cannot mint another session.
	_, err = mgr.Mint(ctx, peerID("alice", 1000, 201), MintRequest{Name: "escape"})
	var mis *MintInSessionError
	if !errors.Is(err, ErrMintRefused) || !errors.As(err, &mis) || mis.SessionID != sid {
		t.Fatalf("mint from the agent: %v, want MintInSessionError for %s", err, sid)
	}

	// scrim run A dies and an unrelated process reuses its PID: its
	// children are no longer the session's.
	procs.kill(200)
	procs.set(Proc{PID: 200, PPID: 100, Start: 99})
	procs.set(Proc{PID: 210, PPID: 200, Start: 100})
	for _, pid := range []int32{200, 210} {
		if _, in, err := mgr.SessionOf(ctx, pid); err != nil || in {
			t.Errorf("pid %d after reuse: in=%v err=%v, want outside", pid, in, err)
		}
	}

	// Once the session ends, nothing is in it.
	if err := mgr.Revoke(ctx, sid, RevokeEnded); err != nil {
		t.Fatal(err)
	}
	procs.broken[202] = true
	if _, in, err := mgr.SessionOf(ctx, 202); err != nil || in {
		t.Fatalf("after revoke: in=%v err=%v, want outside", in, err)
	}
}
