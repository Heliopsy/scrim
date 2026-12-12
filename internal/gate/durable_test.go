// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/breakglass"
	"github.com/heliopsy/scrim/internal/grant"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/state/postgres"
	"github.com/heliopsy/scrim/internal/state/sqlite"
	"github.com/heliopsy/scrim/internal/stores"
	"github.com/heliopsy/scrim/internal/testing/pgtest"
)

// durableGate opens the SQLite file at path and builds a gate over it, the
// way a restarted scrim would.
func durableGate(t *testing.T, path string) (*Gate, *approval.Service, *breakglass.Switch, state.Store) {
	t.Helper()
	st, err := sqlite.Open(context.Background(), path, sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return startGate(t, st)
}

// startGate migrates st and builds a gate over it, then runs the approval
// recovery the daemon runs when it starts (app.RunPolicy).
func startGate(t *testing.T, st state.Store) (*Gate, *approval.Service, *breakglass.Switch, state.Store) {
	t.Helper()
	ctx := context.Background()
	started := time.Now()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	bg, err := breakglass.New(ctx, st, false)
	if err != nil {
		t.Fatal(err)
	}
	live, err := policy.NewLive(rules)
	if err != nil {
		t.Fatal(err)
	}
	apps, err := approval.New(approval.Options{State: st, Signer: approval.RandomSigner(), BreakGlass: bg,
		Timeout: time.Minute, PollInterval: 5 * time.Millisecond,
		Grants: func(rule string) (grant.Limits, policy.GrantSettings) {
			r, _ := live.Rule(rule)
			return grant.Limits{Default: 30 * time.Minute, Max: time.Hour}, r.Grant
		}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := apps.Recover(ctx, started); err != nil {
		t.Fatal(err)
	}
	g := &Gate{Engine: bg.Engine(live), Rules: live, Grants: grant.NewService(st, bg), Approvals: apps, BreakGlass: bg, State: st}
	return g, apps, bg, st
}

// TestRestartWithSQLite covers "Restart with SQLite": a grant and the
// deny-all switch survive a restart, and an approval still pending when the
// process stopped is expired by the next one, since no other process can
// hold the request it was for ("Pending approvals do not outlive a
// single-process restart").
func TestRestartWithSQLite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	testRestart(t, func() (*Gate, *approval.Service, *breakglass.Switch, state.Store) { return durableGate(t, path) }, false)
}

// TestRestartWithPostgres covers "Restart with a shared backend": with
// PostgreSQL the pending approval survives the restart and can still be
// decided, because another replica may be holding the request.
func TestRestartWithPostgres(t *testing.T) {
	dsn := pgtest.FreshDSN(t)
	testRestart(t, func() (*Gate, *approval.Service, *breakglass.Switch, state.Store) {
		st, err := postgres.Open(context.Background(), secret.FromString(dsn), postgres.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return startGate(t, st)
	}, true)
}

func testRestart(t *testing.T, open func() (*Gate, *approval.Service, *breakglass.Switch, state.Store), pendingSurvives bool) {
	t.Helper()
	ctx := context.Background()
	g, apps, _, st := open()
	req := inject(agentA, hetzner, "api.hetzner.cloud", "DELETE")
	v := g.Check(ctx, req, Options{})
	if v.Status != Pending {
		t.Fatalf("%+v", v)
	}
	if _, err := apps.Decide(ctx, v.ApprovalID, approval.Decision{Approve: true, By: "alice", Via: "terminal"}); err != nil {
		t.Fatal(err)
	}
	other := g.Check(ctx, inject(agentA, github, "api.github.com", "POST"), Options{})
	if other.Status != Pending {
		t.Fatalf("%+v", other)
	}
	_ = st.Close()

	g, apps, bg, st := open()
	defer func() { _ = st.Close() }()
	if v := g.Check(ctx, req, Options{}); !v.Allowed() || v.GrantID == "" {
		t.Fatalf("grant lost on restart: %+v", v)
	}
	got, err := apps.Get(ctx, other.ApprovalID, "")
	if err != nil {
		t.Fatal(err)
	}
	_, decideErr := apps.Decide(ctx, other.ApprovalID, approval.Decision{Approve: true, By: "bob", Via: "terminal"})
	if pendingSurvives {
		if got.Status != state.ApprovalPending || decideErr != nil {
			t.Fatalf("pending approval lost on restart: %s, %v", got.Status, decideErr)
		}
	} else {
		if got.Status != state.ApprovalExpired {
			t.Fatalf("approval left pending by the previous process is %s after restart, want expired", got.Status)
		}
		if !errors.Is(decideErr, approval.ErrSettled) {
			t.Fatalf("approval left by the previous process answered after restart: %v", decideErr)
		}
	}
	if err := bg.Engage(ctx, "oncall", "drill"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	g, _, bg, st = open()
	defer func() { _ = st.Close() }()
	if !bg.Active() {
		t.Fatal("deny-all lost on restart")
	}
	if v := g.Check(ctx, req, Options{}); v.Allowed() {
		t.Fatalf("allowed under deny-all after restart: %+v", v)
	}
}

// TestEgressRawAlwaysWithSQLite covers "Always answers apply to later
// sessions": an "always" answer to a connection scrim cannot read leaves a
// grant the SQLite backend keeps usable, which covers the same user's later
// `scrim run` sessions toward the same host and port, across a restart, until
// it is revoked. Its expiry used to wrap to 1816 in SQLite, so the grant was
// expired the moment it was stored and every new connection asked again.
func TestEgressRawAlwaysWithSQLite(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	ref := stores.MustParseRef("connection://git.example.org:2222")
	raw := func(session string) policy.Request {
		a := policy.Agent{ID: "usr015", Kind: policy.IdentitySession, Session: session}
		return policy.Request{Agent: a, Action: policy.ActionEgressRaw, Ref: ref, GrantRef: ref, Host: "git.example.org"}
	}
	g, apps, _, st := durableGate(t, path)
	v := g.Check(ctx, raw("s1"), Options{})
	if v.Status != Pending {
		t.Fatalf("first connection: %+v", v)
	}
	out, err := apps.Decide(ctx, v.ApprovalID, approval.Decision{Approve: true, Always: true, By: "desktop:usr015", Via: "desktop"})
	if err != nil || out.Grant == nil {
		t.Fatalf("always: %+v, %v", out, err)
	}
	if v := g.Check(ctx, raw("s1"), Options{}); !v.Allowed() || v.GrantID != out.Grant.ID {
		t.Fatalf("same session: %+v", v)
	}
	_ = st.Close()

	g, _, bg, st := durableGate(t, path)
	defer func() { _ = st.Close() }()
	if v := g.Check(ctx, raw("s2"), Options{}); !v.Allowed() || v.GrantID != out.Grant.ID {
		t.Fatalf("later session after a restart: %+v", v)
	}
	grants := grant.NewService(st, bg)
	active, err := grants.List(ctx, "", true)
	if err != nil || len(active) != 1 || active[0].ID != out.Grant.ID || active[0].ExpiresAt.Before(grant.NoExpiry) {
		t.Fatalf("active grants: %+v, %v", active, err)
	}
	if err := grants.Revoke(ctx, out.Grant.ID, "operator", "test"); err != nil {
		t.Fatal(err)
	}
	if v := g.Check(ctx, raw("s3"), Options{}); v.Status != Pending {
		t.Fatalf("after revoke: %+v", v)
	}
}
