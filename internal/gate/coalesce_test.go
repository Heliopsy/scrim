// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/breakglass"
	pb "github.com/heliopsy/scrim/internal/dataplane/dataplanev1"
	"github.com/heliopsy/scrim/internal/grant"
	"github.com/heliopsy/scrim/internal/notify"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/ratelimit"
	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/state/sqlite"
	"github.com/heliopsy/scrim/internal/stores"
)

// sqliteRig is a gate over the SQLite state backend with a recording
// notifier.
func sqliteRig(t *testing.T, limits *ratelimit.Set) (*Gate, *approval.Service, *notify.Recorder, state.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "state.db"), sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	bg, err := breakglass.New(ctx, st, false)
	if err != nil {
		t.Fatal(err)
	}
	live, err := policy.NewLive(policy.Config{})
	if err != nil {
		t.Fatal(err)
	}
	rec := &notify.Recorder{NotifierName: "rec"}
	apps, err := approval.New(approval.Options{State: st, Notifiers: []notify.Notifier{rec}, Signer: approval.RandomSigner(),
		BreakGlass: bg, Timeout: time.Minute, PollInterval: 5 * time.Millisecond, Limits: limits,
		Grants: func(string) (grant.Limits, policy.GrantSettings) {
			return grant.Limits{Default: 30 * time.Minute, Max: time.Hour}, policy.GrantSettings{}
		}})
	if err != nil {
		t.Fatal(err)
	}
	g := &Gate{Engine: bg.Engine(live), Rules: live, Grants: grant.NewService(st, bg), Approvals: apps, BreakGlass: bg, State: st}
	return g, apps, rec, st
}

func rawConn(port string) policy.Request {
	return policy.Request{Agent: policy.Agent{ID: "dev", Kind: policy.IdentitySession, Session: "s1"}, Action: policy.ActionEgressRaw,
		Ref: stores.MustParseRef("connection://github.com:" + port), GrantRef: stores.MustParseRef("connection://github.com:" + port),
		Host: "github.com"}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func pendingApprovals(t *testing.T, apps *approval.Service) []state.Approval {
	t.Helper()
	ps, err := apps.List(context.Background(), state.ApprovalFilter{Status: state.ApprovalPending})
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

// TestParallelConnectionsShareOneApproval: five connections to the same
// host and port wait on one approval with one notification, and allowing it
// once releases all five.
func TestParallelConnectionsShareOneApproval(t *testing.T) {
	g, apps, rec, _ := sqliteRig(t, nil)
	ctx := context.Background()
	const n = 5
	verdicts := make(chan Verdict, n)
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() { verdicts <- g.Check(ctx, rawConn("22"), Options{Wait: true}) })
	}
	waitFor(t, "one pending approval", func() bool { return len(pendingApprovals(t, apps)) == 1 })
	time.Sleep(100 * time.Millisecond) // let every connection reach the approval
	ps := pendingApprovals(t, apps)
	if len(ps) != 1 {
		t.Fatalf("%d pending approvals for %d connections, want 1", len(ps), n)
	}
	if got := len(rec.Sent()); got != 1 {
		t.Fatalf("%d notifications, want 1", got)
	}
	if _, err := apps.Decide(ctx, ps[0].ID, approval.Decision{Approve: true, By: "alice", Via: "desktop"}); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	close(verdicts)
	for v := range verdicts {
		if !v.Allowed() || v.ApprovalID != ps[0].ID {
			t.Fatalf("connection not released by the one approval: %+v", v)
		}
	}
	if ps := pendingApprovals(t, apps); len(ps) != 0 {
		t.Fatalf("%d approvals left pending", len(ps))
	}
}

// TestConnectionsGivingUpAbandonTheApproval: when every waiting connection
// goes away the approval is no longer pending.
func TestConnectionsGivingUpAbandonTheApproval(t *testing.T) {
	g, apps, rec, _ := sqliteRig(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() { _ = g.Check(ctx, rawConn("22"), Options{Wait: true}) })
	}
	waitFor(t, "one pending approval", func() bool { return len(pendingApprovals(t, apps)) == 1 })
	id := pendingApprovals(t, apps)[0].ID
	cancel()
	wg.Wait()
	a, err := apps.Get(context.Background(), id, "")
	if err != nil {
		t.Fatal(err)
	}
	if a.Status == state.ApprovalPending || a.DecidedBy != approval.AbandonedBy {
		t.Fatalf("approval after every connection left: %s by %q", a.Status, a.DecidedBy)
	}
	waitFor(t, "the notification withdrawn", func() bool { return len(rec.Withdrawn()) == 1 && rec.Withdrawn()[0] == id })
}

// TestAnswerNamesTheApprovalAndANextStep: a refused ask's answer carries
// the approval it waited on and a hint the data plane shows the agent.
func TestAnswerNamesTheApprovalAndANextStep(t *testing.T) {
	g, apps, _, _ := sqliteRig(t, nil)
	ask := &pb.AskRequest{Protocol: uint32(pb.ProtocolVersion_PROTOCOL_VERSION_CURRENT), Id: 1, Request: &pb.PolicyRequest{
		Action: "egress.raw", Ref: "connection://github.com:22", GrantRef: "connection://github.com:22", Host: "github.com",
	}, DeadlineUnixNano: time.Now().Add(100 * time.Millisecond).UnixNano()}
	a := g.Answer(context.Background(), ask)
	if a.Effect != pb.Effect_EFFECT_DENY || a.ApprovalId == "" {
		t.Fatalf("answer %+v", a)
	}
	if !strings.Contains(a.Hint, a.ApprovalId) || !strings.Contains(a.Hint, "scrim approve") {
		t.Fatalf("hint %q names neither the approval nor how to answer it", a.Hint)
	}
	if ps := pendingApprovals(t, apps); len(ps) != 0 {
		t.Fatalf("approval left pending after its only request went away: %+v", ps)
	}
}

// TestRateLimitedAskHasAHint: a request refused by the approvals rate limit
// says so to the agent.
func TestRateLimitedAskHasAHint(t *testing.T) {
	limits := &ratelimit.Set{Limiter: ratelimit.NewLocal(nil), Limits: map[string]ratelimit.Limit{
		ratelimit.ClassApprovals: {Rate: 1, Interval: time.Hour, Burst: 1},
	}}
	g, _, rec, _ := sqliteRig(t, limits)
	ctx := context.Background()
	if v := g.Check(ctx, rawConn("22"), Options{}); v.Status != Pending {
		t.Fatalf("first: %+v", v)
	}
	v := g.Check(ctx, rawConn("2222"), Options{})
	if v.Status != Denied || !strings.Contains(v.Hint, "ratelimit.approvals") {
		t.Fatalf("rate limited: %+v", v)
	}
	waitFor(t, "a rate limit notice", func() bool { return len(rec.Notices()) == 1 })
}
