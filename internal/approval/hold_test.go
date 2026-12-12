// SPDX-License-Identifier: AGPL-3.0-only

package approval

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/breakglass"
	"github.com/heliopsy/scrim/internal/grant"
	"github.com/heliopsy/scrim/internal/notify"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/ratelimit"
	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/state/sqlite"
	"github.com/heliopsy/scrim/internal/stores"
)

// sqliteFixture is newFixture over the SQLite state backend, the production
// default, with a raw egress request (a connection scrim cannot read).
func sqliteFixture(t *testing.T, mutate ...func(*Options)) *fixture {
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
	rec := &notify.Recorder{NotifierName: "rec"}
	o := Options{
		State: st, Notifiers: []notify.Notifier{rec}, Signer: RandomSigner(), BreakGlass: bg,
		Timeout: time.Minute, PollInterval: 5 * time.Millisecond,
		Grants: func(string) (grant.Limits, policy.GrantSettings) {
			return grant.Limits{Default: 30 * time.Minute, Max: time.Hour}, policy.GrantSettings{}
		},
	}
	for _, m := range mutate {
		m(&o)
	}
	svc, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{
		st: st, svc: svc, rec: rec, bg: bg, ctx: ctx, opts: o,
		req: policy.Request{Agent: policy.Agent{ID: "usr", Kind: policy.IdentitySession, Session: "s1"},
			Action: policy.ActionEgressRaw, Ref: stores.MustParseRef("connection://github.com:22"), Host: "github.com"},
		dec: policy.Decision{Effect: policy.Ask, Rule: "default", Reason: "egress needs a human"},
	}
}

func (f *fixture) pending(t *testing.T) []state.Approval {
	t.Helper()
	ps, err := f.svc.List(f.ctx, state.ApprovalFilter{Status: state.ApprovalPending})
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestHoldCoalescesIdenticalRequests covers "Identical requests share one
// approval": five connections to the same host and port wait on one
// approval with one notification, and allowing it once releases all five.
func TestHoldCoalescesIdenticalRequests(t *testing.T) {
	f := sqliteFixture(t)
	const n = 5
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []state.Approval
		ids     = map[string]bool{}
	)
	ready := make(chan struct{}, n)
	for range n {
		wg.Go(func() {
			h, err := f.svc.Hold(f.ctx, Request{Policy: f.req, Decision: f.dec})
			if err != nil {
				t.Error(err)
				ready <- struct{}{}
				return
			}
			defer h.Release()
			mu.Lock()
			ids[h.Approval.ID] = true
			mu.Unlock()
			ready <- struct{}{}
			a, err := h.Wait(f.ctx)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			results = append(results, a)
			mu.Unlock()
		})
	}
	for range n {
		<-ready
	}
	if len(ids) != 1 {
		t.Fatalf("%d approvals for %d identical requests, want 1", len(ids), n)
	}
	if ps := f.pending(t); len(ps) != 1 {
		t.Fatalf("%d pending approvals stored, want 1", len(ps))
	}
	sent := f.sent(t, 1)
	time.Sleep(50 * time.Millisecond)
	if got := len(f.rec.Sent()); got != 1 {
		t.Fatalf("%d notifications, want 1", got)
	}
	if _, err := f.svc.Decide(f.ctx, sent[0].ApprovalID, Decision{Approve: true, By: "alice", Via: "terminal"}); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if len(results) != n {
		t.Fatalf("%d of %d waiters released", len(results), n)
	}
	for _, a := range results {
		if a.Status != state.ApprovalApproved {
			t.Fatalf("waiter got %s", a.Status)
		}
	}
}

// TestHoldKeepsDifferentRequestsApart: another port, another agent session
// or another action is a separate approval.
func TestHoldKeepsDifferentRequestsApart(t *testing.T) {
	f := sqliteFixture(t)
	a, err := f.svc.Hold(f.ctx, Request{Policy: f.req, Decision: f.dec})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Release()
	other := f.req
	other.Ref = stores.MustParseRef("connection://github.com:443")
	b, err := f.svc.Hold(f.ctx, Request{Policy: other, Decision: f.dec})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Release()
	sess := f.req
	sess.Agent.Session = "s2"
	c, err := f.svc.Hold(f.ctx, Request{Policy: sess, Decision: f.dec})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	if a.Approval.ID == b.Approval.ID || a.Approval.ID == c.Approval.ID || b.Approval.ID == c.Approval.ID {
		t.Fatal("different requests share an approval")
	}
}

// TestLastWaiterLeavingAbandons covers "An approval nobody waits on is
// abandoned": while one request still waits the approval stays pending;
// when the last leaves it is no longer pending, the notification is
// withdrawn, and deciding it is refused.
func TestLastWaiterLeavingAbandons(t *testing.T) {
	f := sqliteFixture(t)
	h1, err := f.svc.Hold(f.ctx, Request{Policy: f.req, Decision: f.dec})
	if err != nil {
		t.Fatal(err)
	}
	h2, err := f.svc.Hold(f.ctx, Request{Policy: f.req, Decision: f.dec})
	if err != nil {
		t.Fatal(err)
	}
	if h1.Approval.ID != h2.Approval.ID {
		t.Fatal("identical requests got two approvals")
	}
	id := h1.Approval.ID
	h1.Release()
	h1.Release() // idempotent
	if ps := f.pending(t); len(ps) != 1 {
		t.Fatalf("approval left pending while a request still waits: %d pending", len(ps))
	}
	h2.Release()
	a, err := f.svc.Get(f.ctx, id, "")
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != state.ApprovalExpired || a.DecidedBy != AbandonedBy {
		t.Fatalf("after the last waiter left: %s by %q", a.Status, a.DecidedBy)
	}
	if _, err := f.svc.Decide(f.ctx, id, Decision{Approve: true, By: "alice", Via: "terminal"}); !errors.Is(err, ErrSettled) {
		t.Fatalf("deciding an abandoned approval = %v, want ErrSettled", err)
	}
	eventually(t, "the notification withdrawn", func() bool { return len(f.rec.Withdrawn()) == 1 })
	var found bool
	_ = f.st.View(f.ctx, func(tx state.Tx) error {
		es, _ := tx.QueryAudit(f.ctx, state.AuditQuery{Action: ActionAbandoned})
		found = len(es) == 1 && es[0].Subject == id
		return nil
	})
	if !found {
		t.Fatal("no approval.abandoned audit entry")
	}
	// A new identical request asks again.
	h3, err := f.svc.Hold(f.ctx, Request{Policy: f.req, Decision: f.dec})
	if err != nil {
		t.Fatal(err)
	}
	defer h3.Release()
	if h3.Approval.ID == id {
		t.Fatal("a new request joined an abandoned approval")
	}
}

// TestSettledApprovalIsWithdrawn: every way an approval leaves pending
// withdraws its notifications.
func TestSettledApprovalIsWithdrawn(t *testing.T) {
	f := sqliteFixture(t, func(o *Options) { o.Timeout = 50 * time.Millisecond })
	decided := f.create(t)
	if _, err := f.svc.Decide(f.ctx, decided.ID, Decision{Approve: false, By: "alice", Via: "terminal"}); err != nil {
		t.Fatal(err)
	}
	expired := f.create(t)
	if _, err := f.svc.Wait(f.ctx, expired.ID); err != nil {
		t.Fatal(err)
	}
	eventually(t, "both notifications withdrawn", func() bool {
		w := f.rec.Withdrawn()
		return len(w) == 2 && w[0] == decided.ID && w[1] == expired.ID
	})
}

// TestRateLimitedAskNotifiesOnce covers "Refused approval requests are
// announced": the first approval request refused by the rate limit shows
// one notice naming the limit; further refusals stay quiet.
func TestRateLimitedAskNotifiesOnce(t *testing.T) {
	limits := &ratelimit.Set{Limiter: ratelimit.NewLocal(nil), Limits: map[string]ratelimit.Limit{
		ratelimit.ClassApprovals: {Rate: 1, Interval: time.Hour, Burst: 1},
	}}
	f := sqliteFixture(t, func(o *Options) { o.Limits = limits })
	f.create(t)
	for i := range 3 {
		other := f.req
		other.Ref = stores.MustParseRef("connection://github.com:" + string(rune('1'+i)) + "22")
		_, err := f.svc.Create(f.ctx, Request{Policy: other, Decision: f.dec})
		var limited *ratelimit.LimitedError
		if !errors.As(err, &limited) {
			t.Fatalf("request %d: %v, want rate limited", i, err)
		}
	}
	eventually(t, "a notice", func() bool { return len(f.rec.Notices()) >= 1 })
	time.Sleep(50 * time.Millisecond)
	ns := f.rec.Notices()
	if len(ns) != 1 {
		t.Fatalf("%d notices, want 1", len(ns))
	}
	for _, want := range []string{"ratelimit.approvals", "refused"} {
		if !containsFold(ns[0].Title+" "+ns[0].Body, want) {
			t.Fatalf("notice %+v does not mention %q", ns[0], want)
		}
	}
}

// TestDefaultTimeoutBelowBashTimeout: approvals.timeout defaults below
// Claude Code's two-minute Bash tool timeout, so an answer given at the
// last moment still reaches the waiting command.
func TestDefaultTimeoutBelowBashTimeout(t *testing.T) {
	if d := Timeout.Setting().Default.(time.Duration); d != 90*time.Second {
		t.Fatalf("approvals.timeout default = %s, want 90s", d)
	}
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

// gatedViews is a state store whose next View, once armed, signals entered
// and waits for proceed before running: it holds a joining request between
// counting itself as a waiter and reading the approval.
type gatedViews struct {
	state.Store
	mu      sync.Mutex
	armed   bool
	entered chan struct{}
	proceed chan struct{}
}

func (g *gatedViews) View(ctx context.Context, fn func(state.Tx) error) error {
	g.mu.Lock()
	armed := g.armed
	g.armed = false
	g.mu.Unlock()
	if armed {
		close(g.entered)
		<-g.proceed
	}
	return g.Store.View(ctx, fn)
}

// TestJoinerGivingUpLastAbandons: a request that counted itself on a
// pending approval and then gave up before joining (its context ended)
// abandons the approval when the others already left, like any last
// waiter, and does not unshare it while others still wait.
func TestJoinerGivingUpLastAbandons(t *testing.T) {
	g := &gatedViews{entered: make(chan struct{}), proceed: make(chan struct{})}
	f := sqliteFixture(t, func(o *Options) { g.Store = o.State; o.State = g })
	h1, err := f.svc.Hold(f.ctx, Request{Policy: f.req, Decision: f.dec})
	if err != nil {
		t.Fatal(err)
	}
	id := h1.Approval.ID
	ctx, cancel := context.WithCancel(f.ctx)
	g.mu.Lock()
	g.armed = true
	g.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		h, err := f.svc.Hold(ctx, Request{Policy: f.req, Decision: f.dec})
		if err == nil {
			h.Release()
		}
		done <- err
	}()
	<-g.entered
	cancel()
	h1.Release() // the first request leaves while the second is between counting and joining
	if ps := f.pending(t); len(ps) != 1 {
		t.Fatalf("approval settled while a request was still joining: %d pending", len(ps))
	}
	close(g.proceed)
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("hold with an ended context = %v, want context.Canceled", err)
	}
	a, err := f.svc.Get(f.ctx, id, "")
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != state.ApprovalExpired || a.DecidedBy != AbandonedBy {
		t.Fatalf("after every request left: %s by %q", a.Status, a.DecidedBy)
	}
	if ps := f.pending(t); len(ps) != 0 {
		t.Fatalf("%d approvals pending after every request left", len(ps))
	}
}

// TestJoinerGivingUpKeepsTheApprovalShared: a request that gives up while
// joining leaves the approval shared for those still waiting on it.
func TestJoinerGivingUpKeepsTheApprovalShared(t *testing.T) {
	f := sqliteFixture(t)
	h1, err := f.svc.Hold(f.ctx, Request{Policy: f.req, Decision: f.dec})
	if err != nil {
		t.Fatal(err)
	}
	defer h1.Release()
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if h, err := f.svc.Hold(ctx, Request{Policy: f.req, Decision: f.dec}); err == nil {
		h.Release()
	}
	h3, err := f.svc.Hold(f.ctx, Request{Policy: f.req, Decision: f.dec})
	if err != nil {
		t.Fatal(err)
	}
	defer h3.Release()
	if h3.Approval.ID != h1.Approval.ID || !h3.Joined {
		t.Fatalf("a request after one gave up asked again (%s, joined %v), want it to join %s", h3.Approval.ID, h3.Joined, h1.Approval.ID)
	}
	if ps := f.pending(t); len(ps) != 1 {
		t.Fatalf("%d pending approvals, want 1", len(ps))
	}
}
