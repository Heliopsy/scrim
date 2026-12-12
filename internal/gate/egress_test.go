// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"context"
	"errors"
	"testing"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/grant"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/stores"
)

var (
	pgPassword = stores.MustParseRef("project://home/u/app/.env#PGPASSWORD")
	pgPrint    = stores.MustParseRef("value://0123456789abcdef0123456789abcdef")
)

func egress(a policy.Agent, host string) policy.Request {
	return policy.Request{Agent: a, Action: policy.ActionEgress, Ref: pgPassword, GrantRef: pgPrint, Host: host, Method: "POST"}
}

// pending returns the approval Check raised for req without waiting.
func (r *rig) pending(t *testing.T, req policy.Request) string {
	t.Helper()
	v := r.g.Check(context.Background(), req, Options{})
	if v.Status != Pending || v.ApprovalID == "" {
		t.Fatalf("want a pending approval, got %+v", v)
	}
	return v.ApprovalID
}

func TestEgressWithoutRuleAsksWhateverTheDefault(t *testing.T) {
	r := newRig(t, policy.Config{Default: "allow"})
	ctx := context.Background()
	id := r.pending(t, egress(agentA, "paste.example"))
	a, err := r.apps.Get(ctx, id, "")
	if err != nil || a.Reason != ReasonEgressDefault {
		t.Fatalf("approval %+v, %v", a, err)
	}

	// Allow once: released, no grant, the next request asks again.
	out, err := r.apps.Decide(ctx, id, approval.Decision{Approve: true, By: "alice", Via: "terminal"})
	if err != nil || out.Grant != nil {
		t.Fatalf("allow once: %+v, %v", out, err)
	}
	r.pending(t, egress(agentA, "paste.example"))
}

func TestEgressAlwaysLeavesAGrantWithoutExpiry(t *testing.T) {
	r := newRig(t, policy.Config{})
	ctx := context.Background()
	id := r.pending(t, egress(agentA, "paste.example"))
	out, err := r.apps.Decide(ctx, id, approval.Decision{Approve: true, By: "alice", Via: "api", Always: true})
	if err != nil || out.Grant == nil {
		t.Fatalf("always: %+v, %v", out, err)
	}
	if out.Grant.Ref != pgPrint || !out.Grant.ExpiresAt.Equal(grant.NoExpiry) || len(out.Grant.Scope.Hosts) != 1 {
		t.Fatalf("grant %+v", out.Grant)
	}

	// The same value under another reference, toward the same host: covered.
	other := egress(agentA, "paste.example")
	other.Ref = stores.MustParseRef("project://home/u/other/.env#DB")
	if v := r.g.Check(ctx, other, Options{}); !v.Allowed() || v.GrantID != out.Grant.ID {
		t.Fatalf("same value: %+v", v)
	}
	// Another host or another agent: asked again.
	r.pending(t, egress(agentA, "gist.example"))
	r.pending(t, egress(agentB, "paste.example"))
}

func TestEgressRulesAndBreakGlass(t *testing.T) {
	r := newRig(t, policy.Config{Rules: []policy.RuleSpec{
		{Name: "pg-to-db", Decision: "allow", When: `op == "egress" && dest.host == "db.example"`},
		{Name: "no-paste", Decision: "deny", When: `op == "egress" && dest.host == "paste.example"`},
	}})
	ctx := context.Background()
	if v := r.g.Check(ctx, egress(agentA, "db.example"), Options{}); !v.Allowed() || v.Rule != "pg-to-db" {
		t.Fatalf("allow rule: %+v", v)
	}
	if v := r.g.Check(ctx, egress(agentA, "paste.example"), Options{}); v.Status != Denied || v.Rule != "no-paste" {
		t.Fatalf("deny rule: %+v", v)
	}
	if err := r.bg.Engage(ctx, "ops", "test"); err != nil {
		t.Fatal(err)
	}
	if v := r.g.Check(ctx, egress(agentA, "other.example"), Options{}); v.Status != Denied {
		t.Fatalf("break-glass: %+v", v)
	}
}

func TestAlwaysIsForEgressOnly(t *testing.T) {
	r := newRig(t, rules)
	ctx := context.Background()
	id := r.pending(t, inject(agentA, hetzner, "api.hetzner.cloud", "DELETE"))
	_, err := r.apps.Decide(ctx, id, approval.Decision{Approve: true, By: "alice", Via: "api", Always: true})
	if !errors.Is(err, approval.ErrAlwaysUnsupported) {
		t.Fatalf("always on inject: %v", err)
	}
}

// TestAlwaysWithoutGrantIsRefused covers "Always never degrades to allow
// once": when no grant can be left (no known agent identity), "always" is
// refused with the reason and the approval stays pending, so the approver
// can still allow it once or deny it.
func TestAlwaysWithoutGrantIsRefused(t *testing.T) {
	r := newRig(t, policy.Config{})
	ctx := context.Background()
	id := r.pending(t, egress(policy.Agent{}, "paste.example"))
	_, err := r.apps.Decide(ctx, id, approval.Decision{Approve: true, By: "alice", Via: "api", Always: true})
	if !errors.Is(err, approval.ErrAlwaysNoGrant) || !errors.Is(err, grant.ErrNoIdentity) {
		t.Fatalf("always without identity: %v", err)
	}
	a, err := r.apps.Get(ctx, id, "")
	if err != nil || a.Status != state.ApprovalPending {
		t.Fatalf("approval after refused always: %+v, %v", a, err)
	}
	if out, err := r.apps.Decide(ctx, id, approval.Decision{Approve: true, By: "alice", Via: "api"}); err != nil || out.Grant != nil {
		t.Fatalf("allow once after refused always: %+v, %v", out, err)
	}
}

func TestEgressRawAsksAndAlwaysCoversTheConnection(t *testing.T) {
	r := newRig(t, policy.Config{Rules: []policy.RuleSpec{
		{Name: "forge-ssh", Decision: "allow", When: `op == "egress.raw" && secret.ref == "connection://git.example:22"`},
	}})
	ctx := context.Background()
	raw := func(host string, port string) policy.Request {
		ref := stores.MustParseRef("connection://" + host + ":" + port)
		return policy.Request{Agent: agentA, Action: policy.ActionEgressRaw, Ref: ref, GrantRef: ref, Host: host}
	}
	if v := r.g.Check(ctx, raw("git.example", "22"), Options{}); !v.Allowed() || v.Rule != "forge-ssh" {
		t.Fatalf("rule: %+v", v)
	}
	id := r.pending(t, raw("db.example", "5432"))
	out, err := r.apps.Decide(ctx, id, approval.Decision{Approve: true, By: "alice", Via: "api", Always: true})
	if err != nil || out.Grant == nil || !out.Grant.ExpiresAt.Equal(grant.NoExpiry) {
		t.Fatalf("always: %+v, %v", out, err)
	}
	if v := r.g.Check(ctx, raw("db.example", "5432"), Options{}); !v.Allowed() || v.GrantID != out.Grant.ID {
		t.Fatalf("covered: %+v", v)
	}
	// Another port of the same host is another connection.
	r.pending(t, raw("db.example", "6379"))
}
