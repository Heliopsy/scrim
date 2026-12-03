// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"context"
	"testing"

	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/state"
)

func toolCall(a policy.Agent, tool, command string) policy.Request {
	return policy.Request{Agent: a, Action: policy.ActionToolCall, Tool: tool, ToolInput: policy.ToolInput{Command: command}}
}

// toolRules are the secret rules of the other tests plus tool rules, with
// the shipped default (deny) and a catch-all deny for unknown agents.
var toolRules = policy.Config{Default: "deny", Rules: append(append([]policy.RuleSpec{}, rules.Rules...),
	policy.RuleSpec{Name: "push-asks", Decision: "ask", Reason: "pushes need a human",
		When: `op == "tool.call" && tool.input.command.glob("git push*")`},
	policy.RuleSpec{Name: "no-rm-rf", Decision: "deny", Reason: "no recursive deletes",
		When: `op == "tool.call" && tool.input.command.contains("rm -rf")`},
	policy.RuleSpec{Name: "read-ok", Decision: "allow", When: `op == "tool.call" && tool.name == "Read"`},
)}

// TestToolCallDefaultAllows: a tool call no rule matches goes ahead even
// with policy.default deny, so the hook changes nothing without tool rules.
func TestToolCallDefaultAllows(t *testing.T) {
	r := newRig(t, toolRules)
	ctx := context.Background()
	v := r.g.Check(ctx, toolCall(agentA, "Bash", "git status"), Options{Wait: true})
	if !v.Allowed() || v.Rule != policy.DefaultRule || v.Reason != ReasonToolCallDefault {
		t.Fatalf("default: %+v", v)
	}
	if v := r.g.Check(ctx, toolCall(agentA, "Read", ""), Options{Wait: true}); !v.Allowed() || v.Rule != "read-ok" {
		t.Fatalf("allow rule: %+v", v)
	}
	if v := r.g.Check(ctx, toolCall(agentA, "Bash", "rm -rf /"), Options{Wait: true}); v.Allowed() || v.Rule != "no-rm-rf" || v.Reason != "no recursive deletes" {
		t.Fatalf("deny rule: %+v", v)
	}
	// A rule with no op condition is a secret rule: the catch-all
	// no-unknown does not touch an unknown caller's tool calls.
	if v := r.g.Check(ctx, toolCall(policy.Agent{}, "Bash", "ls"), Options{Wait: true}); !v.Allowed() || v.Rule != policy.DefaultRule {
		t.Fatalf("unknown caller: %+v", v)
	}
}

// TestToolCallsUntouchedBySecretRules: with policy.default deny, no tool
// rule, and broad op-less deny and ask rules, every tool call is allowed by
// the default (the hook then answers nothing).
func TestToolCallsUntouchedBySecretRules(t *testing.T) {
	r := newRig(t, policy.Config{Default: "deny", Rules: []policy.RuleSpec{
		{Name: "deny-agent-a", Decision: "deny", When: `agent.id == "agent-a"`},
		{Name: "ask-all", Decision: "ask"},
	}})
	for _, cmd := range []string{"ls", "git push origin main", "rm -rf build"} {
		v := r.g.Check(context.Background(), toolCall(agentA, "Bash", cmd), Options{Wait: true})
		if !v.Allowed() || v.Rule != policy.DefaultRule || v.ApprovalID != "" {
			t.Fatalf("%s: %+v", cmd, v)
		}
	}
	if v := r.g.Check(context.Background(), inject(agentA, github, "api.github.com", "GET"), Options{}); v.Allowed() {
		t.Fatalf("the secret rule no longer applies: %+v", v)
	}
}

// TestToolCallAskWaitsForApproval: an ask rule holds the call until a human
// decides; approval releases this call only (no grant: a tool call names no
// secret), and the next one asks again.
func TestToolCallAskWaitsForApproval(t *testing.T) {
	r := newRig(t, toolRules)
	ctx := context.Background()
	r.approveNext(t, 1, true)
	v := r.g.Check(ctx, toolCall(agentA, "Bash", "git push origin main"), Options{Wait: true})
	if !v.Allowed() || v.Rule != "push-asks" || v.ApprovalID == "" || v.GrantID != "" {
		t.Fatalf("approved: %+v", v)
	}
	sent := r.rec.Sent()
	if got := sent[0].Summary; got.Action != policy.ActionToolCall || got.ToolInput.Command != "git push origin main" {
		t.Fatalf("notification summary %+v", got)
	}
	r.approveNext(t, 2, false)
	v = r.g.Check(ctx, toolCall(agentA, "Bash", "git push origin main"), Options{Wait: true})
	if v.Allowed() || v.ApprovalState != state.ApprovalDenied {
		t.Fatalf("denied: %+v", v)
	}
}

// TestToolCallBreakGlass: deny-all stops no call the rules let through, but
// an ask cannot raise an approval and is denied.
func TestToolCallBreakGlass(t *testing.T) {
	r := newRig(t, toolRules)
	ctx := context.Background()
	if err := r.bg.Engage(ctx, "oncall", "drill"); err != nil {
		t.Fatal(err)
	}
	if v := r.g.Check(ctx, toolCall(agentA, "Bash", "ls"), Options{Wait: true}); !v.Allowed() {
		t.Fatalf("default under break-glass: %+v", v)
	}
	if v := r.g.Check(ctx, toolCall(agentA, "Bash", "rm -rf x"), Options{Wait: true}); v.Allowed() || v.Rule != "no-rm-rf" {
		t.Fatalf("deny under break-glass: %+v", v)
	}
	v := r.g.Check(ctx, toolCall(agentA, "Bash", "git push"), Options{Wait: true})
	if v.Allowed() || v.Reason != ReasonToolCallBreakGlass || v.ApprovalID != "" {
		t.Fatalf("ask under break-glass: %+v", v)
	}
}
