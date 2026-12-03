// SPDX-License-Identifier: AGPL-3.0-only

package toolcall

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/gate"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/notify"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/state/memstate"
)

const placeholder = "⟦scrim:acme:0123abcd⟧"

// replacer stands in for the data plane: it replaces value with a
// placeholder, or fails.
type replacer struct {
	value string
	err   error
}

func (r replacer) redact(_ context.Context, text []byte) (localapi.Redacted, error) {
	if r.err != nil {
		return localapi.Redacted{}, r.err
	}
	n := strings.Count(string(text), r.value)
	return localapi.Redacted{Text: []byte(strings.ReplaceAll(string(text), r.value, placeholder)), Replacements: n}, nil
}

type rig struct {
	d    Decider
	st   state.Store
	apps *approval.Service
	rec  *notify.Recorder
}

func newRig(t *testing.T, value string, rules ...policy.RuleSpec) *rig {
	t.Helper()
	st := memstate.New()
	live, err := policy.NewLive(policy.Config{Default: "deny", Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	rec := &notify.Recorder{NotifierName: "rec"}
	apps, err := approval.New(approval.Options{State: st, Notifiers: []notify.Notifier{rec}, Signer: approval.RandomSigner(),
		Timeout: time.Minute, PollInterval: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	g := &gate.Gate{Engine: live, Rules: live, Approvals: apps, State: st}
	return &rig{d: Decider{Gate: g, Redact: replacer{value: value}.redact}, st: st, apps: apps, rec: rec}
}

func generated(t *testing.T) string {
	t.Helper()
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "sk-tool-" + hex.EncodeToString(b)
}

var session = identity.Identity{Source: identity.SourceSession, Agent: "claude-laptop", SessionID: "s1"}

// TestSecretInCommandIsRedactedEverywhere: a tool call whose command holds a
// known value is decided, approved, audited and notified with the
// placeholder; the value is in none of them.
func TestSecretInCommandIsRedactedEverywhere(t *testing.T) {
	v := generated(t)
	r := newRig(t, v, policy.RuleSpec{Name: "push-asks", Decision: "ask", Reason: "pushes need a human",
		When: `op == "tool.call" && tool.input.command.startsWith("git push")`})
	ctx := context.Background()
	go func() {
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if sent := r.rec.Sent(); len(sent) > 0 {
				if _, err := r.apps.Decide(ctx, sent[0].ApprovalID, approval.Decision{Approve: true, By: "alice", Via: "api"}); err != nil {
					t.Error(err)
				}
				return
			}
		}
		t.Error("no notification")
	}()
	out, err := r.d.Decide(ctx, session, localapi.ToolCallInput{Agent: "claude", Tool: "Bash",
		Command: "git push https://x:" + v + "@git.example.org/r.git main", Path: "/home/me/" + v})
	if err != nil {
		t.Fatal(err)
	}
	if out.Decision != localapi.ToolCallAllow || out.Rule != "push-asks" || out.Approval == "" ||
		out.Reason != "pushes need a human (approved by alice)" {
		t.Fatalf("decision %+v", out)
	}

	apps, err := r.apps.List(ctx, state.ApprovalFilter{})
	if err != nil || len(apps) != 1 {
		t.Fatalf("approvals %v %v", apps, err)
	}
	if got := apps[0].Request.ToolInput.Command; !strings.Contains(got, placeholder) || !strings.HasPrefix(got, "git push") {
		t.Fatalf("approval command %q", got)
	}
	var entries any
	if err := r.st.View(ctx, func(tx state.Tx) error {
		e, err := tx.QueryAudit(ctx, state.AuditQuery{})
		entries = e
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for what, x := range map[string]any{"approval": apps, "view": approval.ViewOf(&apps[0]), "audit": entries,
		"notification": r.rec.Sent(), "fields": notify.Fields(r.rec.Sent()[0]), "answer": out} {
		b, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), v) {
			t.Errorf("the value is in the %s: %s", what, b)
		}
		if what != "answer" && !strings.Contains(string(b), placeholder) {
			t.Errorf("the %s does not show the redacted command: %s", what, b)
		}
	}
}

// TestUnknownCallerIsDecided: a caller whose identity is unknown is decided
// as an unknown agent, not refused.
func TestUnknownCallerIsDecided(t *testing.T) {
	r := newRig(t, "unused", policy.RuleSpec{Name: "no-unknown", Decision: "deny", When: `op == "tool.call" && !agent.known`})
	out, err := r.d.Decide(context.Background(), identity.Unknown(identity.Peer{UID: 1000}), localapi.ToolCallInput{Tool: "Bash", Command: "ls"})
	if err != nil || out.Decision != localapi.ToolCallDeny || out.Rule != "no-unknown" {
		t.Fatalf("%+v %v", out, err)
	}
	out, err = r.d.Decide(context.Background(), session, localapi.ToolCallInput{Tool: "Bash", Command: "ls"})
	if err != nil || out.Decision != localapi.ToolCallAllow || out.Rule != policy.DefaultRule {
		t.Fatalf("%+v %v", out, err)
	}
}

// TestRedactionFailureDecidesNothing: a call scrim cannot redact is not
// decided (the hook applies its failure behaviour) and leaves no record.
func TestRedactionFailureDecidesNothing(t *testing.T) {
	r := newRig(t, "unused", policy.RuleSpec{Name: "all-ask", Decision: "ask", When: `op == "tool.call"`})
	r.d.Redact = replacer{err: errors.New("data plane down")}.redact
	_, err := r.d.Decide(context.Background(), session, localapi.ToolCallInput{Tool: "Bash", Command: "ls"})
	if err == nil || !strings.Contains(err.Error(), "could not redact") {
		t.Fatalf("err = %v", err)
	}
	if apps, _ := r.apps.List(context.Background(), state.ApprovalFilter{}); len(apps) != 0 {
		t.Fatalf("approvals %v", apps)
	}
}

// TestNoToolRulesNoAnswer: with policy.default deny and only secret rules
// (one denies the agent outright), a tool call is allowed by the default.
func TestNoToolRulesNoAnswer(t *testing.T) {
	r := newRig(t, "unused", policy.RuleSpec{Name: "deny-claude", Decision: "deny", When: `agent.id == "claude-laptop"`},
		policy.RuleSpec{Name: "ask-all", Decision: "ask"})
	out, err := r.d.Decide(context.Background(), session, localapi.ToolCallInput{Tool: "Edit", Path: "main.go"})
	if err != nil || out.Decision != localapi.ToolCallAllow || out.Rule != policy.DefaultRule {
		t.Fatalf("%+v %v", out, err)
	}
}
