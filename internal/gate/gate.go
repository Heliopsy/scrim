// SPDX-License-Identifier: AGPL-3.0-only

// Package gate is the control plane's single decision path (design D7):
// every injection, store write, generation, capture, exec and tool call the
// control plane handles, and every "ask" the data plane sends, goes through
// [Gate.Check]:
//
//  1. break-glass deny-all: deny;
//  2. policy rules: deny stays deny;
//  3. allow: proceed, and leave a grant behind when the rule has a grant TTL;
//  4. ask: a grant that covers the request lets it through; otherwise an
//     approval is created and, in blocking mode, waited for. Approved
//     proceeds; denied, expired, cancelled or any error denies.
//
// A provider request (`llm.forward`) is the exception the data plane makes
// too: neither break-glass nor the default decision stops it, only a deny
// rule or an ask rule that is not approved ([Gate.checkForward]).
//
// An agent's own tool call (`tool.call`, from its PreToolUse hook) is the
// other exception: only tool rules decide it and no match lets it through, so a scrim without
// tool rules changes nothing; a deny rule refuses it and an ask rule holds
// it for an approval ([Gate.checkToolCall]).
//
// Every outcome is audited. Errors always deny.
package gate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"time"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/audit"
	"github.com/heliopsy/scrim/internal/breakglass"
	"github.com/heliopsy/scrim/internal/grant"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/ratelimit"
	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/stores"
)

// ActionDecision is the audit action of a decision entry.
const ActionDecision = "decision"

// RuleLookup returns a rule's settings by name; [policy.Live] implements it.
type RuleLookup interface {
	Rule(name string) (policy.RuleSpec, bool)
}

// Gate combines policy, grants, approvals and break-glass.
type Gate struct {
	Engine     policy.Engine
	Rules      RuleLookup
	Grants     *grant.Service
	Approvals  *approval.Service
	BreakGlass *breakglass.Switch
	State      state.Store
	// Limits returns grant limits for a rule's grant settings.
	Limits func(policy.GrantSettings) grant.Limits
	// Callers resolves who sent a request the data plane asks about
	// ([Gate.Answer]); nil evaluates every such caller as unknown.
	Callers *identity.Resolver
	// StoreAccess, when set, checks that the caller's own store identity
	// may use a secret scrim's rules allowed it to use ([Gate.Answer]).
	StoreAccess StoreAccess
	// Labels, when set, gives a request that names a secret but carries no
	// secret labels the labels policy sees for it (store-native, store.*
	// and derived). An error marks the labels unknown: rules that read them
	// count as erroring, so deny and ask rules match, and the error is
	// recorded in the decision's audit entry.
	Labels func(context.Context, stores.Ref) (map[string]string, error)
	Log    *slog.Logger
	Now    func() time.Time
}

// Status is the outcome of a check.
type Status string

// Statuses.
const (
	Allowed Status = "allowed"
	Denied  Status = "denied"
	// Pending: an approval was created and the caller asked not to wait.
	Pending Status = "pending"
)

// Verdict is what the caller does.
type Verdict struct {
	Status Status
	Rule   string
	Reason string
	// GrantID is the grant that allowed the request or was created by it.
	GrantID       string
	GrantExpires  time.Time
	ApprovalID    string
	ApprovalState state.ApprovalStatus
	// Hint is one line for the agent on what to do next after a refusal
	// that involved an approval. Never a value.
	Hint string
}

// Allowed reports whether the operation may proceed now.
func (v Verdict) Allowed() bool { return v.Status == Allowed }

// Options select how one check behaves.
type Options struct {
	// Wait blocks on an approval until it is settled. Without it an ask
	// returns Pending with the approval ID (MCP secret_request).
	Wait bool
	// RequestID correlates audit entries with logs and traces.
	RequestID string
	// Attrs are added to the decision's audit entry (how the caller was
	// identified, for example). Metadata only, never a value.
	Attrs map[string]string
	// Confirm, when set, runs after the rules allowed the operation and
	// before it is audited; an error turns the allow into a deny (the
	// store refusing the agent's own identity). Scrim's rules run first, so
	// a request they deny never reaches the store.
	Confirm func(context.Context) error
}

// Check decides req. It never returns an error: failures deny and are
// logged. A decision that cannot be audited is refused, so nothing proceeds
// unaudited.
func (g *Gate) Check(ctx context.Context, req policy.Request, o Options) Verdict {
	req, o = g.withLabels(ctx, req, o)
	v := g.check(ctx, req, o)
	if v.Status == Allowed && o.Confirm != nil {
		if err := o.Confirm(ctx); err != nil {
			v = Verdict{Status: Denied, Rule: v.Rule, Reason: "refused by the agent's store identity: " + err.Error(), ApprovalID: v.ApprovalID}
		}
	}
	if err := g.record(ctx, req, v, o); err != nil && v.Status != Denied {
		g.logErr("decision could not be audited; refusing", err)
		return Verdict{Status: Denied, Rule: v.Rule, Reason: "decision could not be audited", ApprovalID: v.ApprovalID}
	}
	return v
}

// withLabels fills req.SecretLabels from g.Labels when the request names a
// secret and carries none (the data plane sends the labels its snapshot
// holds, so its asks are evaluated on what it decided on). The user's own
// ssh keys are in no store and have no labels.
func (g *Gate) withLabels(ctx context.Context, req policy.Request, o Options) (policy.Request, Options) {
	if g.Labels == nil || len(req.SecretLabels) != 0 || req.Ref.IsZero() || req.SSH.Source == policy.SSHSourceUser {
		return req, o
	}
	l, err := g.Labels(ctx, req.Ref)
	req.SecretLabels = l
	if err != nil {
		req.SecretLabelsUnknown = true
		attrs := make(map[string]string, len(o.Attrs)+1)
		maps.Copy(attrs, o.Attrs)
		attrs["secret_labels"] = "unknown: " + err.Error()
		o.Attrs = attrs
		g.logErr("secret labels could not be read; rules on them count as matching", err)
	}
	return req, o
}

func (g *Gate) check(ctx context.Context, req policy.Request, o Options) Verdict {
	switch req.Action {
	case policy.ActionForward:
		return g.checkForward(ctx, req, o)
	case policy.ActionToolCall:
		return g.checkToolCall(ctx, req, o)
	case policy.ActionEgress, policy.ActionEgressRaw:
		return g.checkEgress(ctx, req, o)
	}
	if g.BreakGlass != nil && g.BreakGlass.Active() {
		return Verdict{Status: Denied, Rule: "break-glass", Reason: breakglass.ErrActive.Error()}
	}
	d, err := g.Engine.Decide(ctx, req)
	if err != nil {
		g.logErr("policy evaluation failed; denying", err)
		return Verdict{Status: Denied, Rule: d.Rule, Reason: "policy evaluation failed"}
	}
	switch d.Effect {
	case policy.Allow:
		v := Verdict{Status: Allowed, Rule: d.Rule, Reason: d.Reason}
		if d.GrantTTL > 0 {
			g.allowWithDuration(ctx, req, d, &v)
		}
		return v
	case policy.Ask:
		return g.ask(ctx, req, d, o)
	default:
		return Verdict{Status: Denied, Rule: d.Rule, Reason: d.Reason}
	}
}

// Reasons a provider request goes through without a rule allowing it.
const (
	ReasonForwardDefault    = "provider requests are not stopped by the default decision"
	ReasonForwardBreakGlass = "break-glass deny-all does not stop provider requests"
)

// checkForward decides an `llm.forward` request with the data plane's
// semantics (specs/policy-approvals "Provider requests are not stopped by the
// default"): only a deny rule that matches refuses it, an ask rule raises an
// approval, and neither the default decision nor break-glass stops it, since
// the request is redacted whatever the rules say.
func (g *Gate) checkForward(ctx context.Context, req policy.Request, o Options) Verdict {
	if g.BreakGlass != nil && g.BreakGlass.Active() {
		return Verdict{Status: Allowed, Reason: ReasonForwardBreakGlass}
	}
	d, err := g.Engine.Decide(ctx, req)
	if err != nil {
		g.logErr("policy evaluation failed; denying", err)
		return Verdict{Status: Denied, Rule: d.Rule, Reason: "policy evaluation failed"}
	}
	if d.Rule == policy.DefaultRule {
		return Verdict{Status: Allowed, Rule: d.Rule, Reason: ReasonForwardDefault}
	}
	switch d.Effect {
	case policy.Allow:
		v := Verdict{Status: Allowed, Rule: d.Rule, Reason: d.Reason}
		if d.GrantTTL > 0 {
			g.allowWithDuration(ctx, req, d, &v)
		}
		return v
	case policy.Ask:
		return g.ask(ctx, req, d, o)
	default:
		return Verdict{Status: Denied, Rule: d.Rule, Reason: d.Reason}
	}
}

// Reasons for tool calls (specs/policy-approvals "Agent tool calls are
// decided by tool rules").
const (
	ReasonToolCallDefault    = policy.ReasonNoToolRule
	ReasonToolCallBreakGlass = "break-glass deny-all is active, so no approval can be raised for this tool call"
)

// checkToolCall decides an agent's own tool call (`tool.call`). Only tool
// rules (conditions naming "tool.call") decide it: when none matches it
// goes ahead, whatever the default, so installing the PreToolUse hook
// without tool rules changes nothing. A deny
// rule denies, an allow rule allows, and an ask rule waits for an approval
// like any other ask. Break-glass leaves calls no rule stops alone, but an
// ask is denied, since no approval can be raised while it is engaged. No
// grant is created: a tool call names no secret, so an approval releases
// the one call.
func (g *Gate) checkToolCall(ctx context.Context, req policy.Request, o Options) Verdict {
	eng, glass := g.Engine, g.BreakGlass != nil && g.BreakGlass.Active()
	if bg, ok := eng.(policy.BreakGlass); ok {
		// The rules themselves: break-glass is applied below.
		eng, glass = bg.Engine, glass || (bg.Active != nil && bg.Active())
	}
	d, err := eng.Decide(ctx, req)
	if err != nil {
		g.logErr("policy evaluation failed; denying", err)
		return Verdict{Status: Denied, Rule: d.Rule, Reason: "policy evaluation failed"}
	}
	if d.Rule == policy.DefaultRule {
		return Verdict{Status: Allowed, Rule: d.Rule, Reason: ReasonToolCallDefault}
	}
	switch d.Effect {
	case policy.Allow:
		return Verdict{Status: Allowed, Rule: d.Rule, Reason: d.Reason}
	case policy.Ask:
		if glass {
			return Verdict{Status: Denied, Rule: d.Rule, Reason: ReasonToolCallBreakGlass}
		}
		return g.ask(ctx, req, d, o)
	default:
		return Verdict{Status: Denied, Rule: d.Rule, Reason: d.Reason}
	}
}

// ReasonEgressDefault is why an egress no rule decides is asked.
const ReasonEgressDefault = "no rule allows this toward this host"

// checkEgress decides a session value found toward a host its binding does
// not name, or a connection scrim cannot read toward a public address
// (specs/policy-approvals "Egress decisions", "Connections scrim cannot
// read"). Deny and allow rules apply;
// where none matches the request is asked whatever the default effect, and
// break-glass refuses without asking. An approval releases the held request
// only; an "always" approval leaves a grant, which [Gate.ask] honours.
func (g *Gate) checkEgress(ctx context.Context, req policy.Request, o Options) Verdict {
	if g.BreakGlass != nil && g.BreakGlass.Active() {
		return Verdict{Status: Denied, Rule: "break-glass", Reason: breakglass.ErrActive.Error()}
	}
	d, err := g.Engine.Decide(ctx, req)
	if err != nil {
		g.logErr("policy evaluation failed; denying", err)
		return Verdict{Status: Denied, Rule: d.Rule, Reason: "policy evaluation failed"}
	}
	if d.Rule == policy.DefaultRule {
		d.Effect, d.Reason, d.GrantTTL = policy.Ask, ReasonEgressDefault, 0
	}
	switch d.Effect {
	case policy.Allow:
		return Verdict{Status: Allowed, Rule: d.Rule, Reason: d.Reason}
	case policy.Ask:
		return g.ask(ctx, req, d, o)
	default:
		return Verdict{Status: Denied, Rule: d.Rule, Reason: d.Reason}
	}
}

func (g *Gate) rule(name string) policy.RuleSpec {
	if g.Rules != nil {
		if r, ok := g.Rules.Rule(name); ok {
			return r
		}
	}
	return policy.RuleSpec{}
}

func (g *Gate) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// allowWithDuration leaves a grant behind for an allow rule with a TTL,
// unless one already covers the request.
func (g *Gate) allowWithDuration(ctx context.Context, req policy.Request, d policy.Decision, v *Verdict) {
	if g.Grants == nil {
		return
	}
	if existing, err := g.Grants.Find(ctx, req); err == nil && existing != nil {
		v.GrantID, v.GrantExpires = existing.ID, existing.ExpiresAt
		return
	}
	r := g.rule(d.Rule)
	ttl := d.GrantTTL
	if g.Limits != nil {
		ttl, _ = g.Limits(r.Grant).TTL(d.GrantTTL)
	}
	gr, err := grant.Build(req, r.Grant.Scope, r.Grant.Uses, ttl, d.Rule, "", g.now())
	if err != nil {
		return // no identity or no reference: the allow stands, no grant
	}
	if err := g.Grants.Create(ctx, &gr, "policy:"+d.Rule); err != nil {
		g.logErr("creating grant for allow rule", err)
		return
	}
	v.GrantID, v.GrantExpires = gr.ID, gr.ExpiresAt
}

func (g *Gate) ask(ctx context.Context, req policy.Request, d policy.Decision, o Options) Verdict {
	if g.Grants != nil {
		gr, err := g.Grants.Use(ctx, req, o.RequestID)
		if err != nil {
			g.logErr("grant lookup failed; asking instead", err)
		}
		if gr != nil {
			return Verdict{Status: Allowed, Rule: d.Rule, Reason: "covered by grant", GrantID: gr.ID, GrantExpires: gr.ExpiresAt}
		}
	}
	if g.Approvals == nil {
		return Verdict{Status: Denied, Rule: d.Rule, Reason: "approval needed but no approval flow is configured"}
	}
	r := g.rule(d.Rule)
	areq := approval.Request{
		Policy: req, Decision: d, Timeout: r.Approval.Timeout.D(), Notifiers: r.Approval.Notifiers, RequestID: o.RequestID,
	}
	if !o.Wait {
		a, err := g.Approvals.Create(ctx, areq)
		if err != nil {
			return g.createFailed(d, err)
		}
		return Verdict{Status: Pending, Rule: d.Rule, Reason: d.Reason, ApprovalID: a.ID, ApprovalState: a.Status}
	}
	// Identical egress requests waiting at the same time share one approval;
	// the last to stop waiting abandons it if it is still pending.
	h, err := g.Approvals.Hold(ctx, areq)
	if err != nil {
		return g.createFailed(d, err)
	}
	defer h.Release()
	a := h.Approval
	settled, err := h.Wait(ctx)
	if err != nil {
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			g.logErr("waiting for approval failed; denying", err)
		}
		return Verdict{Status: Denied, Rule: d.Rule, Reason: "approval wait ended without a decision", ApprovalID: a.ID,
			ApprovalState: settled.Status, Hint: hintRetry(a.ID)}
	}
	v := Verdict{Rule: d.Rule, ApprovalID: a.ID, ApprovalState: settled.Status}
	switch {
	case settled.Status == state.ApprovalApproved && (g.BreakGlass == nil || !g.BreakGlass.Active()):
		v.Status, v.Reason = Allowed, "approved by "+settled.DecidedBy
		if g.Grants != nil {
			if gr, err := g.Grants.Find(ctx, req); err == nil && gr != nil && gr.ApprovalID == a.ID {
				v.GrantID, v.GrantExpires = gr.ID, gr.ExpiresAt
			}
		}
	case settled.Status == state.ApprovalExpired:
		v.Status, v.Reason, v.Hint = Denied, "approval timed out", hintRetry(a.ID)
	default:
		v.Status, v.Reason = Denied, fmt.Sprintf("approval %s", settled.Status)
		v.Hint = fmt.Sprintf("approval %s was denied by %s; ask your user before trying again", a.ID, settled.DecidedBy)
	}
	return v
}

// createFailed is the verdict when no approval could be created.
func (g *Gate) createFailed(d policy.Decision, err error) Verdict {
	var limited *ratelimit.LimitedError
	if errors.As(err, &limited) {
		return Verdict{Status: Denied, Rule: d.Rule, Reason: limited.Error(),
			Hint: "too many approval requests: scrim refuses new ones without asking until ratelimit.approvals allows more; " +
				"ask your user to answer Always on the next approval for this destination or to raise ratelimit.approvals.burst"}
	}
	g.logErr("creating approval failed; denying", err)
	return Verdict{Status: Denied, Rule: d.Rule, Reason: "approval could not be created"}
}

// hintRetry is the hint after an approval ended without an answer.
func hintRetry(id string) string {
	return fmt.Sprintf("approval %s got no answer in time; ask your user to answer the next one (the desktop notification, "+
		"scrim approvals watch, or scrim approve --latest, with --always to allow it from now on), then retry", id)
}

func (g *Gate) record(ctx context.Context, req policy.Request, v Verdict, o Options) error {
	requestID := o.RequestID
	if g.State == nil {
		return nil
	}
	eff := policy.Deny
	switch v.Status {
	case Allowed:
		eff = policy.Allow
	case Pending:
		eff = policy.Ask
	}
	target := req.Host
	if target == "" {
		target = req.Tool
	}
	attrs := make(map[string]string, len(o.Attrs)+6)
	maps.Copy(attrs, o.Attrs)
	attrs["action"], attrs["status"] = string(req.Action), string(v.Status)
	if v.GrantID != "" {
		attrs["grant"] = v.GrantID
	}
	if v.ApprovalID != "" {
		attrs["approval"] = v.ApprovalID
	}
	if req.Method != "" {
		attrs["method"] = req.Method
	}
	if req.Provider != "" {
		attrs["provider"] = req.Provider
	}
	e := audit.Entry{
		Time: g.now(), Action: ActionDecision, Actor: req.Agent.ID, Agent: req.Agent, Ref: req.Ref,
		Effect: eff, Rule: v.Rule, Target: target, Subject: v.ApprovalID, RequestID: requestID, Reason: v.Reason, Attrs: attrs,
	}
	return state.Apply(ctx, g.State, func(state.Tx) (state.Change, error) { return state.Change{Audit: e}, nil })
}

func (g *Gate) logErr(msg string, err error) {
	if g.Log != nil {
		g.Log.Error(msg, "err", err)
	}
}
