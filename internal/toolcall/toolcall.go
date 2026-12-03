// SPDX-License-Identifier: AGPL-3.0-only

// Package toolcall decides an agent's own tool calls, which its PreToolUse
// hook (`scrim hooks run --event PreToolUse`) sends to the local API before
// the tool runs (specs/policy-approvals "Agent tool calls are decided by tool
// rules").
//
// The call's tool name, MCP server, command and path go through the data
// plane's redactor and guard first, so the policy request, the approval, the
// audit entry and every notification hold placeholders where the call held a
// known value. A call scrim cannot redact is not decided: the hook then
// applies its failure behaviour. The redacted call is decided by the gate as
// `tool.call`: no rule leaves it alone, a deny rule refuses it and an ask
// rule holds it until a human decides through the admin API or a decision
// link. Nothing here decides an approval.
package toolcall

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/gate"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/notify"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/secret"
)

// AuditTool is the audit attribute naming where a decision came from.
const AuditTool = "tool_call"

// maxName bounds a tool or server name.
const maxName = 256

// Decider decides tool calls.
type Decider struct {
	// Gate is the control plane's decision path.
	Gate *gate.Gate
	// Redact is the data plane's redactor and guard.
	Redact func(ctx context.Context, text []byte) (localapi.Redacted, error)
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// fields is what is redacted, as one JSON document, so one data plane call
// covers the call.
type fields struct {
	Tool    string `json:"tool"`
	Server  string `json:"server"`
	Command string `json:"command"`
	Path    string `json:"path"`
}

// Decide redacts and decides one tool call of the caller id. It returns
// once the call is decided, which may wait for an approval.
func (d Decider) Decide(ctx context.Context, id identity.Identity, in localapi.ToolCallInput) (localapi.ToolCallOutput, error) {
	if in.Tool == "" || len(in.Tool) > maxName || len(in.Server) > maxName {
		return localapi.ToolCallOutput{}, agenttools.Errorf(agenttools.CodeInvalid, "the tool call needs a tool name of at most %d bytes", maxName)
	}
	if d.Gate == nil || d.Redact == nil {
		return localapi.ToolCallOutput{}, agenttools.Errorf(agenttools.CodeUnavailable, "tool-call decisions are not available from this scrim process")
	}
	red, n, err := d.redact(ctx, fields{Tool: in.Tool, Server: in.Server, Command: in.Command, Path: in.Path})
	if err != nil {
		return localapi.ToolCallOutput{}, agenttools.Errorf(agenttools.CodeUnavailable, "scrim could not redact the tool call, so it was not decided")
	}
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	req := policy.Request{
		Agent: id.PolicyAgent(), Action: policy.ActionToolCall, Tool: red.Tool, ToolServer: red.Server,
		ToolInput: policy.ToolInput{Command: red.Command, Path: red.Path}, Time: now(),
	}
	attrs := map[string]string{"tool": AuditTool, "source": string(id.Source)}
	add := func(k, v string) {
		if v != "" {
			attrs[k] = v
		}
	}
	add("agent_cli", clipName(in.Agent))
	add("tool_server", red.Server)
	add("command", notify.Clip(red.Command))
	add("path", notify.Clip(red.Path))
	if n > 0 {
		attrs["redacted"] = strconv.Itoa(n)
	}
	v := d.Gate.Check(ctx, req, gate.Options{Wait: true, Attrs: attrs})
	out := localapi.ToolCallOutput{Decision: localapi.ToolCallDeny, Rule: v.Rule, Reason: v.Reason, Approval: v.ApprovalID}
	if v.ApprovalID != "" && d.Gate.Rules != nil {
		// A settled ask reports how the approval ended; the model also
		// gets the rule's own reason.
		if r, ok := d.Gate.Rules.Rule(v.Rule); ok && r.Reason != "" && !strings.Contains(v.Reason, r.Reason) {
			out.Reason = r.Reason + " (" + v.Reason + ")"
		}
	}
	if v.Allowed() {
		out.Decision = localapi.ToolCallAllow
	}
	return out, nil
}

// redact runs f through the data plane as one JSON document and returns it
// with every known value replaced by its placeholder. The text sent and the
// answer are wiped.
func (d Decider) redact(ctx context.Context, f fields) (fields, int, error) {
	raw, err := json.Marshal(f)
	if err != nil {
		return fields{}, 0, err
	}
	out, err := d.Redact(ctx, raw)
	if err != nil {
		return fields{}, 0, err
	}
	defer secret.WipeBytes(out.Text)
	var red fields
	if err := json.Unmarshal(out.Text, &red); err != nil {
		return fields{}, 0, err
	}
	return red, out.Replacements, nil
}

// clipName keeps an agent name the hook sent short enough for an audit
// attribute.
func clipName(s string) string {
	if len(s) > 32 {
		return s[:32]
	}
	return s
}
