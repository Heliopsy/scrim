// SPDX-License-Identifier: AGPL-3.0-only

package localapi

import (
	"context"
	"net/http"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/identity"
)

// ToolCallInput is the body of POST /v1/tool-calls: an agent's tool call as
// its PreToolUse hook saw it, before the tool runs (specs/policy-approvals
// "Agent tool calls are decided by tool rules"). Command and Path may hold
// secret values; the server redacts them before anything is decided,
// stored, audited or sent to a notifier.
type ToolCallInput struct {
	// Agent is the agent CLI whose hook sent the call: claude or codex.
	Agent string `json:"agent"`
	// Tool is the tool name as the agent names it (Bash, Edit,
	// mcp__github__create_issue).
	Tool string `json:"tool"`
	// Server is the MCP server of an MCP tool.
	Server string `json:"server,omitempty"`
	// Command is the shell command of a shell tool.
	Command string `json:"command,omitempty"`
	// Path is the file a file tool reads or writes.
	Path string `json:"path,omitempty"`
}

// Tool call decisions.
const (
	ToolCallAllow = "allow"
	ToolCallDeny  = "deny"
)

// ToolCallOutput is the answer of POST /v1/tool-calls. It holds no value:
// the rule and its reason come from configuration.
type ToolCallOutput struct {
	// Decision is allow or deny. An ask rule is answered once its approval
	// settles: allow when approved, deny otherwise.
	Decision string `json:"decision"`
	// Rule names the deciding rule, or "default".
	Rule string `json:"rule,omitempty"`
	// Reason explains the decision.
	Reason string `json:"reason,omitempty"`
	// Approval is the approval an ask rule raised, if any.
	Approval string `json:"approval,omitempty"`
}

// MaxToolCallWait bounds how long POST /v1/tool-calls may hold a call for an
// approval, below the timeout `scrim install --hooks` gives the agents'
// PreToolUse hook.
const MaxToolCallWait = 10 * time.Minute

// toolCall decides an agent's tool call. Unlike the other routes it also
// answers callers whose identity is unknown: they are decided as unknown
// agents (agent.known false), so a rule can stop them, rather than refused,
// which would leave the hook to its failure behaviour. A refused session
// token is still refused.
func (s *Server) toolCall(w http.ResponseWriter, r *http.Request) {
	id, err := s.resolve(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if s.ToolCalls == nil {
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "tool-call decisions are not available from this scrim process"))
		return
	}
	var in ToolCallInput
	if !decodeN(w, r, &in, MaxRedactSize+maxBody) {
		return
	}
	// An ask waits for a human, longer than the server's write timeout; the
	// wait is bounded by the approval's timeout and MaxToolCallWait.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	ctx, cancel := context.WithTimeout(r.Context(), MaxToolCallWait)
	defer cancel()
	out, err := s.ToolCalls(ctx, id, in)
	reply(w, out, err)
}

// ToolCall asks scrim to decide an agent's tool call. It returns once the
// call is decided, which may wait for a human's approval.
func (c *Client) ToolCall(ctx context.Context, in ToolCallInput) (ToolCallOutput, error) {
	var out ToolCallOutput
	err := c.json(ctx, http.MethodPost, "/tool-calls", in, &out)
	return out, err
}

// ToolCallFunc decides a tool call for the caller id; see Server.ToolCalls.
type ToolCallFunc func(ctx context.Context, id identity.Identity, in ToolCallInput) (ToolCallOutput, error)
