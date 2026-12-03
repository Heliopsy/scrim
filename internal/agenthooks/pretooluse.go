// SPDX-License-Identifier: AGPL-3.0-only

package agenthooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/localapi"
)

// preToolUse asks scrim to decide the tool call and answers in the agent's
// protocol. Claude Code and Codex read the same PreToolUse answer:
// hookSpecificOutput.permissionDecision "deny" with a reason blocks the call
// and shows the reason to the model. Gemini CLI's BeforeTool reads
// decision "deny" and reason. An allow is answered with nothing, so the
// agent's own permission settings still apply: scrim's rules only take
// calls away. Codex refuses "allow" without updatedInput and does not
// support "ask", so neither is ever sent.
func preToolUse(ctx context.Context, c Call, hi input, out io.Writer, r ToolCaller) error {
	call := Summarise(hi.ToolName, hi.ToolInput)
	if c.Agent == AgentGemini {
		// Gemini CLI names MCP tools mcp_<server>_<tool>, which does not
		// split where a name holds an underscore; mcp_context says.
		call.Server = hi.MCPContext.ServerName
	}
	call.Agent = c.Agent
	res, err := r.ToolCall(ctx, call)
	switch {
	case err == nil && res.Decision == localapi.ToolCallAllow:
		return nil
	case err == nil:
		reason := "scrim denied this tool call"
		if res.Rule != "" {
			reason += " (rule " + res.Rule + ")"
		}
		if res.Reason != "" {
			reason += ": " + res.Reason
		}
		return deny(out, c.Agent, reason)
	case ctx.Err() != nil:
		// The hook's own deadline: no decision arrived in time. Letting the
		// call through here would release a call a rule held for a human.
		return deny(out, c.Agent, "scrim did not decide this tool call in time (an approval may still be pending), so it was not run")
	case agenttools.CodeOf(err) == agenttools.CodeUnauthenticated:
		// A revoked or expired session: its calls are refused.
		return deny(out, c.Agent, "scrim refused this session's credentials, so the tool call was not run: "+errText(err))
	case c.FailClosed:
		return deny(out, c.Agent, "scrim could not decide this tool call, and this hook is set to fail closed, so it was not run: "+errText(err))
	}
	// Fail open: the call goes ahead and the user is told it was not checked.
	return writeJSON(out, map[string]any{"systemMessage": fmt.Sprintf(
		"scrim could not check this %s call, so it runs without scrim's tool rules: %s", hi.ToolName, errText(err))})
}

func deny(out io.Writer, agent, reason string) error {
	if agent == AgentGemini {
		return writeJSON(out, map[string]any{"decision": "deny", "reason": reason})
	}
	return writeJSON(out, map[string]any{"hookSpecificOutput": map[string]any{
		"hookEventName":            EventPreToolUse,
		"permissionDecision":       "deny",
		"permissionDecisionReason": reason,
	}})
}

// errText is an error's message for the agent or the user. The local API's
// errors name operations and settings, never values.
func errText(err error) string {
	var te *agenttools.Error
	if errors.As(err, &te) {
		return te.Message
	}
	return err.Error()
}

// Summarise picks out of a tool call what scrim's rules see: the MCP server
// of an mcp__<server>__<tool> name, the command of a shell tool and the path
// of a file tool. Everything else in the arguments (file contents, an edit's
// old and new text) is left out. The result still holds whatever the agent
// sent; the server redacts it before using it.
func Summarise(tool string, raw json.RawMessage) localapi.ToolCallInput {
	call := localapi.ToolCallInput{Tool: tool}
	if rest, ok := strings.CutPrefix(tool, "mcp__"); ok {
		server, _, _ := strings.Cut(rest, "__")
		call.Server = server
	}
	var args map[string]json.RawMessage
	if json.Unmarshal(raw, &args) != nil {
		return call
	}
	str := func(key string) string {
		var s string
		if v, ok := args[key]; ok && json.Unmarshal(v, &s) == nil {
			return s
		}
		return ""
	}
	if tool == "apply_patch" {
		// Codex's file edits: the patch is in command; the rules see the
		// first file it touches, never its text.
		call.Path = patchPath(str("command"))
		return call
	}
	call.Command = str("command")
	if call.Command == "" {
		// Codex's exec tools may pass argv as a list.
		var argv []string
		if v, ok := args["command"]; ok && json.Unmarshal(v, &argv) == nil {
			call.Command = strings.Join(argv, " ")
		}
	}
	for _, k := range []string{"file_path", "notebook_path", "path"} {
		if p := str(k); p != "" {
			call.Path = p
			break
		}
	}
	return call
}

// patchPath returns the first file an apply_patch patch adds, updates or
// deletes.
func patchPath(patch string) string {
	for line := range strings.Lines(patch) {
		line = strings.TrimSpace(line)
		for _, p := range []string{"*** Add File: ", "*** Update File: ", "*** Delete File: "} {
			if f, ok := strings.CutPrefix(line, p); ok {
				return strings.TrimSpace(f)
			}
		}
	}
	return ""
}
