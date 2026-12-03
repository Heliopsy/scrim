// SPDX-License-Identifier: AGPL-3.0-only

package agenthooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/localapi"
)

// fakeDecider answers every tool call with out or err and records the call.
type fakeDecider struct {
	out   localapi.ToolCallOutput
	err   error
	block bool
	got   []localapi.ToolCallInput
}

func (f *fakeDecider) Redact(context.Context, []byte) (localapi.RedactOutput, error) {
	return localapi.RedactOutput{}, errors.New("not a redaction test")
}

func (f *fakeDecider) ToolCall(ctx context.Context, in localapi.ToolCallInput) (localapi.ToolCallOutput, error) {
	f.got = append(f.got, in)
	if f.block {
		<-ctx.Done()
		return localapi.ToolCallOutput{}, agenttools.Errorf(agenttools.CodeUnavailable, "the call to scrim was cancelled")
	}
	return f.out, f.err
}

func preInput(t *testing.T, tool string, args any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"hook_event_name": EventPreToolUse, "tool_name": tool, "tool_input": args})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func runPre(t *testing.T, ctx context.Context, c Call, in []byte, f *fakeDecider) string {
	t.Helper()
	c.Event = EventPreToolUse
	if c.Agent == AgentGemini {
		c.Event = EventBeforeTool
		in = bytes.Replace(in, []byte(`"hook_event_name":"PreToolUse"`), []byte(`"hook_event_name":"BeforeTool"`), 1)
	}
	var out bytes.Buffer
	if err := Run(ctx, c, bytes.NewReader(in), &out, f); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

type preAnswer struct {
	SystemMessage string `json:"systemMessage"`
	// Gemini CLI's answer.
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
	HSO      struct {
		Event    string `json:"hookEventName"`
		Decision string `json:"permissionDecision"`
		Reason   string `json:"permissionDecisionReason"`
	} `json:"hookSpecificOutput"`
}

func parsePre(t *testing.T, s string) preAnswer {
	t.Helper()
	var a preAnswer
	if err := json.Unmarshal([]byte(s), &a); err != nil {
		t.Fatalf("%v: %q", err, s)
	}
	if a.Decision != "" {
		// Gemini CLI's shape, read as the others' for the checks.
		a.HSO.Event, a.HSO.Decision, a.HSO.Reason = EventBeforeTool, a.Decision, a.Reason
	}
	return a
}

func TestPreToolUseAllowAnswersNothing(t *testing.T) {
	for _, agent := range Agents {
		f := &fakeDecider{out: localapi.ToolCallOutput{Decision: localapi.ToolCallAllow, Rule: "default"}}
		got := runPre(t, context.Background(), Call{Agent: agent}, preInput(t, "Bash", map[string]any{"command": "git status"}), f)
		if got != "" {
			t.Errorf("%s: an allowed call was answered %q; scrim must leave the agent's own permissions alone", agent, got)
		}
		if len(f.got) != 1 || f.got[0].Agent != agent || f.got[0].Tool != "Bash" || f.got[0].Command != "git status" {
			t.Errorf("%s: sent %+v", agent, f.got)
		}
	}
}

func TestPreToolUseDenyCarriesTheReason(t *testing.T) {
	for _, agent := range Agents {
		f := &fakeDecider{out: localapi.ToolCallOutput{Decision: localapi.ToolCallDeny, Rule: "no-force-push", Reason: "force pushes need a human"}}
		a := parsePre(t, runPre(t, context.Background(), Call{Agent: agent},
			preInput(t, "Bash", map[string]any{"command": "git push --force"}), f))
		if (a.HSO.Event != EventPreToolUse && a.HSO.Event != EventBeforeTool) || a.HSO.Decision != "deny" ||
			!strings.Contains(a.HSO.Reason, "no-force-push") || !strings.Contains(a.HSO.Reason, "force pushes need a human") {
			t.Errorf("%s: answer %+v", agent, a)
		}
	}
}

func TestPreToolUseUnreachable(t *testing.T) {
	down := agenttools.Errorf(agenttools.CodeUnavailable, "cannot reach scrim at /run/x; is the control plane running?")
	in := preInput(t, "Bash", map[string]any{"command": "ls"})

	// Default: the call runs, with a warning for the user.
	a := parsePre(t, runPre(t, context.Background(), Call{Agent: AgentClaude}, in, &fakeDecider{err: down}))
	if a.HSO.Decision != "" || !strings.Contains(a.SystemMessage, "cannot reach scrim") {
		t.Errorf("fail open answered %+v", a)
	}
	// Fail closed: denied with the reason.
	a = parsePre(t, runPre(t, context.Background(), Call{Agent: AgentClaude, FailClosed: true}, in, &fakeDecider{err: down}))
	if a.HSO.Decision != "deny" || !strings.Contains(a.HSO.Reason, "fail closed") {
		t.Errorf("fail closed answered %+v", a)
	}
	// A refused session is denied either way.
	refused := agenttools.Errorf(agenttools.CodeUnauthenticated, "the session token was refused")
	a = parsePre(t, runPre(t, context.Background(), Call{Agent: AgentCodex}, in, &fakeDecider{err: refused}))
	if a.HSO.Decision != "deny" {
		t.Errorf("refused session answered %+v", a)
	}
}

// TestPreToolUseTimeoutDenies: a call held for an approval past the hook's
// own deadline is denied, never let through as if scrim were down.
func TestPreToolUseTimeoutDenies(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	a := parsePre(t, runPre(t, ctx, Call{Agent: AgentClaude}, preInput(t, "Bash", map[string]any{"command": "git push"}), &fakeDecider{block: true}))
	if a.HSO.Decision != "deny" || !strings.Contains(a.HSO.Reason, "in time") {
		t.Errorf("answer %+v", a)
	}
}

func TestSummarise(t *testing.T) {
	patch := "*** Begin Patch\n*** Update File: src/main.go\n@@\n-a\n+b\n*** End Patch\n"
	for _, tc := range []struct {
		tool string
		args any
		want localapi.ToolCallInput
	}{
		{"Bash", map[string]any{"command": "rm -rf build", "description": "clean"}, localapi.ToolCallInput{Tool: "Bash", Command: "rm -rf build"}},
		{"Bash", map[string]any{"command": []string{"git", "push", "origin", "main"}}, localapi.ToolCallInput{Tool: "Bash", Command: "git push origin main"}},
		{"Write", map[string]any{"file_path": "/etc/hosts", "content": "secret text"}, localapi.ToolCallInput{Tool: "Write", Path: "/etc/hosts"}},
		{"Edit", map[string]any{"file_path": "a.go", "old_string": "x", "new_string": "y"}, localapi.ToolCallInput{Tool: "Edit", Path: "a.go"}},
		{"NotebookEdit", map[string]any{"notebook_path": "n.ipynb"}, localapi.ToolCallInput{Tool: "NotebookEdit", Path: "n.ipynb"}},
		{"apply_patch", map[string]any{"command": patch}, localapi.ToolCallInput{Tool: "apply_patch", Path: "src/main.go"}},
		{"mcp__github__create_issue", map[string]any{"title": "t"}, localapi.ToolCallInput{Tool: "mcp__github__create_issue", Server: "github"}},
		{"mcp__fs__write_file", map[string]any{"path": "/tmp/x"}, localapi.ToolCallInput{Tool: "mcp__fs__write_file", Server: "fs", Path: "/tmp/x"}},
		{"WebFetch", map[string]any{"url": "https://example.org"}, localapi.ToolCallInput{Tool: "WebFetch"}},
		{"Bash", "not an object", localapi.ToolCallInput{Tool: "Bash"}},
	} {
		raw, _ := json.Marshal(tc.args)
		if got := Summarise(tc.tool, raw); got != tc.want {
			t.Errorf("Summarise(%s, %s) = %+v, want %+v", tc.tool, raw, got, tc.want)
		}
	}
}

// TestGeminiBeforeTool: Gemini CLI's hook answers decision deny with the
// reason, and takes the MCP server from mcp_context.
func TestGeminiBeforeTool(t *testing.T) {
	f := &fakeDecider{out: localapi.ToolCallOutput{Decision: localapi.ToolCallDeny, Rule: "billing", Reason: "moves money"}}
	in, _ := json.Marshal(map[string]any{"hook_event_name": EventBeforeTool, "tool_name": "mcp_billing_api_refund",
		"tool_input": map[string]any{"amount": 5}, "mcp_context": map[string]any{"server_name": "billing_api", "tool_name": "refund"}})
	got := runPre(t, context.Background(), Call{Agent: AgentGemini}, in, f)
	var a struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
		HSO      any    `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(got), &a); err != nil || a.Decision != "deny" || !strings.Contains(a.Reason, "moves money") || a.HSO != nil {
		t.Fatalf("answer %s (%v)", got, err)
	}
	if len(f.got) != 1 || f.got[0].Server != "billing_api" || f.got[0].Agent != AgentGemini {
		t.Fatalf("sent %+v", f.got)
	}
	// Gemini CLI has only the tool hook; the others have no BeforeTool.
	var out bytes.Buffer
	if err := Run(context.Background(), Call{Agent: AgentGemini, Event: EventPostToolUse}, strings.NewReader("{}"), &out, f); err == nil {
		t.Error("gemini PostToolUse accepted")
	}
	if err := Run(context.Background(), Call{Agent: AgentClaude, Event: EventBeforeTool}, strings.NewReader("{}"), &out, f); err == nil {
		t.Error("claude BeforeTool accepted")
	}
}

func TestPreToolUseNeedsATool(t *testing.T) {
	var out bytes.Buffer
	err := Run(context.Background(), Call{Agent: AgentClaude, Event: EventPreToolUse},
		strings.NewReader(`{"hook_event_name":"PreToolUse"}`), &out, &fakeDecider{})
	if !errors.Is(err, ErrBadInput) {
		t.Fatalf("err = %v", err)
	}
}
