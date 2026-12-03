// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/agenthooks"
	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/testing/fakeprovider"
)

// TestHooksRedactRealDataPlane runs the agent hooks against the local API of
// a daemon on the real data plane (hooks-only interception): a tool result
// holding a generated secret comes back with its placeholder for Claude Code
// and as a block reason for Codex, a prompt holding it is blocked, and the
// secret is in no answer and not in the log.
func TestHooksRedactRealDataPlane(t *testing.T) {
	bin := realDataPlane(t)
	up := httptest.NewServer(fakeprovider.New(fakeprovider.Options{}))
	defer up.Close()
	token := seed(t, "sk-hook-")
	h := newHarness(t, token)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	d := h.startReal(t, ctx, bin, up.URL)
	c := localapi.NewClient(d.Addrs().AgentAPI, secret.Value{})
	defer c.Close()

	out, err := c.Redact(ctx, []byte("API_KEY="+token+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if out.Replacements != 1 || strings.Contains(out.Text, token) || !strings.Contains(out.Text, "⟦scrim:acme:") {
		t.Fatalf("redact = %+v", out)
	}

	resp, _ := json.Marshal(map[string]any{"stdout": "API_KEY=" + token + "\n", "stderr": "", "interrupted": false, "isImage": false})
	in, _ := json.Marshal(map[string]any{"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_response": json.RawMessage(resp)})
	prompt, _ := json.Marshal(map[string]any{"hook_event_name": "UserPromptSubmit", "prompt": "use " + token})
	for _, tc := range []struct {
		agent, event string
		in           []byte
		want         string
	}{
		{"claude", agenthooks.EventPostToolUse, in, `"updatedToolOutput":{"interrupted":false,"isImage":false,"stderr":"","stdout":"API_KEY=⟦scrim:acme:`},
		{"codex", agenthooks.EventPostToolUse, in, `"decision":"block"`},
		{"claude", agenthooks.EventUserPromptSubmit, prompt, `"decision":"block"`},
	} {
		var w bytes.Buffer
		if err := agenthooks.Run(ctx, agenthooks.Call{Agent: tc.agent, Event: tc.event}, bytes.NewReader(tc.in), &w, c); err != nil {
			t.Fatalf("%s %s: %v", tc.agent, tc.event, err)
		}
		got := w.String()
		if strings.Contains(got, token) || !strings.Contains(got, tc.want) || !strings.Contains(got, "⟦scrim:acme:") {
			t.Fatalf("%s %s answered %s", tc.agent, tc.event, got)
		}
	}
	if strings.Contains(h.logs.String(), token) {
		t.Fatal("the secret reached the log")
	}
}

// TestToolCallHookRealDataPlane runs the PreToolUse hook against a daemon on
// the real data plane: a git push holding a generated secret is held by an
// ask rule until an operator approves it through the admin API, and the
// approval record shows the placeholder, never the value; a denied push is
// answered with the rule's reason; a call no rule matches gets no answer.
func TestToolCallHookRealDataPlane(t *testing.T) {
	bin := realDataPlane(t)
	up := httptest.NewServer(fakeprovider.New(fakeprovider.Options{}))
	defer up.Close()
	token := seed(t, "sk-hook-")
	h := newHarness(t, token)
	h.editConfig(t, "timeout: 2s", "timeout: 30s")
	rules := filepath.Join(h.dir, "rules.yaml")
	b, err := os.ReadFile(rules) //nolint:gosec // the test's own rules
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, []byte(`  - name: push-asks
    decision: ask
    reason: pushes need a human
    when: op == "tool.call" && tool.input.command.startsWith("git push")
`)...)
	if err := os.WriteFile(rules, b, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	d := h.startReal(t, ctx, bin, up.URL)
	c := localapi.NewClient(d.Addrs().AgentAPI, secret.Value{})
	defer c.Close()
	ac, err := approval.NewClient(d.Addrs().Admin)
	if err != nil {
		t.Fatal(err)
	}

	pre := func(command string) []byte {
		in, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash",
			"tool_input": map[string]any{"command": command}})
		return in
	}
	run := func(in []byte) string {
		var w bytes.Buffer
		if err := agenthooks.Run(ctx, agenthooks.Call{Agent: "claude", Event: agenthooks.EventPreToolUse}, bytes.NewReader(in), &w, c); err != nil {
			t.Fatal(err)
		}
		return w.String()
	}
	// decideNext waits for the next pending approval and decides it.
	decideNext := func(approve bool) <-chan approval.ApprovalView {
		got := make(chan approval.ApprovalView, 1)
		go func() {
			for ctx.Err() == nil {
				list, err := ac.ListApprovals(ctx, "pending", "")
				if err == nil && len(list) > 0 {
					if _, err := ac.Decide(ctx, list[0].ID, approve, 0, "e2e"); err != nil {
						t.Error(err)
					}
					got <- list[0]
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
		}()
		return got
	}

	if out := run(pre("git status")); out != "" {
		t.Fatalf("a call no rule matches was answered %s", out)
	}

	approved := decideNext(true)
	if out := run(pre("git push https://bot:" + token + "@git.example.org/r.git main")); out != "" {
		t.Fatalf("an approved push was answered %s", out)
	}
	view := <-approved
	if view.Action != "tool.call" || view.Rule != "push-asks" || view.ToolInput == nil ||
		!strings.HasPrefix(view.ToolInput.Command, "git push https://bot:⟦scrim:acme:") {
		t.Fatalf("approval %+v %+v", view, view.ToolInput)
	}

	denied := decideNext(false)
	out := run(pre("git push origin main"))
	<-denied
	if !strings.Contains(out, `"permissionDecision":"deny"`) || !strings.Contains(out, "push-asks") {
		t.Fatalf("a denied push was answered %s", out)
	}

	all, err := ac.ListApprovals(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(all)
	if strings.Contains(string(raw), token) || strings.Contains(h.logs.String(), token) {
		t.Fatal("the secret reached an approval or the log")
	}
}
