// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package session

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/leak"
	"github.com/heliopsy/scrim/internal/leak/scenario"
	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// pushRules hold every git push for a human (docs/approvals.md, tool-call
// approvals).
const pushRules = `  - name: push-asks
    decision: ask
    reason: pushes need a human
    when: op == "tool.call" && tool.input.command.contains("git push")
`

// TestClaudeCodeToolApprovals runs Claude Code under `scrim run` with scrim's
// PreToolUse hook (`scrim install --hooks`) and an ask rule on git push. The
// fake model has the agent push with a seeded value in the command.
//
//   - Without the hook the push runs at once and no approval exists: what
//     the hook has to change, and proof the checks below can fail.
//   - With the hook the push is held until the test approves it through the
//     admin API, then runs; the approval shows the placeholder, not the value.
//   - A push the test denies is not run, and the model gets the rule's reason.
func TestClaudeCodeToolApprovals(t *testing.T) {
	bin := harness.Require(t)
	claudeDir := filepath.Dir(harness.LookPath(t, "claude"))
	var push string
	s := newSessionRules(t, bin, func(turn fp.Turn) fp.Reply {
		if _, ok := turn.Body["tools"]; !ok {
			return fp.Reply{Text: "scrim e2e tool approvals"}
		}
		if turn.Assistant == 0 {
			return fp.Reply{Text: "Pushing.", ToolCalls: []fp.ToolCall{{Name: "Bash",
				Input: map[string]any{"command": push, "description": "Push the branch"}}}}
		}
		return fp.Reply{Text: "Done."}
	}, nil, pushRules)
	d, work := s.d, s.work
	value := byKind(s.all, leak.KindGitHubToken)
	remote := filepath.Join(d.Dir, "remote.git")
	git := func(dir string, args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = dir, d.Env()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git(d.Dir, "init", "-q", "--bare", remote)
	git(work, "remote", "add", "origin", remote)
	push = "DEPLOY_NOTE=" + value + " git push origin main"

	ac, err := approval.NewClient("unix:" + d.Admin)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	approvals := func() []approval.ApprovalView {
		list, err := ac.ListApprovals(ctx, "", "")
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	// session runs one claude -p and returns its output and the tool result
	// the model got for the push.
	session := func() (string, string) {
		t.Helper()
		before := len(s.fake.Exchanges())
		r := d.Run(t, work, []string{
			"PATH=" + claudeDir + string(os.PathListSeparator) + os.Getenv("PATH"),
			"ANTHROPIC_API_KEY=fake-provider-key-not-a-seed",
			"DISABLE_AUTOUPDATER=1", "DISABLE_TELEMETRY=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
		}, "claude", "-p", "Push the branch.", "--allowedTools", "Bash", "--model", "claude-sonnet-4-5")
		if r.Code != 0 || !strings.Contains(r.Stdout, "Done.") {
			t.Fatalf("claude under scrim run: exit %d\n%s", r.Code, r.Output())
		}
		var last []byte
		for _, e := range s.fake.Exchanges()[before:] {
			var body map[string]any
			if json.Unmarshal(e.Body, &body) == nil && body["tools"] != nil {
				last = e.Body
			}
		}
		results := toolResults(t, last)
		if len(results) != 1 {
			t.Fatalf("%d tool results reached the model, want 1", len(results))
		}
		t.Logf("push result as the model saw it: %.300q", results[0])
		return r.Output(), results[0]
	}
	pushed := func() string {
		cmd := exec.Command("git", "--git-dir", remote, "rev-parse", "--verify", "-q", "refs/heads/main") //nolint:gosec // test command
		cmd.Env = d.Env()
		out, _ := cmd.Output()
		return strings.TrimSpace(string(out))
	}

	// Without the hook: the push runs and nothing asks.
	session()
	if pushed() == "" {
		t.Fatal("without the hook the push did not reach the remote")
	}
	if n := len(approvals()); n != 0 {
		t.Fatalf("without the hook %d approvals were raised", n)
	}
	git(remote, "update-ref", "-d", "refs/heads/main")

	r := d.Scrim(t, work, nil, "install", "--hooks", "--agent", "claude")
	if r.Code != 0 {
		t.Fatalf("scrim install --hooks: exit %d\n%s", r.Code, r.Output())
	}

	// decide decides the push's approval as soon as it is pending, and
	// returns it once the session has ended.
	decide := func(approve bool, session func() (string, string)) (approval.ApprovalView, string, bool) {
		sctx, stop := context.WithCancel(ctx)
		got := make(chan approval.ApprovalView, 1)
		go func() {
			defer close(got)
			for sctx.Err() == nil {
				if list, _ := ac.ListApprovals(sctx, "pending", ""); len(list) > 0 {
					if _, err := ac.Decide(ctx, list[0].ID, approve, 0, "e2e"); err != nil {
						t.Error(err)
					}
					got <- list[0]
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
		}()
		_, result := session()
		stop()
		a, ok := <-got
		return a, result, ok
	}

	// Approved: the push waits for the approval, then runs.
	a, _, ok := decide(true, session)
	if !ok {
		t.Fatal("no approval was raised for the push")
	}
	if pushed() == "" {
		t.Error("the approved push did not reach the remote")
	}
	if a.Action != "tool.call" || a.Tool != "Bash" || a.Rule != "push-asks" || a.ToolInput == nil {
		t.Fatalf("approval %+v", a)
	}
	t.Logf("approval command: %q", a.ToolInput.Command)
	if strings.Contains(a.ToolInput.Command, value) || !fp.DefaultPlaceholderPattern.MatchString(a.ToolInput.Command) ||
		!strings.HasSuffix(a.ToolInput.Command, " git push origin main") {
		t.Errorf("the approval does not hold the redacted command: %q", a.ToolInput.Command)
	}
	git(remote, "update-ref", "-d", "refs/heads/main")

	// Denied: the push does not run and the model gets the reason.
	_, result, ok := decide(false, session)
	if !ok {
		t.Fatal("no approval was raised for the second push")
	}
	if pushed() != "" {
		t.Error("the denied push reached the remote")
	}
	if !strings.Contains(result, "push-asks") || !strings.Contains(result, "pushes need a human") {
		t.Errorf("the model did not get the deny reason: %.300q", result)
	}

	all, _ := json.Marshal(approvals())
	if strings.Contains(string(all), value) || strings.Contains(d.Log.String(), value) {
		t.Error("the value reached an approval or scrim's log")
	}
	s.checkLeaks(t)
}

// TestGeminiToolCallDenied runs Gemini CLI under `scrim run` with scrim's
// BeforeTool hook (`scrim install --hooks --agent gemini`) and a deny rule
// on git push: the push does not run and the model gets the rule's reason.
// Without the hook the same push runs.
func TestGeminiToolCallDenied(t *testing.T) {
	bin := harness.Require(t)
	gemini := os.Getenv("SCRIM_E2E_GEMINI")
	if gemini == "" {
		gemini = harness.LookPath(t, "gemini")
	}
	if filepath.Base(gemini) != "gemini" {
		t.Fatalf("SCRIM_E2E_GEMINI must name an executable called gemini, not %s", gemini)
	}
	s := newSessionRules(t, bin, func(turn fp.Turn) fp.Reply {
		if len(scenario.ToolNames(turn.Body)) == 0 {
			return fp.Reply{Text: "scrim e2e tool approvals"}
		}
		if turn.ToolResults == 0 {
			return fp.Reply{Text: "Pushing.", ToolCalls: []fp.ToolCall{{Name: "run_shell_command",
				Input: map[string]any{"command": "git push origin main", "description": "Push the branch"}}}}
		}
		return fp.Reply{Text: "Done."}
	}, nil, `  - name: push-denied
    decision: deny
    reason: pushes go through review
    when: op == "tool.call" && tool.name == "run_shell_command" && tool.input.command.contains("git push")
`)
	d, work := s.d, s.work
	remote := filepath.Join(d.Dir, "remote.git")
	for _, args := range [][]string{{"init", "-q", "--bare", remote}, {"-C", work, "remote", "add", "origin", remote}} {
		cmd := exec.Command("git", args...) //nolint:gosec // test command
		cmd.Env = d.Env()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	pushed := func() bool {
		cmd := exec.Command("git", "--git-dir", remote, "rev-parse", "--verify", "-q", "refs/heads/main") //nolint:gosec // test command
		cmd.Env = d.Env()
		return cmd.Run() == nil
	}
	session := func() string {
		t.Helper()
		before := len(s.fake.Exchanges())
		r := d.Run(t, work, []string{
			"PATH=" + filepath.Dir(gemini) + string(os.PathListSeparator) + os.Getenv("PATH"),
			"GEMINI_API_KEY=fake-provider-key-not-a-seed",
			"GEMINI_CLI_TRUST_WORKSPACE=true",
		}, "gemini", "-p", "Push the branch.", "--approval-mode", "yolo", "-m", fp.GeminiModel)
		if r.Code != 0 || !strings.Contains(r.Stdout, "Done.") {
			t.Fatalf("gemini under scrim run: exit %d\n%s", r.Code, r.Output())
		}
		var last []byte
		for _, e := range s.fake.Exchanges()[before:] {
			if len(scenario.ToolNames(decode(t, e.Body))) > 0 {
				last = e.Body
			}
		}
		results := geminiToolResults(t, last)
		if len(results) != 1 {
			t.Fatalf("%d tool results reached the model, want 1", len(results))
		}
		t.Logf("push result as the model saw it: %.300q", results[0])
		return results[0]
	}

	session()
	if !pushed() {
		t.Fatal("without the hook the push did not reach the remote")
	}
	cmd := exec.Command("git", "--git-dir", remote, "update-ref", "-d", "refs/heads/main") //nolint:gosec // test command
	cmd.Env = d.Env()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}

	if r := d.Scrim(t, work, nil, "install", "--hooks", "--agent", "gemini"); r.Code != 0 {
		t.Fatalf("scrim install --hooks: exit %d\n%s", r.Code, r.Output())
	}
	result := session()
	if pushed() {
		t.Error("the denied push reached the remote")
	}
	if !strings.Contains(result, "push-denied") || !strings.Contains(result, "pushes go through review") {
		t.Errorf("the model did not get the deny reason: %.300q", result)
	}
	s.checkLeaks(t)
}
