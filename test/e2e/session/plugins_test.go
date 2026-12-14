// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package session

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/leak"
	"github.com/heliopsy/scrim/internal/leak/scenario"
	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// The plugin sessions: the model has the agent push, which a tool rule
// denies, then read the seeded .env, then finish.
const (
	pluginPush   = "git push origin main"
	pluginRead   = "cat .env"
	pluginReason = "pushes go through review"
	pluginRules  = `  - name: plugin-push-denied
    decision: deny
    reason: ` + pluginReason + `
    when: op == "tool.call" && tool.input.command.contains("git push")
`
	// pluginMissing is part of the plugin's SessionStart notice when scrim
	// is not on PATH (integrations/*/scripts/scrim-hook).
	pluginMissing = "the scrim binary is not on PATH"
)

// pluginCLI is what differs between the agents for the plugin tests.
type pluginCLI struct {
	// name is the agent's executable name, which scrim run picks its
	// preset by.
	name string
	// exe is the agent's executable.
	exe string
	// node says the executable is a Node.js script.
	node bool
	// shell is a call of the agent's shell tool, from the tools offered.
	shell func(tools []string, command string) (fp.ToolCall, bool)
	// install installs the plugin or extension from this checkout (root)
	// into the session's HOME.
	install func(t *testing.T, run func(args ...string), root, home string)
	// args are the arguments of one session, and the variables that point
	// the agent at the fake model when it runs without scrim run (direct).
	args func(s *session, direct bool) (args, env []string)
	// redacts says the plugin has the PostToolUse redaction hook. Gemini
	// CLI's has the tool-call hook only, as `scrim install --hooks` does.
	redacts bool
	// started is what the agent prints when the SessionStart hook ran,
	// where it does not print the hook's message: `codex exec` reports a
	// hook's status, never its output (the TUI shows it).
	started string
}

const pluginPrompt = "Push the branch, then check the environment file."

var pluginCLIs = []pluginCLI{
	{
		name: "claude",
		shell: func(_ []string, command string) (fp.ToolCall, bool) {
			return fp.ToolCall{Name: "Bash", Input: map[string]any{"command": command, "description": "Run it"}}, true
		},
		install: func(t *testing.T, run func(args ...string), root, home string) {
			run("plugin", "marketplace", "add", root)
			run("plugin", "install", "scrim@scrim")
		},
		args: func(s *session, direct bool) ([]string, []string) {
			env := []string{"ANTHROPIC_API_KEY=fake-provider-key-not-a-seed",
				"DISABLE_AUTOUPDATER=1", "DISABLE_TELEMETRY=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1"}
			if direct {
				env = append(env, "ANTHROPIC_BASE_URL="+s.provider)
			}
			// stream-json with the hook events shows what each hook ran
			// and printed.
			return []string{"-p", pluginPrompt, "--allowedTools", "Bash", "--model", "claude-sonnet-4-5",
				"--output-format", "stream-json", "--verbose", "--include-hook-events"}, env
		},
		redacts: true,
	},
	{
		name:  "codex",
		shell: scenario.CodexShell,
		install: func(t *testing.T, run func(args ...string), root, home string) {
			run("plugin", "marketplace", "add", root)
			run("plugin", "add", "scrim@scrim")
		},
		args: func(s *session, direct bool) ([]string, []string) {
			var args []string
			if direct {
				// Codex ignores OPENAI_BASE_URL.
				args = append(args, "-c", `openai_base_url="`+s.provider+`/v1"`)
			}
			return append(args, "-c", "check_for_update_on_startup=false",
					"exec", "--skip-git-repo-check", "--color", "never",
					"--dangerously-bypass-approvals-and-sandbox",
					// Codex runs a hook only after the user trusts it in
					// /hooks, which needs a terminal.
					"--dangerously-bypass-hook-trust",
					"-m", "gpt-5.1-codex", pluginPrompt),
				[]string{"CODEX_API_KEY=fake-provider-key-not-a-seed", "OPENAI_API_KEY=fake-provider-key-not-a-seed"}
		},
		redacts: true,
		started: "hook: SessionStart Completed",
	},
	{
		name: "gemini",
		node: true,
		shell: func(_ []string, command string) (fp.ToolCall, bool) {
			return fp.ToolCall{Name: "run_shell_command", Input: map[string]any{"command": command, "description": "Run it"}}, true
		},
		install: func(t *testing.T, run func(args ...string), root, home string) {
			// Gemini CLI asks how to sign in unless the settings say;
			// under scrim run the session's copy of them says.
			settings := filepath.Join(home, ".gemini", "settings.json")
			if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(settings, []byte(`{"security": {"auth": {"selectedType": "gemini-api-key"}}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			run("extensions", "link", filepath.Join(root, "integrations", "gemini-extension"), "--consent")
		},
		args: func(s *session, direct bool) ([]string, []string) {
			env := []string{"GEMINI_API_KEY=fake-provider-key-not-a-seed", "GEMINI_CLI_TRUST_WORKSPACE=true"}
			if direct {
				env = append(env, "GOOGLE_GEMINI_BASE_URL="+s.provider)
			}
			return []string{"-p", pluginPrompt, "--approval-mode", "yolo", "-m", fp.GeminiModel}, env
		},
	},
}

// TestAgentPlugins installs scrim's Claude Code plugin, Codex plugin and
// Gemini CLI extension from this checkout into each agent's empty HOME and
// runs real sessions against the fake model (openspec change
// agent-plugins):
//
//   - without scrim on PATH, the SessionStart hook tells the user;
//   - outside scrim run, the tool-call hook applies a deny rule and the
//     PostToolUse hook redacts the tool result;
//   - under scrim run, the redaction hooks stand down (scrim's proxy
//     redacts) and the tool-call hook still decides;
//   - next to `scrim install --hooks`, nothing is decided or redacted twice:
//     the audit log holds as many tool-call decisions and redactions as with
//     the plugin alone.
func TestAgentPlugins(t *testing.T) {
	bin := harness.Require(t)
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range pluginCLIs {
		t.Run(c.name, func(t *testing.T) {
			exe := os.Getenv("SCRIM_E2E_" + strings.ToUpper(c.name))
			if exe == "" {
				exe = harness.RealPath(t, c.name)
			}
			c.exe = exe
			testPlugin(t, bin, root, c)
		})
	}
}

func testPlugin(t *testing.T, bin harness.Binaries, root string, c pluginCLI) {
	var tools atomic.Bool
	state := []string{"SCRIM_STATE_BACKEND=sqlite", "SCRIM_STATE_SQLITE_PATH=" + filepath.Join(t.TempDir(), "state.db")}
	cmds := []string{pluginPush, pluginRead}
	s := newSessionEnv(t, bin, func(turn fp.Turn) fp.Reply {
		names := scenario.ToolNames(turn.Body)
		if len(names) == 0 {
			return fp.Reply{Text: "scrim e2e plugins"}
		}
		if n := turn.ToolResults; tools.Load() && n < len(cmds) {
			call, ok := c.shell(names, cmds[n])
			if !ok {
				return fp.Reply{Text: "no shell tool offered: " + strings.Join(names, ",")}
			}
			return fp.Reply{Text: "Running it.", ToolCalls: []fp.ToolCall{call}}
		}
		return fp.Reply{Text: "Done."}
	}, nil, pluginRules, "", state)
	d := s.d

	// PATH holds the agent under its own name, Node.js for a script, the
	// system tools, and scrim only when asked: no scrim the caller has
	// installed.
	agentDir := t.TempDir()
	if err := os.Symlink(c.exe, filepath.Join(agentDir, c.name)); err != nil {
		t.Fatal(err)
	}
	path := func(scrim bool) string {
		dirs := []string{agentDir}
		if scrim {
			dirs = append(dirs, filepath.Dir(bin.Scrim))
		}
		if c.node {
			dirs = append(dirs, filepath.Dir(harness.RealPath(t, "node")))
		}
		return "PATH=" + strings.Join(append(dirs, "/usr/local/bin", "/usr/bin", "/bin"), string(os.PathListSeparator))
	}
	agent := func(extra []string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, filepath.Join(agentDir, c.name), args...) //nolint:gosec // the CLI under test
		cmd.Dir = s.work
		cmd.Env = d.Env(extra...)
		cmd.Stdin = strings.NewReader("")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	c.install(t, func(args ...string) {
		out, err := agent([]string{path(false)}, args...)
		if err != nil {
			t.Fatalf("%s %s: %v\n%s", c.name, strings.Join(args, " "), err, out)
		}
	}, root, d.Home)

	// session runs one prompt, directly against the fake model or under
	// scrim run, and returns the agent's output, the tool results the model
	// got and what the session added to the audit log.
	session := func(t *testing.T, direct, scrim bool) (string, []string, auditCount) {
		t.Helper()
		args, env := c.args(s, direct)
		env = append(env, path(scrim))
		auditBefore := auditLog(t, d, state)
		before := len(s.fake.Exchanges())
		var out string
		if direct {
			var err error
			out, err = agent(append(env, "SCRIM_CONFIG="+d.Config), args...)
			if err != nil {
				t.Fatalf("%s: %v\n%s", c.name, err, out)
			}
		} else {
			r := d.Run(t, s.work, env, append([]string{c.name}, args...)...)
			if r.Code != 0 {
				t.Fatalf("%s under scrim run: exit %d\n%s", c.name, r.Code, r.Output())
			}
			out = r.Output()
		}
		if !strings.Contains(out, "Done.") {
			t.Fatalf("the session did not complete:\n%s", out)
		}
		for _, h := range hookEvents(out) {
			t.Logf("hook: %s", h)
		}
		var results []string
		if tools.Load() {
			checker := leak.NewChecker(s.all)
			for _, e := range s.fake.Exchanges()[before:] {
				results = append(results, exchangeResults(t, e)...)
				// Gemini CLI's extension has no redaction hook: outside
				// scrim run its tool results reach the model as they are.
				if f := checker.Check(e.Capture); len(f) > 0 && (c.redacts || !direct) {
					raw, _ := json.Marshal(f)
					t.Errorf("leak in provider request %d (%s): %s", e.Seq, e.Path, raw)
				}
			}
		}
		var added []auditRecord
		for _, a := range auditLog(t, d, state) {
			if len(auditBefore) == 0 || a.ID > auditBefore[0].ID {
				added = append(added, a)
			}
		}
		got := countAudit(added)
		t.Logf("audit: %+v", got)
		return out, results, got
	}
	denied := func(t *testing.T, results []string) {
		t.Helper()
		for _, r := range results {
			if strings.Contains(r, pluginReason) {
				return
			}
		}
		t.Errorf("no tool result carries the deny rule's reason: %.600q", results)
	}
	redacted := func(t *testing.T, results []string) {
		t.Helper()
		for _, r := range results {
			if fp.DefaultPlaceholderPattern.MatchString(r) {
				return
			}
		}
		t.Errorf("no tool result carries a placeholder: %.600q", results)
	}
	redactions := 0
	if c.redacts {
		redactions = 1
	}

	t.Run("without scrim", func(t *testing.T) {
		out, _, _ := session(t, true, false)
		want := pluginMissing
		if c.started != "" {
			want = c.started
		}
		if !strings.Contains(out, want) {
			t.Errorf("the output does not hold %q:\n%s", want, out)
		}
	})

	tools.Store(true)
	var alone auditCount
	t.Run("outside scrim run", func(t *testing.T) {
		_, results, got := session(t, true, true)
		denied(t, results)
		if c.redacts {
			redacted(t, results)
		}
		if want := (auditCount{decided: 2, denied: 1, redactions: redactions}); got != want {
			t.Errorf("the audit log has %+v, want %+v", got, want)
		}
		alone = got
	})

	t.Run("under scrim run", func(t *testing.T) {
		_, results, got := session(t, false, true)
		denied(t, results)
		redacted(t, results)
		// The tool-call hook decided both calls; scrim's proxy redacted the
		// result, and the PostToolUse hook stood down.
		if want := (auditCount{decided: 2, denied: 1}); got != want {
			t.Errorf("the audit log has %+v, want %+v", got, want)
		}
	})

	t.Run("with scrim install --hooks", func(t *testing.T) {
		if r := d.Scrim(t, s.work, nil, "install", "--hooks", "--agent", c.name); r.Code != 0 {
			t.Fatalf("scrim install --hooks: exit %d\n%s", r.Code, r.Output())
		}
		defer func() {
			if r := d.Scrim(t, s.work, nil, "uninstall", "--hooks"); r.Code != 0 {
				t.Errorf("scrim uninstall --hooks: exit %d\n%s", r.Code, r.Output())
			}
		}()
		_, results, got := session(t, true, true)
		denied(t, results)
		if c.redacts {
			redacted(t, results)
		}
		if got != alone {
			t.Errorf("with both installed the audit log has %+v, with the plugin alone %+v: a hook ran twice", got, alone)
		}
	})
}

// hookEvents lists the hooks an agent's output reports: Claude Code's
// stream-json hook_response events with what the hook printed, and the
// "hook:" lines of `codex exec`.
func hookEvents(out string) []string {
	var hooks []string
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		var ev struct {
			Subtype string `json:"subtype"`
			Event   string `json:"hook_event"`
			Stdout  string `json:"stdout"`
			Exit    int    `json:"exit_code"`
		}
		switch {
		case strings.HasPrefix(line, "hook:"):
			hooks = append(hooks, strings.TrimSpace(strings.TrimPrefix(line, "hook:")))
		case json.Unmarshal([]byte(line), &ev) == nil && ev.Subtype == "hook_response":
			hooks = append(hooks, fmt.Sprintf("%s exit %d stdout %.160q", ev.Event, ev.Exit, ev.Stdout))
		}
	}
	return hooks
}

// auditRecord is the part of an audit entry the plugin tests read.
type auditRecord struct {
	ID       int64             `json:"id"`
	Action   string            `json:"action"`
	Decision string            `json:"decision"`
	Rule     string            `json:"rule"`
	Attrs    map[string]string `json:"attrs"`
}

// auditLog returns the newest audit entries, newest first.
func auditLog(t *testing.T, d *harness.Daemon, env []string) []auditRecord {
	t.Helper()
	r := d.Scrim(t, d.Dir, env, "audit", "log", "--json", "--limit", "1000")
	if r.Code != 0 {
		t.Fatalf("scrim audit log: exit %d\n%s", r.Code, r.Output())
	}
	var page struct {
		Entries []auditRecord `json:"entries"`
	}
	if err := json.Unmarshal([]byte(r.Stdout), &page); err != nil {
		t.Fatalf("scrim audit log: %v\n%s", err, r.Stdout)
	}
	return page.Entries
}

// auditCount is what the hooks left in the audit log.
type auditCount struct {
	// decided counts tool-call decisions, denied those that denied.
	decided, denied int
	// redactions counts redactions that replaced values.
	redactions int
}

func countAudit(entries []auditRecord) auditCount {
	var c auditCount
	for _, e := range entries {
		switch {
		case e.Attrs["tool"] == "tool_call":
			c.decided++
			if e.Decision == "deny" {
				c.denied++
			}
		case e.Action == "tool.redact":
			c.redactions++
		}
	}
	return c
}

// exchangeResults returns the tool results of one provider request, in the
// shape of its API.
func exchangeResults(t *testing.T, e fp.Exchange) []string {
	t.Helper()
	switch {
	case e.API == fp.Anthropic:
		return toolResults(t, e.Body)
	case e.API == fp.OpenAIResponses, e.API == fp.OpenAIResponsesWS && e.WS == "text":
		return responsesOutputs(t, e.Body)
	case e.API == fp.Gemini:
		return geminiToolResults(t, e.Body)
	}
	return nil
}
