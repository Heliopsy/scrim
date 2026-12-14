// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/install"
	agentrun "github.com/heliopsy/scrim/internal/run"
)

// hookEnv is an invocation environment with its own home and a local API
// socket nothing listens on, so a hook that runs finds scrim down.
func hookEnv(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	return []string{"HOME=" + dir, "SCRIM_API_SOCKET=" + filepath.Join(dir, "none.sock")}
}

func runHook(t *testing.T, environ []string, stdin string, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	e := &Env{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb, Registry: config.Default, Environ: environ}
	code := Run(context.Background(), e, append([]string{"hooks", "run"}, args...))
	return result{stdout: out.String(), stderr: errb.String(), code: code}
}

const postToolUse = `{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"cat .env"},"tool_response":{"stdout":"synthetic output"}}`

// TestHooksRunPluginDefersToInstalledHooks: the plugin's copy of a hook does
// nothing when `scrim install --hooks` put scrim's own hook on the same
// event, so the call is not handled twice.
func TestHooksRunPluginDefersToInstalledHooks(t *testing.T) {
	environ := hookEnv(t)
	args := []string{"--agent", "claude", "--event", "PostToolUse"}

	// Without installed hooks the plugin's hook runs: scrim is down, so the
	// result is withheld.
	res := runHook(t, environ, postToolUse, append(args, "--plugin")...)
	if res.code != 0 || !strings.Contains(res.stdout, "withheld by scrim") {
		t.Fatalf("plugin hook did not run: exit %d %q %q", res.code, res.stdout, res.stderr)
	}

	home := strings.TrimPrefix(environ[0], "HOME=")
	doc, err := install.MergeHooks(nil, "/usr/local/bin/scrim", install.AgentClaude, false)
	if err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	res = runHook(t, environ, postToolUse, append(args, "--plugin")...)
	if res.code != 0 || res.stdout != "" {
		t.Fatalf("plugin hook ran next to the installed one: exit %d %q %q", res.code, res.stdout, res.stderr)
	}
	// The installed hook itself (no --plugin) still runs.
	res = runHook(t, environ, postToolUse, args...)
	if res.code != 0 || !strings.Contains(res.stdout, "withheld by scrim") {
		t.Fatalf("installed hook did not run: exit %d %q %q", res.code, res.stdout, res.stderr)
	}
}

// TestHooksRunPluginUnderScrimRun: inside a scrim run session the session
// already redacts what the model gets, so the plugin's redaction hooks stand
// down; the tool-call hook still runs, because scrim run decides no tool
// calls without it.
func TestHooksRunPluginUnderScrimRun(t *testing.T) {
	environ := append(hookEnv(t), agentrun.EnvSessionID+"=sess-synthetic-01")
	res := runHook(t, environ, postToolUse, "--agent", "claude", "--event", "PostToolUse", "--plugin")
	if res.code != 0 || res.stdout != "" {
		t.Fatalf("PostToolUse ran under scrim run: exit %d %q %q", res.code, res.stdout, res.stderr)
	}
	prompt := `{"hook_event_name":"UserPromptSubmit","prompt":"synthetic prompt"}`
	res = runHook(t, environ, prompt, "--agent", "codex", "--event", "UserPromptSubmit", "--plugin")
	if res.code != 0 || res.stdout != "" {
		t.Fatalf("UserPromptSubmit ran under scrim run: exit %d %q %q", res.code, res.stdout, res.stderr)
	}
	pre := `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`
	res = runHook(t, environ, pre, "--agent", "claude", "--event", "PreToolUse", "--plugin")
	// scrim is down, so the tool-call hook lets the call go ahead with a
	// warning: proof it ran.
	if res.code != 0 || !strings.Contains(res.stdout, "systemMessage") {
		t.Fatalf("PreToolUse did not run under scrim run: exit %d %q %q", res.code, res.stdout, res.stderr)
	}
}

// TestMCPPluginUnderScrimRun: the plugin's MCP server offers no tools inside
// a scrim run session, which registers its own scrim server, and says so.
func TestMCPPluginUnderScrimRun(t *testing.T) {
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	}, "\n") + "\n"
	run := func(environ []string) string {
		t.Helper()
		r, w := io.Pipe()
		var out, errb syncBuf
		e := &Env{Stdin: r, Stdout: &out, Stderr: &errb, Registry: config.Default, Environ: environ}
		done := make(chan int, 1)
		go func() { done <- Run(context.Background(), e, []string{"mcp", "--plugin"}) }()
		// A server that exits early never reads its input; do not wait on it.
		go func() { _, _ = io.WriteString(w, in) }()
		deadline := time.Now().Add(10 * time.Second)
		for !strings.Contains(out.String(), `"id":2`) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		_ = w.Close()
		if code := <-done; code != 0 {
			t.Fatalf("exit %d: %s", code, errb.String())
		}
		return out.String()
	}
	outside := run(hookEnv(t))
	if !strings.Contains(outside, `"secrets_list"`) {
		t.Fatalf("plugin server outside scrim run lacks the tools:\n%s", outside)
	}
	inside := run(append(hookEnv(t), agentrun.EnvSessionID+"=sess-synthetic-01"))
	if strings.Contains(inside, `"secrets_list"`) || !strings.Contains(inside, "scrim run") {
		t.Fatalf("plugin server inside scrim run:\n%s", inside)
	}
}
