// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package session

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/leak"
	"github.com/heliopsy/scrim/internal/testing/fakemcp"
	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// TestMain doubles as the brokered MCP server: scrim starts this test
// binary with FAKE_MCP_SERVER=1 in the server's configured environment.
// With SCRIM_E2E_QUICKSTART_AGENT=1 it is the fake claude of
// TestQuickstartRealisticHome, with SCRIM_E2E_LIFECYCLE_AGENT set one of
// TestRunDaemonOutlivesFirstRun's, with SCRIM_E2E_SECCOMP_EXEC set the
// wrapper of TestRunUnderDockerSeccompProfile.
func TestMain(m *testing.M) {
	if os.Getenv(fakemcp.EnvMode) == "1" {
		fakemcp.Main()
	}
	if os.Getenv(envQuickstartAgent) == "1" {
		os.Exit(quickstartAgent())
	}
	if os.Getenv(envLifecycleAgent) != "" {
		os.Exit(lifecycleAgent())
	}
	if os.Getenv(envSeccompExec) != "" {
		os.Exit(seccompExec())
	}
	os.Exit(m.Run())
}

// brokeredModel calls the brokered server's whoami, prints the agent's own
// mount namespace, tries to bridge to a server that is not configured, and
// finishes. (Whether the session can read the server's environment from
// /proc is pinned by internal/mcpbroker's TestSameUserServerEnviron and
// TestSeparateUserServer; Claude Code refuses to cat /proc/*/environ.)
func brokeredModel(t fp.Turn) fp.Reply {
	if _, ok := t.Body["tools"]; !ok {
		return fp.Reply{Text: "scrim e2e brokered MCP"}
	}
	bash := func(cmd, why string) fp.Reply {
		return fp.Reply{Text: why + ".", ToolCalls: []fp.ToolCall{{Name: "Bash", Input: map[string]any{"command": cmd, "description": why}}}}
	}
	switch t.Assistant {
	case 0:
		return fp.Reply{Text: "Asking the tix server who I am.", ToolCalls: []fp.ToolCall{{Name: "mcp__tix__whoami", Input: map[string]any{}}}}
	case 1:
		return bash("readlink /proc/self/ns/mnt", "Show my mount namespace")
	case 2:
		return bash("scrim mcp bridge notconfigured", "Start a server scrim does not know")
	}
	return fp.Reply{Text: "Done."}
}

// TestClaudeCodeBrokeredMCP runs Claude Code under scrim run with a
// brokered MCP server (mcp.servers.tix) that needs a token in its
// environment: scrim starts it outside the session with the token from its
// store and bridges it in. The tool works, the model sees the placeholder,
// the server runs in scrim's mount namespace, not the session's, and the
// bridge starts configured servers only.
func TestClaudeCodeBrokeredMCP(t *testing.T) {
	bin := harness.Require(t)
	claudeDir := filepath.Dir(harness.LookPath(t, "claude"))
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	mcpToken := leak.Generate(leak.KindAPIKey)
	s := newSessionWith(t, bin, brokeredModel, func(secrets map[string]string, _ *fp.Server) string {
		secrets["mcp-token"] = mcpToken.Value()
		return fmt.Sprintf(`mcp:
  servers:
    tix:
      command: %s
      env:
        FAKE_MCP_SERVER: "1"
        FAKE_MCP_TOKEN: {secret: "e2e://tools/mcp-token"}
      network: direct
      deny-tools: [secret_tool]
`, self)
	})
	d, work := s.d, s.work
	// The project's own entry of the same name is replaced for the session.
	if err := os.WriteFile(filepath.Join(work, ".mcp.json"), []byte(`{"mcpServers":{"tix":{"command":"/bin/false"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	allowed := "mcp__tix__whoami,Bash(readlink:*),Bash(scrim mcp bridge:*)"
	r := d.Run(t, work, []string{
		"PATH=" + claudeDir + string(os.PathListSeparator) + filepath.Dir(bin.Scrim) + string(os.PathListSeparator) + os.Getenv("PATH"),
		"ANTHROPIC_API_KEY=fake-provider-key-not-a-seed",
		"DISABLE_AUTOUPDATER=1", "DISABLE_TELEMETRY=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
	}, "claude", "-p", "Ask the tix server who I am.", "--allowedTools", allowed, "--model", "claude-sonnet-4-5")
	if r.Code != 0 {
		t.Fatalf("claude under scrim run: exit %d\n%s", r.Code, r.Output())
	}
	if !strings.Contains(r.Stderr, "MCP server tix runs outside the session") || !strings.Contains(r.Stderr, "replaces the tix entry of .mcp.json") {
		t.Errorf("scrim run did not say what it registered: %s", r.Stderr)
	}

	// Every request, and scrim's capture, holds no seeded value and not the
	// server's token.
	s.all = append(s.all, mcpToken)
	var main []fp.Exchange
	for _, e := range s.checkLeaks(t) {
		var body map[string]any
		if json.Unmarshal(e.Body, &body) == nil && body["tools"] != nil {
			main = append(main, e)
		}
	}
	if len(main) < 4 {
		t.Fatalf("%d tool-enabled requests, want 4 (one per tool result and the final one)", len(main))
	}
	results := toolResults(t, main[len(main)-1].Body)
	if len(results) < 3 {
		t.Fatalf("%d tool results reached the model, want 3", len(results))
	}
	for i, res := range results {
		t.Logf("tool result %d as the model saw it: %.200q", i, res)
	}
	whoami, agentNS, bridge := results[0], results[1], results[2]

	// The brokered tool worked, with the placeholder in place of the token.
	if !strings.Contains(whoami, "token=") || !fp.DefaultPlaceholderPattern.MatchString(whoami) {
		t.Errorf("the brokered tool's result has no placeholder where the token was: %s", whoami)
	}
	// It ran outside the session: in scrim's mount namespace (the test's),
	// not in the agent's.
	ownNS, err := os.Readlink("/proc/self/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(whoami, "mntns="+ownNS) {
		t.Errorf("the server did not run in scrim's mount namespace %s: %s", ownNS, whoami)
	}
	if strings.Contains(agentNS, ownNS) {
		t.Logf("the agent shares scrim's mount namespace (no namespace view in this environment)")
	}
	// The bridge starts configured servers only.
	if !strings.Contains(bridge, "not configured") {
		t.Errorf("bridging to an unconfigured server was not refused: %s", bridge)
	}
	if strings.Contains(d.Log.String(), mcpToken.Value()) {
		t.Error("scrim's log holds the server's token")
	}
}
