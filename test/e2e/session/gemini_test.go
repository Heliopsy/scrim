// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/leak"
	"github.com/heliopsy/scrim/internal/leak/scenario"
	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// geminiModel plays the model for Gemini CLI over the Gemini API: one
// run_shell_command call per step, then scrim's secrets_list through MCP,
// then done. Requests without tools (Gemini CLI's own checks) get a short
// text.
func geminiModel(t fp.Turn) fp.Reply {
	tools := scenario.ToolNames(t.Body)
	if len(tools) == 0 {
		return fp.Reply{Text: "scrim e2e session"}
	}
	switch n := t.ToolResults; {
	case n < len(steps):
		return fp.Reply{Text: steps[n].why + ".", ToolCalls: []fp.ToolCall{{Name: "run_shell_command",
			Input: map[string]any{"command": steps[n].command, "description": steps[n].why}}}}
	case n == len(steps):
		i := slices.IndexFunc(tools, func(name string) bool { return strings.HasSuffix(name, "secrets_list") })
		if i < 0 {
			return fp.Reply{Text: "no scrim MCP tool offered: " + strings.Join(tools, ",")}
		}
		return fp.Reply{Text: "Listing the secrets scrim offers.", ToolCalls: []fp.ToolCall{{Name: tools[i], Input: map[string]any{}}}}
	}
	return fp.Reply{Text: "Done."}
}

// TestGeminiSession is TestClaudeCodeSession for Gemini CLI: `gemini -p`
// under `scrim run`, which the gemini preset points at scrim's Gemini route
// with the session header, a Gemini API key auth type and scrim mcp in the
// session's copy of its settings. scrim holds the Gemini API key
// (proxy.credentials.gemini-api-key, a file reference) while the launcher
// still exports it: Gemini CLI gets a placeholder in GEMINI_API_KEY and the
// provider receives the real key in x-goog-api-key on every request. A policy rule denies every provider
// request that does not come from the session, so the run only completes
// when Gemini CLI sends the header, and the fake model is reachable only as
// scrim's upstream. SCRIM_E2E_GEMINI names the gemini executable (the
// launcher from the @google/gemini-cli npm package); otherwise it is looked
// up on PATH.
func TestGeminiSession(t *testing.T) {
	bin := harness.Require(t)
	gemini := os.Getenv("SCRIM_E2E_GEMINI")
	if gemini == "" {
		gemini = harness.LookPath(t, "gemini")
	}
	// Run it as `gemini` so scrim run picks the Gemini CLI preset by name.
	if filepath.Base(gemini) != "gemini" {
		t.Fatalf("SCRIM_E2E_GEMINI must name an executable called gemini, not %s", gemini)
	}
	apiKey := leak.Generate(leak.KindAPIKey).Value()
	keyFile := filepath.Join(t.TempDir(), "gemini-api-key")
	if err := os.WriteFile(keyFile, []byte(apiKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newSessionProxy(t, bin, geminiModel, nil, `  - name: only-the-session-reaches-the-model
    decision: deny
    when: op == "llm.forward" && agent.kind != "session"
`, "  credentials: {gemini-api-key: \"file:"+keyFile+"\"}\n")
	// The user's own settings, which the session's copy keeps: no usage
	// statistics, and Google account sign-in selected, which the session
	// replaces with the API key.
	userSettings := `{"privacy": {"usageStatisticsEnabled": false}, "security": {"auth": {"selectedType": "oauth-personal"}}}`
	settingsFile := filepath.Join(s.d.Home, ".gemini", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settingsFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsFile, []byte(userSettings), 0o600); err != nil {
		t.Fatal(err)
	}

	r := s.d.Run(t, s.work, []string{
		"PATH=" + filepath.Dir(gemini) + string(os.PathListSeparator) + os.Getenv("PATH"),
		// The launcher exports the key, as before scrim held it.
		"GEMINI_API_KEY=" + apiKey,
		// Gemini CLI starts stdio MCP servers only in a trusted folder.
		"GEMINI_CLI_TRUST_WORKSPACE=true",
	}, "gemini", "-p", "Check the deploy setup and list the secrets scrim offers.",
		"--approval-mode", "yolo", "-m", fp.GeminiModel)
	if r.Code != 0 {
		t.Fatalf("gemini under scrim run: exit %d\n%s", r.Code, r.Output())
	}
	if !strings.Contains(r.Stdout, "Done.") {
		t.Errorf("the task did not complete: %s", r.Output())
	}
	if !strings.Contains(r.Stderr, "auth type oauth-personal") {
		t.Errorf("scrim run did not say the session replaces Google account sign-in: %s", r.Stderr)
	}
	if b, err := os.ReadFile(settingsFile); err != nil || string(b) != userSettings {
		t.Errorf("the user's Gemini CLI settings changed: %q %v", b, err)
	}

	var main []fp.Exchange
	for _, e := range s.checkLeaks(t) {
		if e.API != fp.Gemini {
			t.Errorf("not a Gemini API request: %s %s", e.API, e.Path)
		}
		if e.Header.Get("X-Scrim-Session") != "" {
			t.Errorf("the session header reached the provider")
		}
		if got := e.Header.Get("X-Goog-Api-Key"); got != apiKey {
			t.Errorf("request %d: the provider did not receive the real key in x-goog-api-key (%d bytes)", e.Seq, len(got))
		}
		if strings.Contains(e.Header.Get("Authorization"), apiKey) || strings.Contains(e.Path, "key=") {
			t.Errorf("request %d: the key travelled outside x-goog-api-key", e.Seq)
		}
		if strings.Contains(string(e.Body), apiKey) {
			t.Errorf("request %d: the key is in the body", e.Seq)
		}
		if len(scenario.ToolNames(decode(t, e.Body))) > 0 {
			main = append(main, e)
		}
	}
	if len(main) < len(steps)+2 {
		t.Fatalf("%d tool-enabled requests, want %d", len(main), len(steps)+2)
	}
	results := geminiToolResults(t, main[len(main)-1].Body)
	if len(results) < len(steps)+1 {
		t.Fatalf("%d tool results reached the model, want %d", len(results), len(steps)+1)
	}
	for i, res := range results {
		t.Logf("tool result %d as the model saw it: %.160q", i, res)
	}
	for i, st := range steps {
		if !fp.DefaultPlaceholderPattern.MatchString(results[i]) && !strings.Contains(results[i], "SCRIM_API_TOKEN") {
			t.Errorf("result of %q reached the model without placeholders: %.300s\nscrim run said:\n%s", st.command, results[i], r.Stderr)
		}
	}
	if !strings.Contains(results[3], "deploy-bot") {
		t.Errorf("the tool API call failed: %.300s", results[3])
	}
	if !strings.Contains(results[len(steps)], "e2e://tools/") {
		t.Errorf("the MCP result did not reach the model: %.300s", results[len(steps)])
	}
	s.checkAPI(t)
	if strings.Contains(r.Output(), apiKey) || strings.Contains(s.d.Log.String(), apiKey) {
		t.Error("the key is in scrim's output or log")
	}
}

// geminiToolResults returns every functionResponse of a Gemini request, in
// order, as JSON.
func geminiToolResults(t *testing.T, body []byte) []string {
	t.Helper()
	var req struct {
		Contents []struct {
			Parts []struct {
				FunctionResponse *struct {
					Response json.RawMessage `json:"response"`
				} `json:"functionResponse"`
			} `json:"parts"`
		} `json:"contents"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range req.Contents {
		for _, p := range c.Parts {
			if p.FunctionResponse != nil {
				out = append(out, string(p.FunctionResponse.Response))
			}
		}
	}
	return out
}
