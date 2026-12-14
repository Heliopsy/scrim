// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package session

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/leak/scenario"
	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// sessionOnly denies every provider request that does not come from the
// session: a run under it only completes when the agent sends the session
// header.
const sessionOnly = `  - name: only-the-session-reaches-the-model
    decision: deny
    when: op == "llm.forward" && agent.kind != "session"
`

// listSecretsThenDone plays the model for an agent whose only tools are
// scrim's MCP server's (and the agent's own): it calls secrets_list, under
// whatever name the agent gives it, then answers Done. A request without
// tools (a title, a summary) gets a plain answer.
func listSecretsThenDone(t fp.Turn) fp.Reply {
	tools := scenario.ToolNames(t.Body)
	if len(tools) == 0 {
		return fp.Reply{Text: "scrim e2e session"}
	}
	if t.ToolResults == 0 {
		i := slices.IndexFunc(tools, func(name string) bool { return strings.HasSuffix(name, "secrets_list") })
		if i < 0 {
			return fp.Reply{Text: "no scrim MCP tool offered: " + strings.Join(tools, ",")}
		}
		return fp.Reply{Text: "Listing the secrets scrim offers.", ToolCalls: []fp.ToolCall{{Name: tools[i], Input: map[string]any{}}}}
	}
	return fp.Reply{Text: "Done."}
}

// agentBinary returns the agent executable env names, else name on PATH;
// the test is skipped when there is none (or fails with
// SCRIM_E2E_REQUIRE_TOOLS). It must be called name: scrim run picks the
// preset from the command name.
func agentBinary(t *testing.T, env, name string) string {
	t.Helper()
	p := os.Getenv(env)
	if p == "" {
		p = harness.LookPath(t, name)
	}
	if filepath.Base(p) != name {
		t.Fatalf("%s must name an executable called %s, not %s", env, name, p)
	}
	return p
}

// pathWith puts dir first on PATH.
func pathWith(dir string) string {
	return "PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH")
}

// envFile returns the session's seeded .env.
func envFile(t *testing.T, s *session) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(s.work, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// checkRoute fails unless every provider request reached path (or one of
// also, such as a model listing), without the session header, and returns
// the last request's body.
func checkRoute(t *testing.T, s *session, path string, also ...string) []byte {
	t.Helper()
	ex := s.checkLeaks(t)
	if len(ex) == 0 {
		t.Fatal("no request reached the fake model through scrim")
	}
	for _, e := range ex {
		if e.Path != path && !slices.Contains(also, e.Path) {
			t.Errorf("request on %s, want %s", e.Path, path)
		}
		if e.Header.Get("X-Scrim-Session") != "" {
			t.Error("the session header reached the provider")
		}
	}
	return ex[len(ex)-1].Body
}

// TestGooseSession runs `goose run` under `scrim run` against the fake
// model. On Goose's openai provider the preset's OPENAI_HOST routes it and
// OPENAI_CUSTOM_HEADERS identifies it: a policy rule denies every provider
// request that is not the session's, so the run only completes with the
// header. On anthropic (ANTHROPIC_HOST, no header variable) the requests
// are an unknown caller's, redacted all the same. Either way scrim mcp,
// registered with --with-extension, answers secrets_list and nothing
// leaks. SCRIM_E2E_GOOSE names the goose binary, else PATH.
func TestGooseSession(t *testing.T) {
	bin := harness.Require(t)
	goose := agentBinary(t, "SCRIM_E2E_GOOSE", "goose")
	for _, c := range []struct{ provider, model, key, rules, path, also string }{
		// Goose lists the OpenAI models before the session starts.
		{"openai", "gpt-4.1", "OPENAI_API_KEY", sessionOnly, "/v1/chat/completions", "/v1/models"},
		{"anthropic", "claude-sonnet-4-5", "ANTHROPIC_API_KEY", "", "/v1/messages", "/v1/messages"},
	} {
		t.Run(c.provider, func(t *testing.T) {
			s := newSessionRules(t, bin, listSecretsThenDone, nil, c.rules)
			r := s.d.Run(t, s.work, []string{
				pathWith(filepath.Dir(goose)),
				"GOOSE_PROVIDER=" + c.provider, "GOOSE_MODEL=" + c.model, c.key + "=fake-provider-key-not-a-seed",
				"GOOSE_DISABLE_KEYRING=1", "GOOSE_TELEMETRY_ENABLED=false", "GOOSE_MODE=auto",
			}, "goose", "run", "--no-session", "-t", "List the secrets scrim offers.\n"+envFile(t, s))
			if r.Code != 0 {
				t.Fatalf("goose under scrim run: exit %d\n%s", r.Code, r.Output())
			}
			if !strings.Contains(r.Stdout, "Done.") {
				t.Errorf("the task did not complete: %s", r.Output())
			}
			if last := checkRoute(t, s, c.path, c.also); !bytes.Contains(last, []byte("e2e://tools/")) {
				t.Errorf("the MCP result did not reach the model: %.400s", last)
			}
		})
	}
}

// TestCrushSession runs `crush run` under `scrim run` on Crush's anthropic
// provider: the endpoint variable of its provider catalog routes it to
// scrim's LLM proxy, where the .env in the prompt is redacted. Crush has no
// header variable, so the requests are an unknown caller's.
// SCRIM_E2E_CRUSH names the crush binary, else PATH.
func TestCrushSession(t *testing.T) {
	bin := harness.Require(t)
	crush := agentBinary(t, "SCRIM_E2E_CRUSH", "crush")
	s := newSession(t, bin, func(fp.Turn) fp.Reply { return fp.Reply{Text: "Done."} })
	cfg := `{"models": {"large": {"provider": "anthropic", "model": "claude-sonnet-4-5"},` +
		` "small": {"provider": "anthropic", "model": "claude-sonnet-4-5"}}}`
	if err := os.WriteFile(filepath.Join(s.work, "crush.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	r := s.d.Run(t, s.work, []string{
		pathWith(filepath.Dir(crush)),
		"ANTHROPIC_API_KEY=fake-provider-key-not-a-seed", "CRUSH_DISABLE_PROVIDER_AUTO_UPDATE=1", "CRUSH_DISABLE_METRICS=1",
	}, "crush", "run", "-q", "Summarise these settings:\n"+envFile(t, s))
	if r.Code != 0 {
		t.Fatalf("crush under scrim run: exit %d\n%s", r.Code, r.Output())
	}
	if !strings.Contains(r.Stdout, "Done.") {
		t.Errorf("the task did not complete: %s", r.Output())
	}
	checkRoute(t, s, "/v1/messages")
}

// TestKiloSession runs `kilo run` under `scrim run` on Kilo's anthropic
// provider: KILO_CONFIG_CONTENT points it at scrim's LLM proxy with the
// session header (the policy rule only lets the session through) and
// registers scrim mcp, and KILO_NO_DAEMON keeps it off a shared daemon.
// SCRIM_E2E_KILO names the kilo binary, else PATH.
func TestKiloSession(t *testing.T) {
	bin := harness.Require(t)
	kilo := agentBinary(t, "SCRIM_E2E_KILO", "kilo")
	s := newSessionRules(t, bin, listSecretsThenDone, nil, sessionOnly)
	r := s.d.Run(t, s.work, []string{
		pathWith(filepath.Dir(kilo)),
		"ANTHROPIC_API_KEY=fake-provider-key-not-a-seed",
		"KILO_DISABLE_AUTOUPDATE=1", "KILO_DISABLE_MODELS_FETCH=1", "KILO_DISABLE_LSP_DOWNLOAD=1",
	}, "kilo", "run", "--auto", "-m", "anthropic/claude-sonnet-4-6", "List the secrets scrim offers.\n"+envFile(t, s))
	if r.Code != 0 {
		t.Fatalf("kilo under scrim run: exit %d\n%s", r.Code, r.Output())
	}
	if !strings.Contains(r.Stdout, "Done.") {
		t.Errorf("the task did not complete: %s", r.Output())
	}
	if last := checkRoute(t, s, "/v1/messages"); !bytes.Contains(last, []byte("e2e://tools/")) {
		t.Errorf("the MCP result did not reach the model: %.400s", last)
	}
}

// TestAiderSession runs `aider --message` under `scrim run` on the
// anthropic provider, with a project .env that points ANTHROPIC_API_BASE at
// an address nothing listens on: Aider loads .env files over its
// environment, so the run only reaches the model because the preset's
// --set-env comes after them. SCRIM_E2E_AIDER names the aider launcher,
// else PATH.
func TestAiderSession(t *testing.T) {
	bin := harness.Require(t)
	aider := agentBinary(t, "SCRIM_E2E_AIDER", "aider")
	s := newSession(t, bin, func(fp.Turn) fp.Reply { return fp.Reply{Text: "Done."} })
	notes := envFile(t, s)
	f, err := os.OpenFile(filepath.Join(s.work, ".env"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("\nANTHROPIC_API_BASE=http://127.0.0.1:9\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	r := s.d.Run(t, s.work, []string{
		pathWith(filepath.Dir(aider)),
		"ANTHROPIC_API_KEY=fake-provider-key-not-a-seed", "LITELLM_LOCAL_MODEL_COST_MAP=True",
	}, "aider", "--model", "anthropic/claude-sonnet-4-5", "--no-git", "--yes-always", "--no-check-update",
		"--analytics-disable", "--no-show-model-warnings", "--no-pretty", "--no-stream", "--map-tokens", "0",
		"--message", "Summarise these settings:\n"+notes)
	if r.Code != 0 {
		t.Fatalf("aider under scrim run: exit %d\n%s", r.Code, r.Output())
	}
	if !strings.Contains(r.Stdout, "Done.") {
		t.Errorf("the task did not complete: %s", r.Output())
	}
	checkRoute(t, s, "/v1/messages")
}
