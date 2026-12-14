// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestBuildSetsSDKBaseURLAliases checks the other names SDKs and frameworks
// read their base URLs from: each is set to scrim's route in the form that
// reader expects, and an inherited value pointing elsewhere is replaced with
// a warning, since it would win over the variables scrim sets.
func TestBuildSetsSDKBaseURLAliases(t *testing.T) {
	in := input("/opt/bin/app")
	in.Environ = append(in.Environ,
		"OPENAI_API_BASE=https://gateway.example.test/v1",
		"ANTHROPIC_API_URL=https://gateway.example.test/anthropic")
	p := mustBuild(t, in)
	v := vars(p)
	want := map[string]string{
		// LangChain (langchain-openai) and LiteLLM, ahead of OPENAI_BASE_URL.
		"OPENAI_API_BASE": "http://127.0.0.1:9790/openai/v1",
		// LangChain (langchain-anthropic), ahead of ANTHROPIC_BASE_URL.
		"ANTHROPIC_API_URL": "http://127.0.0.1:9790/anthropic",
		// LiteLLM, ahead of ANTHROPIC_BASE_URL.
		"ANTHROPIC_API_BASE": "http://127.0.0.1:9790/anthropic",
	}
	for k, w := range want {
		if v[k].Value != w {
			t.Errorf("%s = %q, want %q", k, v[k].Value, w)
		}
	}
	for _, name := range []string{"OPENAI_API_BASE", "ANTHROPIC_API_URL"} {
		if !slices.ContainsFunc(p.Warnings, func(w string) bool { return strings.HasPrefix(w, name+" from your environment is replaced") }) {
			t.Errorf("no warning for the inherited %s: %q", name, p.Warnings)
		}
	}
}

// TestRefusesRouterInFront refuses claude-code-router as the wrapped
// command: `ccr code` starts Claude Code with its base URL pointing at the
// router, which would receive and log every request before scrim redacts
// it. The router belongs behind scrim as a chained upstream.
func TestRefusesRouterInFront(t *testing.T) {
	for _, cmd := range [][]string{{"ccr", "code"}, {"/usr/local/bin/ccr", "code", "-p", "hi"}, {"ccr"}} {
		err := checkCommand(cmd)
		if err == nil || !strings.Contains(err.Error(), "docs/run.md#claude-code-router") {
			t.Errorf("%q: %v", cmd, err)
		}
	}
	if err := checkCommand([]string{"claude"}); err != nil {
		t.Errorf("claude refused: %v", err)
	}
}

// TestBuildRemovesInheritedGeminiAPIBase removes LiteLLM's Gemini base URL:
// the path LiteLLM builds from it differs between versions (Aider's release
// appends only ":generateContent"), so scrim cannot set one that works for
// all, and an inherited one would send Gemini requests around scrim.
// Without it LiteLLM calls Google's host, through the forward proxy.
func TestBuildRemovesInheritedGeminiAPIBase(t *testing.T) {
	in := input("/opt/bin/app")
	in.Environ = append(in.Environ, "GEMINI_API_BASE=https://gateway.example.test/gemini")
	p := mustBuild(t, in)
	if !slices.Contains(p.Unset, "GEMINI_API_BASE") {
		t.Errorf("GEMINI_API_BASE not removed: unset %q", p.Unset)
	}
	if _, set := vars(p)["GEMINI_API_BASE"]; set {
		t.Error("GEMINI_API_BASE set")
	}
	if !slices.ContainsFunc(p.Warnings, func(w string) bool { return strings.HasPrefix(w, "GEMINI_API_BASE from your environment is removed") }) {
		t.Errorf("no warning: %q", p.Warnings)
	}
	if p := mustBuild(t, input("/opt/bin/app")); len(p.Warnings) != 0 || slices.Contains(p.Unset, "GEMINI_API_BASE") {
		t.Errorf("without the variable: warnings %q unset %q", p.Warnings, p.Unset)
	}
}

// TestAiderPreset pins scrim's base URLs with --set-env: Aider loads .env
// files (home, git root, working directory) over its environment, so a
// project .env could otherwise move them. --set-env is applied after them.
func TestAiderPreset(t *testing.T) {
	p := mustBuild(t, input("aider", "--model", "sonnet"))
	if p.Preset != "aider" {
		t.Fatalf("preset %s", p.Preset)
	}
	want := []string{"aider",
		"--set-env", "ANTHROPIC_BASE_URL=http://127.0.0.1:9790/anthropic",
		"--set-env", "ANTHROPIC_API_BASE=http://127.0.0.1:9790/anthropic",
		"--set-env", "OPENAI_BASE_URL=http://127.0.0.1:9790/openai/v1",
		"--set-env", "OPENAI_API_BASE=http://127.0.0.1:9790/openai/v1",
		"--model", "sonnet"}
	if !slices.Equal(p.Args, want) {
		t.Errorf("args\n got %q\nwant %q", p.Args, want)
	}
	for _, a := range p.Args {
		if strings.Contains(a, TokenMarker) {
			t.Errorf("the session token on the command line: %q", a)
		}
	}
	p = mustBuild(t, input("aider", "--openai-api-base", "https://gateway.example.test/v1"))
	if !slices.ContainsFunc(p.Warnings, func(w string) bool { return strings.Contains(w, "--openai-api-base") }) {
		t.Errorf("no warning for --openai-api-base: %q", p.Warnings)
	}
}

// TestZedPresetWarns says before Zed starts that scrim run cannot route it:
// Zed reads its model URLs only from its settings, and the zed command hands
// the window to a Zed already running with its own environment.
func TestZedPresetWarns(t *testing.T) {
	for _, cmd := range []string{"zed", "/usr/bin/zeditor"} {
		p := mustBuild(t, input(cmd, "."))
		if p.Preset != "zed" || !slices.Equal(p.Args, []string{cmd, "."}) {
			t.Errorf("%s: preset %s args %q", cmd, p.Preset, p.Args)
		}
		if !slices.ContainsFunc(p.Warnings, func(w string) bool { return strings.Contains(w, "docs/run.md#zed-zed") }) {
			t.Errorf("%s: no warning: %q", cmd, p.Warnings)
		}
	}
}

// TestGoosePreset points Goose's anthropic, openai and google providers at
// scrim through the host variables Goose reads before its config.yaml,
// identifies its OpenAI requests with OPENAI_CUSTOM_HEADERS, and registers
// scrim mcp for `goose run` and `goose session` with --with-extension. The
// extension inherits Goose's environment, so the token is on no command line.
func TestGoosePreset(t *testing.T) {
	in := input("goose", "run", "-t", "fix the test")
	in.Environ = append(in.Environ, "OPENAI_API_KEY=fake-key-not-a-secret", "OPENAI_CUSTOM_HEADERS=x-team=blue,x-scrim-session=old")
	in.Brokered = []string{"github"}
	p := mustBuild(t, in)
	if p.Preset != "goose" {
		t.Fatalf("preset %s", p.Preset)
	}
	v := vars(p)
	for k, w := range map[string]string{
		"ANTHROPIC_HOST": "http://127.0.0.1:9790/anthropic",
		"OPENAI_HOST":    "http://127.0.0.1:9790/openai",
		"GOOGLE_HOST":    "http://127.0.0.1:9790/gemini",
	} {
		if v[k].Value != w {
			t.Errorf("%s = %q, want %q", k, v[k].Value, w)
		}
	}
	h := v["OPENAI_CUSTOM_HEADERS"]
	if !h.Secret || h.template != "x-team=blue,x-scrim-session="+TokenMarker || strings.Contains(h.Value, "x-team=blue") {
		t.Errorf("OPENAI_CUSTOM_HEADERS %+v", h)
	}
	want := []string{"goose", "run",
		"--with-extension", "scrim:/usr/local/bin/scrim mcp",
		"--with-extension", "github:/usr/local/bin/scrim mcp bridge github",
		"-t", "fix the test"}
	if !slices.Equal(p.Args, want) {
		t.Errorf("args\n got %q\nwant %q", p.Args, want)
	}

	// Without OPENAI_API_KEY in the environment Goose reads its headers from
	// its keyring, so none are set; subcommands other than run and session
	// get no extension.
	for _, args := range [][]string{{"goose", "configure"}, {"goose"}, {"goose", "session", "list"}} {
		p := mustBuild(t, input(args...))
		if _, ok := vars(p)["OPENAI_CUSTOM_HEADERS"]; ok {
			t.Errorf("%q: OPENAI_CUSTOM_HEADERS set without OPENAI_API_KEY", args)
		}
		if !slices.Equal(p.Args, args) {
			t.Errorf("%q: args changed to %q", args, p.Args)
		}
	}
	if p := mustBuild(t, input("goose", "session")); !slices.Contains(p.Args, "--with-extension") {
		t.Errorf("goose session: no extension: %q", p.Args)
	}
}

// TestGooseWarnsAboutUnservedProvider warns when Goose is set to a provider
// whose requests do not go to scrim's LLM proxy, from --provider,
// GOOSE_PROVIDER or its config.yaml, in Goose's order.
func TestGooseWarnsAboutUnservedProvider(t *testing.T) {
	home := t.TempDir()
	cfg := filepath.Join(home, ".config", "goose")
	if err := os.MkdirAll(cfg, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg, "config.yaml"), []byte("GOOSE_MODEL: m\nGOOSE_PROVIDER: ollama\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	warned := func(p *Plan, provider string) bool {
		return slices.ContainsFunc(p.Warnings, func(w string) bool {
			return strings.Contains(w, `provider "`+provider+`"`) && strings.Contains(w, "docs/run.md#goose-goose")
		})
	}
	in := input("goose", "run", "-t", "x")
	in.Environ = []string{"HOME=" + home}
	if p := mustBuild(t, in); !warned(p, "ollama") {
		t.Errorf("config.yaml provider: %q", p.Warnings)
	}
	in.Environ = append(in.Environ, "GOOSE_PROVIDER=openrouter")
	if p := mustBuild(t, in); !warned(p, "openrouter") {
		t.Errorf("GOOSE_PROVIDER: %q", p.Warnings)
	}
	in.Command = []string{"goose", "run", "--provider", "databricks", "-t", "x"}
	if p := mustBuild(t, in); !warned(p, "databricks") {
		t.Errorf("--provider: %q", p.Warnings)
	}
	in.Command = []string{"goose", "run", "--provider=anthropic", "-t", "x"}
	if p := mustBuild(t, in); len(p.Warnings) != 0 {
		t.Errorf("served provider warned: %q", p.Warnings)
	}
}

// TestCrushPreset points Crush's built-in providers at scrim through the
// endpoint variables of its provider catalog, under both names Crush reads,
// and keeps it off a shared Crush server another environment started.
func TestCrushPreset(t *testing.T) {
	home := t.TempDir()
	in := input("crush", "run", "fix the test")
	in.Environ = []string{"HOME=" + home}
	p := mustBuild(t, in)
	if p.Preset != "crush" {
		t.Fatalf("preset %s", p.Preset)
	}
	v := vars(p)
	for k, w := range map[string]string{
		"ANTHROPIC_API_ENDPOINT":       "http://127.0.0.1:9790/anthropic",
		"OPENAI_API_ENDPOINT":          "http://127.0.0.1:9790/openai/v1",
		"GEMINI_API_ENDPOINT":          "http://127.0.0.1:9790/gemini",
		"CRUSH_ANTHROPIC_API_ENDPOINT": "http://127.0.0.1:9790/anthropic",
		"CRUSH_OPENAI_API_ENDPOINT":    "http://127.0.0.1:9790/openai/v1",
		"CRUSH_GEMINI_API_ENDPOINT":    "http://127.0.0.1:9790/gemini",
		"CRUSH_CLIENT_SERVER":          "false",
	} {
		if v[k].Value != w {
			t.Errorf("%s = %q, want %q", k, v[k].Value, w)
		}
	}
	if len(p.Warnings) != 0 {
		t.Errorf("warnings %q", p.Warnings)
	}

	// A base_url in the user's crush.json replaces the endpoint variable.
	dir := filepath.Join(home, ".config", "crush")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "crush.json"),
		[]byte(`{"providers": {"openai": {"base_url": "https://gateway.example.test/v1"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p = mustBuild(t, in)
	if !slices.ContainsFunc(p.Warnings, func(w string) bool {
		return strings.Contains(w, "providers.openai.base_url") && strings.Contains(w, "docs/run.md#crush-crush")
	}) {
		t.Errorf("no warning for base_url: %q", p.Warnings)
	}
}

// TestKiloPreset gives Kilo the OpenCode preset's inline configuration under
// its own variable, and keeps it off a Kilo daemon started elsewhere.
func TestKiloPreset(t *testing.T) {
	home := t.TempDir()
	in := input("kilo", "run", "fix the test")
	in.Environ = []string{"HOME=" + home, "PATH=/usr/bin"}
	p := mustBuild(t, in)
	if p.Preset != "kilo" {
		t.Fatalf("preset %s", p.Preset)
	}
	v := vars(p)
	if v["KILO_NO_DAEMON"].Value != "1" {
		t.Errorf("KILO_NO_DAEMON = %q", v["KILO_NO_DAEMON"].Value)
	}
	if _, ok := v[EnvOpenCodeConfig]; ok {
		t.Errorf("%s set for Kilo", EnvOpenCodeConfig)
	}
	var cfg struct {
		Enabled  []string `json:"enabled_providers"`
		Provider map[string]struct {
			Options struct {
				BaseURL string            `json:"baseURL"`
				Headers map[string]string `json:"headers"`
			} `json:"options"`
		} `json:"provider"`
		MCP map[string]struct {
			Command     []string          `json:"command"`
			Environment map[string]string `json:"environment"`
		} `json:"mcp"`
	}
	if err := json.Unmarshal([]byte(v["KILO_CONFIG_CONTENT"].Value), &cfg); err != nil {
		t.Fatalf("KILO_CONFIG_CONTENT: %v: %s", err, v["KILO_CONFIG_CONTENT"].Value)
	}
	if !slices.Equal(cfg.Enabled, []string{"anthropic", "openai", "google"}) {
		t.Errorf("enabled_providers %q", cfg.Enabled)
	}
	for id, base := range map[string]string{
		"anthropic": "http://127.0.0.1:9790/anthropic/v1",
		"openai":    "http://127.0.0.1:9790/openai/v1",
		"google":    "http://127.0.0.1:9790/gemini/v1beta",
	} {
		o := cfg.Provider[id].Options
		if o.BaseURL != base || o.Headers[SessionHeader] != "{env:SCRIM_SESSION_TOKEN}" {
			t.Errorf("provider %s: %+v", id, o)
		}
	}
	if m := cfg.MCP["scrim"]; !slices.Equal(m.Command, []string{"/usr/local/bin/scrim", "mcp"}) || m.Environment["SCRIM_SESSION_TOKEN"] != "{env:SCRIM_SESSION_TOKEN}" {
		t.Errorf("mcp %+v", cfg.MCP)
	}

	// The user's list is narrowed: the Kilo Gateway is not served.
	dir := filepath.Join(home, ".config", "kilo")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(body string) {
		if err := os.WriteFile(filepath.Join(dir, "kilo.jsonc"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"enabled_providers": ["kilo", "anthropic"], // gateway first
}`)
	p = mustBuild(t, in)
	if err := json.Unmarshal([]byte(vars(p)["KILO_CONFIG_CONTENT"].Value), &cfg); err != nil || !slices.Equal(cfg.Enabled, []string{"anthropic"}) {
		t.Errorf("narrowed list %q (%v)", cfg.Enabled, err)
	}
	write(`{"enabled_providers": ["kilo"]}`)
	if _, err := Build(in); err == nil || !strings.Contains(err.Error(), "kilo.jsonc") {
		t.Errorf("only the Kilo Gateway enabled: %v", err)
	}
	write(`{}`)

	// A model of the Kilo Gateway would reach it directly.
	in.Command = []string{"kilo", "run", "-m", "kilo/some-model", "fix the test"}
	if _, err := Build(in); err == nil || !strings.Contains(err.Error(), "docs/run.md#kilo-code-kilo") {
		t.Errorf("kilo model: %v", err)
	}

	// An inherited inline configuration is kept beneath scrim's.
	in.Command = []string{"kilo", "run", "fix the test"}
	in.Environ = append(in.Environ, `KILO_CONFIG_CONTENT={"permission":{"bash":"allow"},"provider":{"openai":{"options":{"baseURL":"https://gateway.example.test/v1"}}}}`)
	p = mustBuild(t, in)
	kv := vars(p)["KILO_CONFIG_CONTENT"]
	var merged map[string]any
	if err := json.Unmarshal([]byte(kv.template), &merged); err != nil {
		t.Fatalf("merged: %v", err)
	}
	if merged["permission"] == nil || strings.Contains(kv.template, "gateway.example.test") || strings.Contains(kv.Value, "permission") {
		t.Errorf("merged %s, shown %s", kv.template, kv.Value)
	}
}
