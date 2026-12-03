// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/providercred"
	"github.com/heliopsy/scrim/internal/secret"
)

// geminiHome writes a home with a Gemini CLI directory: settings (JSONC),
// a legacy OAuth file, a transcript directory and a global .env.
func geminiHome(t *testing.T, settings string) string {
	t.Helper()
	home := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(home, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if settings != "" {
		write(".gemini/settings.json", settings)
	}
	write(".gemini/oauth_creds.json", `{"refresh_token":"fake-refresh-not-a-seed"}`)
	write(".gemini/tmp/marker", "real-tmp")
	write(".env", "OTHER=1\n")
	return home
}

// geminiSettingsOf decodes the session's Gemini CLI settings from a plan.
func geminiSettingsOf(t *testing.T, p *Plan) map[string]any {
	t.Helper()
	raw, ok := p.Files["gemini/.gemini/settings.json"]
	if !ok {
		t.Fatalf("no session settings file; files %v", slices.Collect(func(yield func(string) bool) {
			for k := range p.Files {
				if !yield(k) {
					return
				}
			}
		}))
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func at(m map[string]any, path ...string) any {
	var v any = m
	for _, k := range path {
		mm, _ := v.(map[string]any)
		v = mm[k]
	}
	return v
}

func TestGeminiPreset(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the expected values are Unix paths")
	}
	home := geminiHome(t, `{
  // the user's own
  "general": {"vimMode": true},
  "security": {"auth": {"selectedType": "oauth-personal"}},
  "mcpServers": {"other": {"command": "other-mcp", "env": {"OTHER_TOKEN": "$OTHER_TOKEN"}}},
  "mcp": {"allowed": ["other"], "excluded": ["scrim", "bad"]},
}`)
	in := input("gemini", "-p", "fix it")
	in.Environ = []string{"PATH=/usr/bin", "HOME=" + home, "GEMINI_API_KEY=fake-provider-key-not-a-seed",
		"GEMINI_CLI_CUSTOM_HEADERS=x-team: blue, X-Scrim-Session: stale"}
	p := mustBuild(t, in)
	if p.Preset != "gemini" || !slices.Equal(p.Args, []string{"gemini", "-p", "fix it"}) {
		t.Fatalf("preset %s args %q", p.Preset, p.Args)
	}
	v := vars(p)
	if got := v[EnvGeminiHome].Value; got != "/run/user/1000/scrim/run/s1/gemini" {
		t.Errorf("%s = %q", EnvGeminiHome, got)
	}
	if got := v["GOOGLE_GEMINI_BASE_URL"].Value; got != "http://127.0.0.1:9790/gemini" {
		t.Errorf("GOOGLE_GEMINI_BASE_URL = %q", got)
	}
	for _, n := range []string{"CODE_ASSIST_ENDPOINT", "GOOGLE_VERTEX_BASE_URL"} {
		if !strings.HasPrefix(v[n].Value, "http://127.0.0.1:9790/_scrim-unserved/") {
			t.Errorf("%s = %q, want a path scrim refuses", n, v[n].Value)
		}
	}
	if len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "auth type oauth-personal") {
		t.Errorf("warnings %q", p.Warnings)
	}

	// The session header, with the user's other headers kept.
	hdr := v["GEMINI_CLI_CUSTOM_HEADERS"]
	if !hdr.Secret || hdr.Value != "<inherited headers>, x-scrim-session: "+TokenMarker {
		t.Errorf("headers var %+v", hdr)
	}
	tok := secret.New([]byte("scrim_st_fake-session-token"))
	env, err := p.Environ(in.Environ, tok)
	if err != nil {
		t.Fatal(err)
	}
	if got := envMap(env)["GEMINI_CLI_CUSTOM_HEADERS"]; got != "x-team: blue, x-scrim-session: scrim_st_fake-session-token" {
		t.Errorf("headers %q", got)
	}

	s := geminiSettingsOf(t, p)
	if at(s, "security", "auth", "selectedType") != "gemini-api-key" || at(s, "security", "auth", "enforcedType") != "gemini-api-key" {
		t.Errorf("auth %v", at(s, "security", "auth"))
	}
	if at(s, "general", "vimMode") != true || at(s, "mcpServers", "other", "command") != "other-mcp" {
		t.Errorf("the user's settings were not kept: %v", s)
	}
	scrim, _ := at(s, "mcpServers", "scrim").(map[string]any)
	wantEnv := map[string]any{"SCRIM_API_SOCKET": "$SCRIM_API_SOCKET", "SCRIM_SESSION_TOKEN": "$SCRIM_SESSION_TOKEN", "SCRIM_SESSION_ID": "$SCRIM_SESSION_ID"}
	if scrim["command"] != "/usr/local/bin/scrim" || fmt.Sprint(scrim["args"]) != "[mcp]" || fmt.Sprint(scrim["env"]) != fmt.Sprint(wantEnv) {
		t.Errorf("scrim MCP server %v", scrim)
	}
	if fmt.Sprint(at(s, "mcp", "allowed")) != "[other scrim]" || fmt.Sprint(at(s, "mcp", "excluded")) != "[bad]" {
		t.Errorf("mcp lists %v", at(s, "mcp"))
	}
	if raw := p.Files["gemini/.gemini/settings.json"]; bytes.Contains(raw, []byte("scrim_st_")) || bytes.Contains(raw, []byte(TokenMarker)) {
		t.Error("the settings file holds the token")
	}

	// Every other entry of ~/.gemini and the global .env are the real ones.
	want := map[string]string{
		"gemini/.gemini/oauth_creds.json": filepath.Join(home, ".gemini", "oauth_creds.json"),
		"gemini/.gemini/tmp":              filepath.Join(home, ".gemini", "tmp"),
		"gemini/.env":                     filepath.Join(home, ".env"),
	}
	if fmt.Sprint(p.Mirror) != fmt.Sprint(want) {
		t.Errorf("mirror %v, want %v", p.Mirror, want)
	}
}

func TestGeminiPresetWithoutSession(t *testing.T) {
	in := input("gemini")
	in.Environ = []string{"PATH=/usr/bin", "HOME=" + t.TempDir()}
	in.MCP, in.Token, in.SessionID = false, false, ""
	p := mustBuild(t, in)
	v := vars(p)
	if _, ok := v["GEMINI_CLI_CUSTOM_HEADERS"]; ok {
		t.Error("session header without a session")
	}
	s := geminiSettingsOf(t, p)
	if s["mcpServers"] != nil || at(s, "security", "auth", "selectedType") != "gemini-api-key" {
		t.Errorf("settings %v", s)
	}
	if len(p.Mirror) != 0 || len(p.Warnings) != 0 {
		t.Errorf("mirror %v warnings %q for a home without .gemini", p.Mirror, p.Warnings)
	}
}

func TestGeminiPresetInheritedHomeAndAuth(t *testing.T) {
	gh := geminiHome(t, "")
	in := input("gemini")
	in.Environ = []string{"PATH=/usr/bin", "HOME=" + t.TempDir(), EnvGeminiHome + "=" + gh, "GOOGLE_GENAI_USE_VERTEXAI=true"}
	p := mustBuild(t, in)
	if got := p.Mirror["gemini/.gemini/tmp"]; got != filepath.Join(gh, ".gemini", "tmp") {
		t.Errorf("the inherited %s is not the source: %v", EnvGeminiHome, p.Mirror)
	}
	if len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "Vertex AI (GOOGLE_GENAI_USE_VERTEXAI)") {
		t.Errorf("warnings %q", p.Warnings)
	}
	if !strings.Contains(vars(p)[EnvGeminiHome].Why, "your "+EnvGeminiHome+" is its source") {
		t.Errorf("why %q", vars(p)[EnvGeminiHome].Why)
	}
}

func TestGeminiPresetRefusesUnreadableSettings(t *testing.T) {
	in := input("gemini")
	in.Environ = []string{"PATH=/usr/bin", "HOME=" + geminiHome(t, `{"security": `)}
	if _, err := Build(in); err == nil || !strings.Contains(err.Error(), "settings.json is not a JSON object") {
		t.Fatalf("err = %v", err)
	}
}

// TestRunGeminiHome starts an agent with the gemini preset: it finds the
// session's settings and the real transcript directory through
// GEMINI_CLI_HOME, its writes there land in the real directory, the real
// settings file is unchanged, and removing the session directory leaves the
// real files in place.
func TestRunGeminiHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the session home links need symbolic links")
	}
	const userSettings = `{"general": {"vimMode": true}}`
	home := geminiHome(t, userSettings)
	h := newHarness(t, true)
	rt := t.TempDir()
	var out, errb syncBuf
	env := append(baseEnv(t, envAgent+"=gemini-home"), "HOME="+home)
	err := Run(context.Background(), Options{
		Command: []string{selfAgent(t)}, Preset: GeminiPreset, Environ: env, Daemon: h.daemon(),
		MCP: true, ScrimPath: "/usr/local/bin/scrim", Stdout: &out, Stderr: &errb, RuntimeDir: rt,
	})
	if err != nil {
		t.Fatalf("%v\nstdout: %s\nstderr: %s", err, out.String(), errb.String())
	}
	if !strings.Contains(out.String(), "marker=real-tmp") || !strings.Contains(out.String(), `"selectedType": "gemini-api-key"`) ||
		!strings.Contains(out.String(), `"SCRIM_SESSION_TOKEN": "$SCRIM_SESSION_TOKEN"`) {
		t.Errorf("agent saw %q", out.String())
	}
	if strings.Contains(out.String(), "scrim_st_") {
		t.Error("the session token is in the settings file")
	}
	if b, err := os.ReadFile(filepath.Join(home, ".gemini", "settings.json")); err != nil || string(b) != userSettings {
		t.Errorf("the user's settings changed: %q %v", b, err)
	}
	for _, f := range []string{".gemini/tmp/marker", ".gemini/tmp/chat.json", ".gemini/oauth_creds.json", ".env"} {
		if _, err := os.Stat(filepath.Join(home, filepath.FromSlash(f))); err != nil {
			t.Errorf("%s after the session: %v", f, err)
		}
	}
	if left, _ := os.ReadDir(rt); len(left) != 0 {
		t.Errorf("session directory left behind: %v", left)
	}
}

// agentGeminiHome reports what Gemini CLI would find in its session home:
// the settings file and a file read through a mirrored directory.
func agentGeminiHome() int {
	dir := filepath.Join(os.Getenv(EnvGeminiHome), ".gemini")
	settings, err := os.ReadFile(filepath.Join(dir, "settings.json")) //nolint:gosec // test agent
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "settings:", err)
		return 2
	}
	marker, err := os.ReadFile(filepath.Join(dir, "tmp", "marker")) //nolint:gosec // test agent
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "marker:", err)
		return 2
	}
	// A transcript written through the mirror lands in the real directory.
	if err := os.WriteFile(filepath.Join(dir, "tmp", "chat.json"), []byte("{}"), 0o600); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "write:", err)
		return 2
	}
	_, _ = fmt.Fprintf(os.Stdout, "marker=%s\nsettings=%s\n", marker, bytes.ReplaceAll(settings, []byte("\n"), nil))
	return 0
}

// TestGeminiPresetKeyByReference: with proxy.credentials.gemini-api-key,
// Gemini CLI gets the session's placeholder in GEMINI_API_KEY (which it
// prefers over a key it stored), the launcher's key is gone, and a bearer
// auth mechanism, which would send the placeholder where scrim does not
// replace it, is removed.
func TestGeminiPresetKeyByReference(t *testing.T) {
	in := input("gemini", "-p", "hi")
	in.Environ = []string{"PATH=/usr/bin", "HOME=" + t.TempDir(), "GOOGLE_GENAI_USE_GCA=true",
		"GEMINI_API_KEY=launcher-gemini-key-0123456789", "GEMINI_API_KEY_AUTH_MECHANISM=bearer"}
	in.Endpoints.Credentials = []string{providercred.GeminiAPIKey}
	p := mustBuild(t, in)
	if v := vars(p)["GEMINI_API_KEY"]; !v.Secret || strings.Contains(v.Value, "launcher") {
		t.Errorf("GEMINI_API_KEY = %+v", v)
	}
	if !slices.Contains(p.Unset, "GEMINI_API_KEY_AUTH_MECHANISM") {
		t.Errorf("unset %v", p.Unset)
	}
	if len(p.Warnings) != 1 || !strings.Contains(p.Warnings[0], "the one scrim holds") {
		t.Errorf("warnings %q", p.Warnings)
	}
	tok := "scrim_st_aaaaaaaaaaaaaaaa_" + strings.Repeat("c", 43)
	env, err := p.Environ(in.Environ, secret.FromString(tok))
	if err != nil {
		t.Fatal(err)
	}
	k, _ := providercred.Lookup(providercred.GeminiAPIKey)
	got := envMap(env)
	if got["GEMINI_API_KEY"] != k.Placeholder([]byte(tok)) || !strings.HasPrefix(got["GEMINI_API_KEY"], "AIza") || len(got["GEMINI_API_KEY"]) != 39 {
		t.Errorf("GEMINI_API_KEY = %q", got["GEMINI_API_KEY"])
	}
	if _, ok := got["GEMINI_API_KEY_AUTH_MECHANISM"]; ok {
		t.Error("the auth mechanism reaches Gemini CLI")
	}

	// Without the credential the user's key and mechanism stay.
	in.Endpoints.Credentials = nil
	got = envMap(mustEnviron(t, mustBuild(t, in), in.Environ, tok))
	if got["GEMINI_API_KEY"] != "launcher-gemini-key-0123456789" || got["GEMINI_API_KEY_AUTH_MECHANISM"] != "bearer" {
		t.Errorf("without the credential: %v", got)
	}
}

func mustEnviron(t *testing.T, p *Plan, environ []string, tok string) []string {
	t.Helper()
	env, err := p.Environ(environ, secret.FromString(tok))
	if err != nil {
		t.Fatal(err)
	}
	return env
}
