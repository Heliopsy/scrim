// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package session

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/heliopsy/scrim/internal/leak"
	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// standInChain stands in for a chained upstream such as caveman: it records
// every request and forwards it, headers and all, to the provider.
type standInChain struct {
	url string
	mu  sync.Mutex
	got [][]byte
}

func newStandInChain(t *testing.T, provider string) *standInChain {
	t.Helper()
	target, err := url.Parse(provider)
	if err != nil {
		t.Fatal(err)
	}
	c := &standInChain{}
	rp := httputil.NewSingleHostReverseProxy(target)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.got = append(c.got, body)
		c.mu.Unlock()
		r.Body = io.NopCloser(bytes.NewReader(body))
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	c.url = srv.URL
	return c
}

func (c *standInChain) requests() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([][]byte(nil), c.got...)
}

// credentialScript is the agent: it writes its environment to a file, then
// sends a Messages request holding a seeded secret, identified by its
// session, with the Claude OAuth token it was given.
const credentialScript = `env > "$1"
curl -sS --fail-with-body -o /dev/null \
  -H "x-scrim-session: $SCRIM_SESSION_TOKEN" \
  -H "authorization: Bearer $CLAUDE_CODE_OAUTH_TOKEN" \
  -H "anthropic-version: 2023-06-01" -H "content-type: application/json" \
  --data-binary @body.json "$ANTHROPIC_BASE_URL/v1/messages"`

// TestSessionChainAndProviderCredential runs agents under `scrim run` on one
// daemon chained to a stand-in for caveman, with the Claude OAuth token held
// by scrim (proxy.credentials.anthropic-oauth, a file reference) while the
// launcher still exports it. A --no-chain session reaches the provider
// directly, the default session goes through the configured chain, a
// --chain session through the other allowed chain, and a chain scrim does
// not allow is refused. Every request is redacted, every agent environment
// holds a placeholder and never the token, and the provider receives the
// real token each time.
func TestSessionChainAndProviderCredential(t *testing.T) {
	bin := harness.Require(t)
	harness.LookPath(t, "curl")
	secretSeed := leak.Generate(leak.KindAPIKey)
	oauth := leak.Generate(leak.KindAPIKey).Value()

	fake := fp.New(fp.Options{RequireAuth: true})
	provider := httptest.NewServer(fake)
	t.Cleanup(provider.Close)
	configured, other := newStandInChain(t, provider.URL), newStandInChain(t, provider.URL)

	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "claude-oauth-token")
	if err := os.WriteFile(tokenFile, []byte(oauth+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := harness.Start(t, bin, harness.Options{
		Secrets:      map[string]string{"api-key": secretSeed.Value()},
		Upstream:     provider.URL,
		Chain:        configured.url,
		ChainAllowed: []string{other.url},
		Capture:      true,
		Proxy:        "  credentials: {anthropic-oauth: \"file:" + tokenFile + "\"}\n",
	})
	work := filepath.Join(d.Dir, "project")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"model": "claude-sonnet-4-5", "max_tokens": 64,
		"messages": []any{map[string]any{"role": "user", "content": "deploy with api_key=" + secretSeed.Value()}}})
	if err := os.WriteFile(filepath.Join(work, "body.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	// The launcher exports the token, as the user's did before.
	launcher := []string{"CLAUDE_CODE_OAUTH_TOKEN=" + oauth}

	run := func(name string, flags ...string) harness.Result {
		t.Helper()
		args := append(append([]string{"run"}, flags...), "--", "sh", "-c", credentialScript, "sh", filepath.Join(dir, name+".env"))
		return d.Scrim(t, work, launcher, args...)
	}
	checkEnv := func(name string) {
		t.Helper()
		env, err := os.ReadFile(filepath.Join(dir, name+".env")) //nolint:gosec // test output
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bytes.Contains(env, []byte(oauth)) {
			t.Errorf("%s: the real token is in the agent's environment", name)
		}
		if !bytes.Contains(env, []byte("CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-")) {
			t.Errorf("%s: no placeholder in CLAUDE_CODE_OAUTH_TOKEN", name)
		}
	}
	checkProvider := func(name string, want int) {
		t.Helper()
		ex := fake.Exchanges()
		if len(ex) != want {
			t.Fatalf("%s: the provider has %d requests, want %d", name, len(ex), want)
		}
		last := ex[len(ex)-1]
		if got := last.Header.Get("Authorization"); got != "Bearer "+oauth {
			t.Errorf("%s: the provider did not receive the real token (%d bytes of authorization)", name, len(got))
		}
		if f := leak.NewChecker([]leak.Seed{secretSeed}).Check(last.Capture); len(f) > 0 {
			t.Errorf("%s: the seeded secret reached the provider", name)
		}
	}
	checkChain := func(name string, c *standInChain, want int) {
		t.Helper()
		got := c.requests()
		if len(got) != want {
			t.Fatalf("%s: the chain has %d requests, want %d", name, len(got), want)
		}
		for _, b := range got {
			if bytes.Contains(b, []byte(secretSeed.Value())) {
				t.Errorf("%s: the chain received the seeded secret", name)
			}
		}
	}

	if r := run("direct", "--no-chain"); r.Code != 0 {
		t.Fatalf("--no-chain: exit %d\n%s", r.Code, r.Output())
	}
	checkEnv("direct")
	checkProvider("--no-chain", 1)
	checkChain("--no-chain", configured, 0)
	checkChain("--no-chain", other, 0)

	if r := run("configured"); r.Code != 0 {
		t.Fatalf("configured chain: exit %d\n%s", r.Code, r.Output())
	}
	checkEnv("configured")
	checkProvider("configured chain", 2)
	checkChain("configured chain", configured, 1)
	checkChain("configured chain", other, 0)

	if r := run("other", "--chain", other.url); r.Code != 0 {
		t.Fatalf("--chain: exit %d\n%s", r.Code, r.Output())
	}
	checkEnv("other")
	checkProvider("--chain", 3)
	checkChain("--chain", configured, 1)
	checkChain("--chain", other, 1)

	r := run("refused", "--chain", "http://127.0.0.1:9/")
	if r.Code != 125 || !strings.Contains(r.Output(), "proxy.chain.allowed") {
		t.Errorf("a chain scrim does not allow: exit %d\n%s", r.Code, r.Output())
	}
	if len(fake.Exchanges()) != 3 {
		t.Error("the refused session sent a request")
	}
	if strings.Contains(d.Log.String(), oauth) {
		t.Error("the token is in scrim's log")
	}
	scanCaptures(t, leak.NewChecker([]leak.Seed{secretSeed}), d.CaptureDir())
	_ = filepath.WalkDir(d.CaptureDir(), func(p string, de os.DirEntry, err error) error {
		if err == nil && de.Type().IsRegular() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(oauth)) { //nolint:gosec // test output
				t.Errorf("capture %s holds the real token", p)
			}
		}
		return nil
	})
}

// TestClaudeCodeOAuthByReference runs real Claude Code under `scrim run`
// with its OAuth token (from `claude setup-token`) held by scrim and
// exported by the launcher, as users ran it before: Claude Code gets a
// placeholder in CLAUDE_CODE_OAUTH_TOKEN, and the fake provider, which
// refuses unauthenticated requests, receives the real token as a bearer
// token on every request and the task completes.
func TestClaudeCodeOAuthByReference(t *testing.T) {
	bin := harness.Require(t)
	claudeDir := filepath.Dir(harness.LookPath(t, "claude"))
	oauth := leak.Generate(leak.KindAPIKey).Value()
	fake := fp.New(fp.Options{RequireAuth: true, Responder: func(fp.Turn) fp.Reply { return fp.Reply{Text: "Done."} }})
	provider := httptest.NewServer(fake)
	t.Cleanup(provider.Close)
	tokenFile := filepath.Join(t.TempDir(), "claude-oauth-token")
	if err := os.WriteFile(tokenFile, []byte(oauth), 0o600); err != nil {
		t.Fatal(err)
	}
	d := harness.Start(t, bin, harness.Options{
		Secrets:  map[string]string{"unused": leak.Generate(leak.KindDBPassword).Value()},
		Upstream: provider.URL,
		Proxy:    "  credentials: {anthropic-oauth: \"file:" + tokenFile + "\"}\n",
	})
	work := filepath.Join(d.Dir, "project")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	r := d.Run(t, work, []string{
		"PATH=" + claudeDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"CLAUDE_CODE_OAUTH_TOKEN=" + oauth,
		"DISABLE_AUTOUPDATER=1", "DISABLE_TELEMETRY=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
	}, "claude", "-p", "Say done.", "--model", "claude-sonnet-4-5")
	if r.Code != 0 || !strings.Contains(r.Stdout, "Done.") {
		t.Fatalf("claude under scrim run: exit %d\n%s", r.Code, r.Output())
	}
	var messages int
	for _, e := range fake.Exchanges() {
		if !strings.HasSuffix(e.Path, "/v1/messages") {
			continue
		}
		messages++
		if e.Header.Get("Authorization") != "Bearer "+oauth {
			t.Errorf("request %d: the provider did not receive the real token", e.Seq)
		}
		if !strings.Contains(e.Header.Get("Anthropic-Beta"), "oauth-") {
			t.Errorf("request %d: Claude Code did not send it as an OAuth token", e.Seq)
		}
	}
	if messages == 0 {
		t.Fatal("no Messages request reached the provider")
	}
	if strings.Contains(r.Output(), oauth) || strings.Contains(d.Log.String(), oauth) {
		t.Error("the token is in scrim's output or log")
	}
}
