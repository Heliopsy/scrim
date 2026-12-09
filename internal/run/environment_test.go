// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/leak"
	"github.com/heliopsy/scrim/internal/providercred"
)

// TestSecretEnvSelects: only secret-looking names with a value the project
// scan would register are taken; what scrim run sets or removes, its own
// variables and the provider key variables an agent sends its own key in
// are left alone.
func TestSecretEnvSelects(t *testing.T) {
	gh, hc, own := leak.Generate(leak.KindGitHubToken), leak.Generate(leak.KindAPIKey), leak.Generate(leak.KindAPIKey)
	in := input("/opt/bin/myagent")
	in.CredentialEnv = map[string]string{"MY_ANTHROPIC_SECRET": providercred.AnthropicOAuth}
	in.Environ = append(in.Environ,
		"GITHUB_TOKEN="+gh.Value(),
		"HCLOUD_TOKEN="+hc.Value(),
		"SHORT_TOKEN="+rand.Text()[:6],
		"DEBUG_TOKEN=true",
		"TOKEN_FILE=/run/secrets/token",
		"API_KEY=${OTHER_KEY}",
		"PLAIN_VALUE="+own.Value(),
		"SCRIM_ACME_TOKEN="+own.Value(),
		"ANTHROPIC_API_KEY="+own.Value(),
		"OPENAI_API_KEY="+own.Value(),
		"CLAUDE_CODE_OAUTH_TOKEN="+own.Value(),
		"MY_ANTHROPIC_SECRET="+own.Value(),
		"ALL_PROXY=http://user:"+own.Value()+"@proxy:3128",
	)
	got := secretEnv(mustBuild(t, in), in.Environ)
	var names []string
	for _, e := range got {
		names = append(names, e.Name)
	}
	if !slices.Equal(names, []string{"GITHUB_TOKEN", "HCLOUD_TOKEN"}) {
		t.Fatalf("selected %v", names)
	}
	if !slices.Equal(got[0].Hosts, []string{"api.github.com"}) || got[0].Via == "" {
		t.Errorf("GITHUB_TOKEN hint %v via %q", got[0].Hosts, got[0].Via)
	}
}

// envRun runs the env agent with extra inherited variables and returns what
// it saw, stderr and the registrations.
func envRun(t *testing.T, o Options, reg *registry, extra ...string) (map[string]string, string, []map[string]string, error) {
	t.Helper()
	h := newHarness(t, true)
	h.api.API.SessionValues = reg.set
	var out, errb syncBuf
	o.Command = []string{selfAgent(t)}
	o.Environ = baseEnv(t, append([]string{envAgent + "=env"}, extra...)...)
	o.Daemon, o.Stdout, o.Stderr, o.RuntimeDir = h.daemon(), &out, &errb, t.TempDir()
	if o.Dir == "" {
		o.Dir = t.TempDir()
	}
	err := Run(context.Background(), o)
	return envMap(strings.Split(strings.TrimSpace(out.String()), "\n")), errb.String(), reg.snapshot(), err
}

func TestRunGivesSecretEnvironmentPlaceholders(t *testing.T) {
	gh, own := leak.Generate(leak.KindGitHubToken), leak.Generate(leak.KindAPIKey)
	short := rand.Text()[:6]
	for _, scan := range []bool{false, true} {
		t.Run(map[bool]string{false: "no scan", true: "project without values"}[scan], func(t *testing.T) {
			env, stderr, calls, err := envRun(t, Options{EnvironmentPlaceholders: true, ScanProject: scan}, &registry{},
				"GITHUB_TOKEN="+gh.Value(), "SHORT_TOKEN="+short, "OPENAI_API_KEY="+own.Value(), "SCRIM_ACME_TOKEN="+own.Value())
			if err != nil {
				t.Fatalf("run: %v\nstderr: %s", err, stderr)
			}
			if len(calls) != 1 {
				t.Fatalf("%d registrations, want 1", len(calls))
			}
			if calls[0]["$env#GITHUB_TOKEN"] != gh.Value() || len(calls[0]) != 1 {
				t.Fatalf("registered %d values, want GITHUB_TOKEN alone", len(calls[0]))
			}
			if v := env["GITHUB_TOKEN"]; !strings.HasPrefix(v, "⟦scrim:") || strings.Contains(v, gh.Value()) {
				t.Errorf("GITHUB_TOKEN is not a placeholder (%d bytes)", len(v))
			}
			if env["SHORT_TOKEN"] != short {
				t.Error("a value too short to register was changed")
			}
			if env["OPENAI_API_KEY"] != own.Value() {
				t.Error("the agent's own provider key was changed")
			}
			if env["SCRIM_ACME_TOKEN"] != own.Value() {
				t.Error("a SCRIM_ variable was changed")
			}
			if !strings.Contains(stderr, "GITHUB_TOKEN: injected toward api.github.com") ||
				!strings.Contains(stderr, "protections: 1 environment variables hold placeholders") {
				t.Errorf("no summary of the environment:\n%s", stderr)
			}
			if strings.Contains(stderr, gh.Value()) {
				t.Error("scrim run printed an environment value")
			}
		})
	}
}

// With placeholders off (the default) the variables keep their values, and
// the values are still registered for redaction and egress watching.
func TestRunEnvironmentPlaceholdersOff(t *testing.T) {
	gh := leak.Generate(leak.KindGitHubToken)
	env, stderr, calls, err := envRun(t, Options{ScanProject: true}, &registry{}, "GITHUB_TOKEN="+gh.Value())
	if err != nil {
		t.Fatalf("run: %v\nstderr: %s", err, stderr)
	}
	if len(calls) != 1 {
		t.Errorf("%d registrations with the setting off, want 1", len(calls))
	}
	if env["GITHUB_TOKEN"] != gh.Value() {
		t.Error("GITHUB_TOKEN changed with the setting off")
	}
	if !strings.Contains(stderr, "1 secret-looking environment variables keep their real values") {
		t.Errorf("no protections line for the environment:\n%s", stderr)
	}
	if strings.Contains(stderr, gh.Value()) {
		t.Error("scrim run printed an environment value")
	}
}

func TestRunRefusesWhenEnvironmentValuesCannotBeRegistered(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "started")
	h := newHarness(t, true)
	h.api.API.SessionValues = (&registry{fail: errors.New("data plane down")}).set
	err := Run(context.Background(), Options{
		Command: []string{"sh", "-c", "touch " + marker},
		Environ: baseEnv(t, "GITHUB_TOKEN="+leak.Generate(leak.KindGitHubToken).Value()), Dir: t.TempDir(),
		Daemon: h.daemon(), RuntimeDir: t.TempDir(), EnvironmentPlaceholders: true,
	})
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "unset the variables") {
		t.Fatalf("run: %v, want refused with a way out", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the agent started although its environment values were not registered")
	}
}

// TestRescanKeepsEnvironmentValues: every registration replaces the
// session's set, so a rescan that registers changed project values sends
// the environment values again.
func TestRescanKeepsEnvironmentValues(t *testing.T) {
	h := newHarness(t, true)
	reg := &registry{}
	h.api.API.SessionValues = reg.set
	work := t.TempDir()
	key, later, gh := leak.Generate(leak.KindAPIKey), leak.Generate(leak.KindAPIKey), leak.Generate(leak.KindGitHubToken)
	if err := os.WriteFile(filepath.Join(work, ".env"), []byte("STRIPE_SECRET_KEY="+key.Value()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var errb syncBuf
	err := Run(context.Background(), Options{
		Command: []string{selfAgent(t)},
		Environ: baseEnv(t, envAgent+"=rewrite", "TEST_LATER_VALUE="+later.Value(), "GITHUB_TOKEN="+gh.Value()),
		Dir:     work, Daemon: h.daemon(), Stderr: &errb, RuntimeDir: t.TempDir(),
		ScanProject: true, ScanInterval: 100 * time.Millisecond, EnvironmentPlaceholders: true,
	})
	if err != nil {
		t.Fatalf("run: %v\nstderr: %s", err, errb.String())
	}
	calls := reg.snapshot()
	if len(calls) < 2 {
		t.Fatalf("%d registrations, want the start and the change", len(calls))
	}
	if calls[0][".env#STRIPE_SECRET_KEY"] != key.Value() {
		t.Error("the first registration lacks the project value")
	}
	for i, c := range calls {
		if c["$env#GITHUB_TOKEN"] != gh.Value() {
			t.Errorf("registration %d dropped the environment value (%d values)", i, len(c))
		}
	}
	if calls[len(calls)-1][".env#LATER_API_TOKEN"] != later.Value() {
		t.Error("the rewritten .env value was not registered")
	}
}

func TestPrintEnvShowsEnvironmentPlaceholders(t *testing.T) {
	h := newHarness(t, true)
	reg := &registry{}
	h.api.API.SessionValues = reg.set
	gh := leak.Generate(leak.KindGitHubToken)
	plan, err := PrintEnv(context.Background(), Options{Command: []string{"claude"}, Environ: baseEnv(t, "GITHUB_TOKEN="+gh.Value()),
		Daemon: h.daemon(), RuntimeDir: t.TempDir(), Dir: t.TempDir(), EnvironmentPlaceholders: true, ScanProject: true})
	if err != nil {
		t.Fatal(err)
	}
	if v := vars(plan)["GITHUB_TOKEN"]; v.Value != "<placeholder>" || !strings.Contains(v.Why, "api.github.com") {
		t.Errorf("GITHUB_TOKEN shown as %q (%s)", v.Value, v.Why)
	}
	if len(plan.Environment) != 1 || plan.Environment[0].Name != "GITHUB_TOKEN" {
		t.Errorf("environment %+v", plan.Environment)
	}
	if n := len(reg.snapshot()); n != 0 {
		t.Errorf("print-env registered %d times", n)
	}
	b, _ := json.Marshal(plan)
	if strings.Contains(string(b), gh.Value()) {
		t.Error("the plan holds the value")
	}
}
