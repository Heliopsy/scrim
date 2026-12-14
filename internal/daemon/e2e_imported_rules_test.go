// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/detectrules"
	"github.com/heliopsy/scrim/internal/status"
	"github.com/heliopsy/scrim/internal/testing/fakeprovider"
)

// e2eRuleFile is a synthetic gitleaks-format rule file: two rules that load,
// one with a lookahead, one with a backreference and one whose expression
// compiles to more than detectrules.MaxProgram instructions.
var e2eRuleFile = `
[[rules]]
id = "acme-token"
regex = '''\bacme_[A-Za-z0-9]{32}\b'''
keywords = ["acme_"]
entropy = 3.0

[[rules]]
id = "beta-key"
regex = '''beta_key\s*=\s*\\?"([a-z0-9]{24})\\?"'''
secretGroup = 1
keywords = ["beta_key"]

[[rules]]
id = "acme-lookahead"
regex = '''acme_(?=[a-z])[a-z]{8}'''

[[rules]]
id = "acme-backref"
regex = '''(acme)-\1'''

[[rules]]
id = "acme-pathological"
regex = '''` + strings.Repeat(`[a-z0-9]{1000}`, 12) + `'''
`

// gammaRule is added to the file while the daemon runs.
const gammaRule = `
[[rules]]
id = "gamma-token"
regex = '''gamma_[A-Za-z0-9]{28}'''
keywords = ["gamma_"]
`

// imported reports how many imported rules the data plane compiled.
func imported(t *testing.T, ctx context.Context, d *Daemon) (uint32, []string) {
	t.Helper()
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st, err := d.Supervisor().Status(sctx)
	if err != nil {
		return 0, nil
	}
	r := st.GetRedaction()
	return r.GetImportedRules(), r.GetImportedRulesSkipped()
}

// TestImportedRulesEndToEnd runs the daemon on the real data plane with
// redaction.rules.import on and a synthetic rule file, and the fake provider
// as the Anthropic upstream.
//
// on: generated values matching the imported rules reach the provider as
// det-<rule id> placeholders, the text around a secret group stays, the
// unsupported and pathological rules are reported by scrim doctor and
// counted by scrim status, and the data plane compiles exactly the rules
// the control plane loaded.
//
// edit: a rule added to the file applies after the push the watcher
// triggers, without a restart.
//
// off: the same file with the flag off forwards the values unchanged after a
// reload.
func TestImportedRulesEndToEnd(t *testing.T) {
	bin := realDataPlane(t)
	fake := fakeprovider.New(fakeprovider.Options{})
	up := httptest.NewServer(fake)
	defer up.Close()

	rules := filepath.Join(t.TempDir(), "rules.toml")
	if err := os.WriteFile(rules, []byte(e2eRuleFile), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newHarness(t, seed(t, "tok-"))
	on := "redaction:\n  rules:\n    import:\n      enabled: true\n      files: [" + rules + "]\n"
	h.editConfig(t, "redaction:\n", on)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	d := h.startReal(t, ctx, bin, up.URL)

	// Generated at run time: never a real token.
	acme := "acme_" + seed(t, "")[:24] + seed(t, "")[:8]
	beta := seed(t, "")[:24]
	gamma := "gamma_" + seed(t, "")[:24] + "Zz9Q"
	body := func() string {
		return `{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[{"role":"user","content":` +
			`"deploy with ` + acme + ` and beta_key = \"` + beta + `\" then ` + gamma + `"}]}`
	}
	send := func(what string) string {
		t.Helper()
		n := len(fake.Exchanges())
		if code := sendMessages(t, ctx, d, body()); code != http.StatusOK {
			t.Fatalf("%s: status %d\n%s", what, code, h.logs.String())
		}
		ex := fake.Exchanges()
		if len(ex) != n+1 {
			t.Fatalf("%s: provider saw %d requests", what, len(ex)-n)
		}
		return string(ex[n].Body)
	}

	eventually(t, "the data plane compiled the imported rules", func() bool {
		n, skipped := imported(t, ctx, d)
		return n == 2 && len(skipped) == 0
	})
	got := send("on")
	for _, v := range []string{acme, beta} {
		if strings.Contains(got, v) {
			t.Fatalf("the provider received a value an imported rule matches: %s", got)
		}
	}
	if !strings.Contains(got, "scrim:det-acme-token:") || !strings.Contains(got, "scrim:det-beta-key:") {
		t.Fatalf("no det-<rule id> placeholders: %s", got)
	}
	if !strings.Contains(got, `beta_key = \"`) {
		t.Fatalf("the text around the secret group was replaced: %s", got)
	}
	if !strings.Contains(got, gamma) {
		t.Fatalf("a value no rule matches was replaced: %s", got)
	}

	// scrim doctor and scrim status.
	cfg := d.app.Config.Current()
	f := ImportedRulesFinding(cfg)
	if f.Outcome != status.Warn {
		t.Fatalf("doctor: %+v", f)
	}
	for _, want := range []string{"2 rules imported, 3 skipped", "acme-lookahead: lookaround", "acme-backref: backreferences",
		"acme-pathological: regex too large"} {
		if !strings.Contains(f.Message, want) {
			t.Errorf("doctor lacks %q:\n%s", want, f.Message)
		}
	}
	var detail string
	for _, p := range d.Info().Runtime.Protections {
		if p.Name == "fallback detectors" {
			detail = p.Detail
		}
	}
	if !strings.Contains(detail, "imported rules: 2 rules imported, 3 skipped, 0 partial") {
		t.Errorf("status: %q", detail)
	}

	// An edit to the rule file applies without a restart.
	if err := os.WriteFile(rules, []byte(e2eRuleFile+gammaRule), 0o600); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the edited rule file reached the data plane", func() bool {
		n, _ := imported(t, ctx, d)
		return n == 3
	})
	if got := send("edited"); strings.Contains(got, gamma) || !strings.Contains(got, "scrim:det-gamma-token:") {
		t.Fatalf("the added rule did not apply: %s", got)
	}

	// Off: the values are forwarded as they were.
	h.editConfig(t, "      enabled: true\n", "      enabled: false\n")
	if res := d.app.Config.Reload(ctx, "test"); !res.Applied {
		t.Fatalf("reload: %+v", res)
	}
	eventually(t, "the import turned off", func() bool {
		n, _ := imported(t, ctx, d)
		return n == 0
	})
	got = send("off")
	for _, v := range []string{acme, beta, gamma} {
		if !strings.Contains(got, v) {
			t.Fatalf("with the import off a value was replaced: %s", got)
		}
	}
	if strings.Contains(got, "scrim:det-") {
		t.Fatalf("with the import off a detector placeholder reached the provider: %s", got)
	}
	logs := h.logs.String()
	for _, v := range []string{acme, beta, gamma} {
		if strings.Contains(logs, v) {
			t.Fatal("a value reached the log")
		}
	}
}

// upstreamGitleaks downloads the current gitleaks default configuration, or
// skips the test when it cannot (offline). The file is MIT licensed and is
// only read in the test's temporary directory, never committed.
func upstreamGitleaks(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	const url = "https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Skipf("offline, cannot download the gitleaks configuration: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Skipf("cannot download the gitleaks configuration: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, detectrules.MaxFileBytes))
	if err != nil {
		t.Skipf("cannot download the gitleaks configuration: %v", err)
	}
	p := filepath.Join(t.TempDir(), "gitleaks.toml")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestUpstreamGitleaksConfigRealDataPlane loads the current upstream
// gitleaks configuration through the daemon and reports how many rules load
// and why the others do not. The data plane must compile every rule the
// control plane loaded.
func TestUpstreamGitleaksConfigRealDataPlane(t *testing.T) {
	bin := realDataPlane(t)
	p := upstreamGitleaks(t)
	fake := fakeprovider.New(fakeprovider.Options{})
	up := httptest.NewServer(fake)
	defer up.Close()

	h := newHarness(t, seed(t, "tok-"))
	h.editConfig(t, "redaction:\n", "redaction:\n  rules:\n    import:\n      enabled: true\n      files: ["+p+"]\n")
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	d := h.startReal(t, ctx, bin, up.URL)

	r := importedRules(d.app.Config.Current())
	reasons := map[string]int{}
	for _, s := range r.Skipped {
		reasons[s.Reason]++
	}
	t.Logf("upstream gitleaks: %s; skipped by reason: %v; notes: %v", r.Summary(), reasons, r.Notes)
	if len(r.Rules) < 150 {
		t.Fatalf("only %d upstream rules load", len(r.Rules))
	}
	eventually(t, "the data plane compiled every loaded rule", func() bool {
		n, skipped := imported(t, ctx, d)
		return int(n) == len(r.Rules) && len(skipped) == 0
	})
	// A request still goes through.
	if code := sendMessages(t, ctx, d, `{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[{"role":"user","content":"hello"}]}`); code != http.StatusOK {
		t.Fatalf("status %d\n%s", code, h.logs.String())
	}
}
