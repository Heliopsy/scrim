// SPDX-License-Identifier: AGPL-3.0-only

package detectrules

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// gitleaksFile is a synthetic gitleaks configuration: every rule and value
// here is made up.
const gitleaksFile = `
title = "synthetic"

[allowlist]
description = "global"
paths = ['''vendor/''']
regexes = ['''^\$\{[A-Z_]+\}$''']
stopwords = ["placeholder"]

[[rules]]
id = "acme-token"
description = "made-up vendor token"
regex = '''\b(acme_[A-Za-z0-9]{32})\b'''
entropy = 3
keywords = ["ACME_"]
tags = ["synthetic"]

[[rules.allowlists]]
regexTarget = "line"
regexes = ['''(?i)example''']

[[rules.allowlists]]
condition = "AND"
paths = ['''testdata/''']
regexes = ['''.''']

[[rules]]
id = "acme-key-assignment"
regex = '''acme_key\s*=\s*"([a-z0-9]{24})"'''
secretGroup = 1

[rules.allowlist]
stopwords = ["test"]

[[rules]]
id = "lookahead"
regex = '''foo(?=bar)'''

[[rules]]
id = "backref"
regex = '''(ab)\1'''

[[rules]]
id = "quoted"
regex = '''\Qacme.\E[0-9]+'''

[[rules]]
id = "path-only"
path = '''\.pem$'''

[[rules]]
id = "path-scoped"
path = '''\.env$'''
regex = '''SECRET=.+'''

[[rules]]
id = "acme-token"
regex = '''dup'''

[[rules]]
id = "no-regex"
`

func write(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func skipReason(r Result, id string) string {
	for _, s := range r.Skipped {
		if s.ID == id {
			return s.Reason
		}
	}
	return ""
}

func loaded(r Result, id string) *Rule {
	for i := range r.Rules {
		if r.Rules[i].ID == id {
			return &r.Rules[i]
		}
	}
	return nil
}

func TestGitleaksFile(t *testing.T) {
	p := write(t, "gitleaks.toml", gitleaksFile)
	r := Load([]string{p})
	if len(r.Problems) != 0 {
		t.Fatalf("problems: %v", r.Problems)
	}
	if got := len(r.Rules); got != 2 {
		t.Fatalf("loaded %d rules: %+v", got, r.Rules)
	}
	a := loaded(r, "acme-token")
	if a == nil || a.Entropy != 3 || !slices.Equal(a.Keywords, []string{"acme_"}) || a.SecretGroup != 0 {
		t.Fatalf("acme-token = %+v", a)
	}
	// The AND allowlist needs a path, which a request never has: dropped.
	if len(a.Allowlists) != 1 || a.Allowlists[0].Target != TargetLine || a.Allowlists[0].Regexes[0] != "(?i)example" {
		t.Fatalf("acme-token allowlists = %+v", a.Allowlists)
	}
	k := loaded(r, "acme-key-assignment")
	if k == nil || k.SecretGroup != 1 || len(k.Allowlists) != 1 || !slices.Equal(k.Allowlists[0].Stopwords, []string{"test"}) {
		t.Fatalf("acme-key-assignment = %+v", k)
	}
	// The global allowlist keeps its regexes and stopwords, not its paths.
	if len(r.Global) != 1 || len(r.Global[0].Regexes) != 1 || !slices.Equal(r.Global[0].Stopwords, []string{"placeholder"}) {
		t.Fatalf("global = %+v", r.Global)
	}
	for id, want := range map[string]string{
		"lookahead":   "lookaround",
		"backref":     "backreference",
		"quoted":      `\Q`,
		"path-only":   "file path",
		"path-scoped": "file path",
		"no-regex":    "no regex",
		"acme-token":  "duplicate",
	} {
		if got := skipReason(r, id); !strings.Contains(got, want) {
			t.Errorf("%s: skip reason %q, want %q", id, got, want)
		}
	}
	if len(r.Skipped) != 7 {
		t.Errorf("skipped %d: %+v", len(r.Skipped), r.Skipped)
	}
	for _, s := range r.Skipped {
		if s.File != p {
			t.Errorf("skip %s names file %q", s.ID, s.File)
		}
	}
}

// betterleaksFile has the betterleaks forms: a filter expression per rule
// and globally, valueGroup, skipReport and validation, which scrim never
// runs.
const betterleaksFile = `
title = "synthetic betterleaks"
minVersion = "v2.0.0-rc.8"
prefilter = '''
matchesAny(attributes["path"], [` + "`vendor/`" + `])
'''
filter = '''
(matchesAny(finding["secret"], [
  ` + "`(?i)^(?:true|false|null)$`" + `,
]) || containsAny(finding["secret"], [
  "abcdefghijklmnopqrstuvwxyz"
]))
'''

[[rules]]
id = "acme-token"
regex = '''acme_[A-Za-z0-9]{32}'''
confidence = "high"
keywords = ["acme_"]
validate = '''
let r = http.get("https://acme.invalid/verify", {}); r.status == 200
'''
filter = '''
entropy(finding["secret"]) <= 3.8
'''

[[rules]]
id = "beta-token"
regex = '''(beta)_([a-z0-9]{20})'''
valueGroup = 2
keywords = ["beta_"]
filter = '''
entropy(finding["secret"]) < 3.5 || tokenRatio(finding["secret"]) >= 2.5
'''

[[rules]]
id = "gamma-token"
regex = '''gamma_[a-z0-9]{20}'''
keywords = ["gamma_"]
filter = '''
entropy(finding["secret"]) <= 2.0
|| matchesAny(finding["match"], [` + "`EXAMPLE$`" + `])
|| matchesAny(attributes["path"], [` + "`README\\.md$`" + `])
'''

[[rules]]
id = "delta-token"
regex = '''delta_[a-z0-9]{20}'''
filter = '''
let x = matchesAny(finding["secret"], [` + "`a`" + `]);
x
'''

[[rules]]
id = "helper"
regex = '''helper_[a-z]{8}'''
skipReport = true
`

func TestBetterleaksFile(t *testing.T) {
	p := write(t, "betterleaks.toml", betterleaksFile)
	r := Load([]string{p})
	if len(r.Problems) != 0 {
		t.Fatalf("problems: %v", r.Problems)
	}
	if got := len(r.Rules); got != 4 {
		t.Fatalf("loaded %d rules: %+v", got, r.Rules)
	}
	if a := loaded(r, "acme-token"); a.Entropy != 3.8 || len(a.Partial) != 0 {
		t.Fatalf("acme-token = %+v", a)
	}
	b := loaded(r, "beta-token")
	if b.Entropy != 3.5 || b.SecretGroup != 2 || len(b.Partial) != 1 || !strings.Contains(b.Partial[0], "tokenRatio") {
		t.Fatalf("beta-token = %+v", b)
	}
	g := loaded(r, "gamma-token")
	if g.Entropy != 2 || len(g.Partial) != 0 || len(g.Allowlists) != 1 || g.Allowlists[0].Target != TargetMatch {
		t.Fatalf("gamma-token = %+v", g)
	}
	if d := loaded(r, "delta-token"); len(d.Partial) != 1 || d.Entropy != 0 {
		t.Fatalf("delta-token = %+v", d)
	}
	if !strings.Contains(skipReason(r, "helper"), "skipReport") {
		t.Fatalf("helper not skipped: %+v", r.Skipped)
	}
	// The global filter: a regex allowlist and a literal one.
	if len(r.Global) != 2 {
		t.Fatalf("global = %+v", r.Global)
	}
}

func TestLimits(t *testing.T) {
	var b strings.Builder
	b.WriteString("[[rules]]\nid = \"huge\"\nregex = '''")
	for range 40 {
		b.WriteString(`[a-z]{1000}`)
	}
	b.WriteString("'''\n[[rules]]\nid = \"long\"\nregex = '''" + strings.Repeat("a", MaxPattern+1) + "'''\n")
	b.WriteString("[[rules]]\nid = \"nested\"\nregex = '''(?:\\w{1,300}){1,300}'''\n")
	b.WriteString("[[rules]]\nid = \"ok\"\nregex = '''acme_[a-z]{8}'''\n")
	r := Load([]string{write(t, "big.toml", b.String())})
	if len(r.Rules) != 1 || r.Rules[0].ID != "ok" {
		t.Fatalf("rules = %+v", r.Rules)
	}
	for _, id := range []string{"huge", "long", "nested"} {
		if got := skipReason(r, id); !strings.Contains(got, "too large") && !strings.Contains(got, "longer than") {
			t.Errorf("%s: %q", id, got)
		}
	}

	big := write(t, "huge.toml", strings.Repeat("#", MaxFileBytes+1))
	if r := Load([]string{big}); len(r.Problems) != 1 || !strings.Contains(r.Problems[0], "larger than") {
		t.Fatalf("problems = %v", r.Problems)
	}
}

func TestBrokenAndMissingFiles(t *testing.T) {
	good := write(t, "good.toml", "[[rules]]\nid = \"ok\"\nregex = '''acme_[a-z]{8}'''\n")
	broken := write(t, "broken.toml", "[[rules]\nid = ")
	missing := filepath.Join(t.TempDir(), "missing.toml")
	r := Load([]string{broken, good, missing})
	if len(r.Rules) != 1 {
		t.Fatalf("rules = %+v", r.Rules)
	}
	if len(r.Problems) != 2 || !strings.Contains(r.Problems[0], "broken.toml") || !strings.Contains(r.Problems[1], "missing.toml") {
		t.Fatalf("problems = %v", r.Problems)
	}
}

func TestExtendAndUnknownKeysAreNoted(t *testing.T) {
	p := write(t, "ext.toml", "[extend]\nuseDefault = true\n[[rules]]\nid = \"ok\"\nregex = '''x[0-9]{8}'''\nfancy = 1\n")
	r := Load([]string{p})
	joined := strings.Join(r.Notes, "\n")
	if !strings.Contains(joined, "extend") || !strings.Contains(joined, "fancy") {
		t.Fatalf("notes = %v", r.Notes)
	}
}

// The cache follows the file: an edit is read again.
func TestReloadOnChange(t *testing.T) {
	p := write(t, "r.toml", "[[rules]]\nid = \"one\"\nregex = '''one_[0-9]{8}'''\n")
	if r := Load([]string{p}); len(r.Rules) != 1 {
		t.Fatal(r)
	}
	if err := os.WriteFile(p, []byte("[[rules]]\nid = \"one\"\nregex = '''one_[0-9]{8}'''\n[[rules]]\nid = \"two\"\nregex = '''two_[0-9]{8}'''\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(p, later, later); err != nil {
		t.Fatal(err)
	}
	if r := Load([]string{p}); len(r.Rules) != 2 {
		t.Fatalf("after the edit: %+v", r.Rules)
	}
}

func TestSummary(t *testing.T) {
	r := Load([]string{write(t, "s.toml", gitleaksFile)})
	s := r.Summary()
	if !strings.Contains(s, "2 rules imported") || !strings.Contains(s, "7 skipped") {
		t.Fatalf("summary = %q", s)
	}
}

// TestUpstreamGitleaksConfig downloads the current gitleaks default
// configuration (MIT, never committed) and reports how many of its rules
// load and why the others do not. Offline, it is skipped.
// TestUpstreamGitleaksConfigRealDataPlane in internal/daemon also checks
// the data plane compiles every rule that loads.
func TestUpstreamGitleaksConfig(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	const url = "https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Skipf("offline: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Skipf("download: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxFileBytes))
	if err != nil {
		t.Skipf("download: %v", err)
	}
	r := Load([]string{write(t, "gitleaks.toml", string(b))})
	reasons := map[string]int{}
	for _, s := range r.Skipped {
		reasons[s.Reason]++
	}
	t.Logf("upstream gitleaks: %s; skipped by reason: %v; notes: %v", r.Summary(), reasons, r.Notes)
	if len(r.Problems) > 0 || len(r.Rules) < 150 {
		t.Fatalf("%s: %v", r.Summary(), r.Problems)
	}
	for _, s := range r.Skipped {
		if !strings.Contains(s.Reason, "path") {
			t.Logf("%s skipped for a reason other than a file path: %s", s.ID, s.Reason)
		}
	}
}
