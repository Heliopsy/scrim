// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/config"
	pb "github.com/heliopsy/scrim/internal/dataplane/dataplanev1"
	"github.com/heliopsy/scrim/internal/status"
)

// importRuleFile is a synthetic gitleaks-format file: two rules that load,
// one with a lookahead and one with a backreference.
const importRuleFile = `
[allowlist]
stopwords = ["placeholder"]

[[rules]]
id = "acme-token"
regex = '''acme_[A-Za-z0-9]{32}'''
keywords = ["acme_"]
entropy = 3.0

[[rules.allowlists]]
regexTarget = "match"
regexes = ['''EXAMPLE''']

[[rules]]
id = "beta-key"
regex = '''beta_key\s*=\s*"([a-z0-9]{24})"'''
secretGroup = 1

[[rules]]
id = "acme-lookahead"
regex = '''acme_(?=x)x'''

[[rules]]
id = "beta-backref"
regex = '''(beta)\1'''
`

func writeRuleFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "rules.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func importConfig(t *testing.T, enabled bool, extra string, files ...string) *config.Config {
	t.Helper()
	body := "redaction:\n  rules:\n    import:\n      enabled: " + map[bool]string{true: "true", false: "false"}[enabled] +
		"\n      files: [" + strings.Join(files, ", ") + "]\n" + extra
	return buildConfig(t, body)
}

func importedSnapshot(t *testing.T, cfg *config.Config) *pb.RedactionSettings {
	t.Helper()
	b := &SnapshotBuilder{Config: func() *config.Config { return cfg }}
	b.SetKeys(testRing(t))
	s, err := b.Build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s.GetRedaction()
}

func TestImportedRulesReachTheSnapshot(t *testing.T) {
	p := writeRuleFile(t, importRuleFile)
	r := importedSnapshot(t, importConfig(t, true, "", p))
	if len(r.GetImportedRules()) != 2 {
		t.Fatalf("rules = %v", r.GetImportedRules())
	}
	a := r.GetImportedRules()[0]
	if a.GetId() != "acme-token" || a.GetEntropy() != 3 || strings.Join(a.GetKeywords(), ",") != "acme_" ||
		len(a.GetAllowlists()) != 1 || a.GetAllowlists()[0].GetTarget() != pb.AllowlistTarget_ALLOWLIST_TARGET_MATCH {
		t.Fatalf("acme-token = %v", a)
	}
	if b := r.GetImportedRules()[1]; b.GetSecretGroup() != 1 {
		t.Fatalf("beta-key = %v", b)
	}
	if g := r.GetImportedAllowlists(); len(g) != 1 || strings.Join(g[0].GetStopwords(), ",") != "placeholder" {
		t.Fatalf("global = %v", g)
	}
}

// Off, the snapshot is the one without the setting and the files are not
// read; the group switch turns the import off too.
func TestImportedRulesOff(t *testing.T) {
	p := writeRuleFile(t, importRuleFile)
	base := importedSnapshot(t, buildConfig(t, ""))
	for name, cfg := range map[string]*config.Config{
		"flag off":      importConfig(t, false, "", p, filepath.Join(t.TempDir(), "missing.toml")),
		"detectors off": importConfig(t, true, "  detectors:\n    enabled: false\n", p),
	} {
		r := importedSnapshot(t, cfg)
		if len(r.GetImportedRules()) != 0 || len(r.GetImportedAllowlists()) != 0 {
			t.Fatalf("%s: rules reached the snapshot: %v", name, r.GetImportedRules())
		}
		if name == "flag off" {
			if r.String() != base.String() {
				t.Fatalf("flag off changed the snapshot:\n%v\n%v", r, base)
			}
			if f := ImportedRulesFinding(cfg); f.Outcome != status.Pass || !strings.Contains(f.Message, "off") {
				t.Fatalf("flag off finding: %+v", f)
			}
			if d := detectorProtection(cfg).Detail; d != detectorProtection(buildConfig(t, "")).Detail {
				t.Fatalf("flag off changed the status line: %s", d)
			}
		}
	}
}

func TestImportedRulesDisableList(t *testing.T) {
	p := writeRuleFile(t, importRuleFile)
	cfg := buildConfig(t, "redaction:\n  rules:\n    import:\n      enabled: true\n      files: ["+p+"]\n      disable: [beta-key]\n")
	got := importedSnapshot(t, cfg).GetImportedRules()
	if len(got) != 1 || got[0].GetId() != "acme-token" {
		t.Fatalf("rules = %v", got)
	}
	if f := ImportedRulesFinding(cfg); !strings.Contains(f.Message, "beta-key: turned off") {
		t.Fatalf("finding = %+v", f)
	}
}

func TestImportedRulesFinding(t *testing.T) {
	p := writeRuleFile(t, importRuleFile)
	cfg := importConfig(t, true, "", p, filepath.Join(t.TempDir(), "missing.toml"))
	f := ImportedRulesFinding(cfg)
	if f.Outcome != status.Warn {
		t.Fatalf("outcome %s: %s", f.Outcome, f.Message)
	}
	for _, want := range []string{"2 rules imported, 2 skipped", "acme-lookahead: lookaround", "beta-backref: backreferences", "missing.toml"} {
		if !strings.Contains(f.Message, want) {
			t.Errorf("finding lacks %q: %s", want, f.Message)
		}
	}
	if d := detectorProtection(cfg).Detail; !strings.Contains(d, "imported rules: 2 rules imported, 2 skipped, 0 partial, 1 unreadable files") {
		t.Errorf("status line: %s", d)
	}
	ok := importConfig(t, true, "", writeRuleFile(t, "[[rules]]\nid = \"ok\"\nregex = '''ok_[0-9]{8}'''\n"))
	if f := ImportedRulesFinding(ok); f.Outcome != status.Pass || !strings.Contains(f.Message, "1 rules imported, 0 skipped") {
		t.Fatalf("all loaded: %+v", f)
	}
	none := importConfig(t, true, "")
	if f := ImportedRulesFinding(none); f.Outcome != status.Warn || !strings.Contains(f.Message, "no file") {
		t.Fatalf("no files: %+v", f)
	}
}

// A system file that enforces the import settings keeps a user file from
// turning the import on.
func TestImportedRulesEnforced(t *testing.T) {
	dir := t.TempDir()
	sys := filepath.Join(dir, "etc")
	if err := os.MkdirAll(sys, 0o750); err != nil {
		t.Fatal(err)
	}
	head := "apiVersion: " + config.APIVersion + "\nkind: Config\n"
	if err := os.WriteFile(filepath.Join(sys, "config.yaml"), []byte(head+"enforce: [redaction.rules.import]\n"+
		"redaction:\n  rules:\n    import:\n      enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	user := filepath.Join(dir, "home", ".config", "scrim", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(user), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(user, []byte(head+"redaction:\n  rules:\n    import:\n      enabled: true\n      files: ["+
		writeRuleFile(t, importRuleFile)+"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Build(config.Options{Registry: config.Default, SystemDir: sys,
		Environ: []string{"HOME=" + filepath.Join(dir, "home")}})
	if err != nil {
		t.Fatal(err)
	}
	if RulesImportEnabled.Get(cfg) {
		t.Fatal("a user file turned on an import the system file enforces off")
	}
	// Without the lock the user file turns it on: the test reads both files.
	if err := os.WriteFile(filepath.Join(sys, "config.yaml"), []byte(head+
		"redaction:\n  rules:\n    import:\n      enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unlocked, err := config.Build(config.Options{Registry: config.Default, SystemDir: sys,
		Environ: []string{"HOME=" + filepath.Join(dir, "home")}})
	if err != nil || !RulesImportEnabled.Get(unlocked) {
		t.Fatalf("the user file was not read: %v", err)
	}
	if r := importedSnapshot(t, cfg); len(r.GetImportedRules()) != 0 {
		t.Fatalf("rules = %v", r.GetImportedRules())
	}
}

// The watcher triggers a push when a configured rule file changes, and
// follows the file list of a new configuration.
func TestRuleFileWatcher(t *testing.T) {
	p := writeRuleFile(t, importRuleFile)
	// other sits in the watched directory, so the path filter decides.
	other := filepath.Join(filepath.Dir(p), "other.toml")
	if err := os.WriteFile(other, []byte(importRuleFile), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := importConfig(t, true, "", p)
	pushed := make(chan struct{}, 16)
	w, err := newRuleWatcher(func() { pushed <- struct{}{} }, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { w.run(ctx); close(done) }()
	w.sync(cfg)
	edit := func(path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(importRuleFile+"\n# edited\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(want bool) {
		t.Helper()
		select {
		case <-pushed:
			if !want {
				t.Fatal("pushed for a file that is not configured")
			}
		case <-time.After(500 * time.Millisecond):
			if want {
				t.Fatal("no push after the rule file changed")
			}
		}
	}
	// settle consumes pushes until none has come for a while. One write can
	// reach the watcher as several events (Windows reports a truncate and a
	// write separately), and with a 1 ms debounce each can push on its own,
	// the late ones after the first push was received.
	settle := func() {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case <-pushed:
			case <-time.After(300 * time.Millisecond):
				return
			case <-deadline:
				t.Fatal("pushes did not stop after one edit")
			}
		}
	}
	edit(p)
	wait(true)
	settle()
	edit(other)
	wait(false)
	// Import off: nothing is watched.
	w.sync(importConfig(t, false, "", p))
	edit(p)
	wait(false)
	cancel()
	<-done
}
