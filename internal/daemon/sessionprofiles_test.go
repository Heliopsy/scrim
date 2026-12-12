// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/stores"
)

func TestOverlayPolicyScopesEachProfile(t *testing.T) {
	base := policy.Config{Default: "deny", Rules: []policy.RuleSpec{
		{Name: "forward", Decision: "allow", When: `op == "llm.forward"`},
		{Name: policy.BuiltinInjectRule, Decision: "allow", When: `op == "inject" && dest.host == "api.base.test"`},
	}}
	b := policy.Config{Default: "allow", Rules: []policy.RuleSpec{
		{Name: "no-forward", Decision: "deny", When: `op == "llm.forward"`},
	}}
	got := overlayPolicy(base, []profilePolicy{
		{id: "aaaa", sessions: []string{"sa"}, stores: []string{"repoa"}, names: []string{"a-key"}},
		{id: "bbbb", sessions: []string{"sb1", "sb2"}, rules: &b, stores: []string{"repob"}},
	}, []string{"scrim-session-config-cccc"})
	rs, err := policy.Compile(got)
	if err != nil {
		t.Fatalf("compile: %v\n%+v", err, got)
	}
	req := func(session string, act policy.Action, store, name, host string) policy.Effect {
		r := policy.Request{Action: act, Store: store, Name: name, Host: host,
			Agent: policy.Agent{ID: "uid:1/x", Kind: policy.IdentitySession, Session: session}}
		if store != "" {
			r.Ref = stores.MustParseRef(store + "://app.env#KEY")
		}
		return rs.Evaluate(r).Effect
	}
	for _, c := range []struct {
		name    string
		session string
		act     policy.Action
		store   string
		cname   string
		host    string
		want    policy.Effect
	}{
		{"A forwards under the daemon's rules", "sa", policy.ActionForward, "", "", "", policy.Allow},
		{"a session without profile forwards", "other", policy.ActionForward, "", "", "", policy.Allow},
		{"B's own rule denies forwarding in B", "sb1", policy.ActionForward, "", "", "", policy.Deny},
		{"in every B session", "sb2", policy.ActionForward, "", "", "", policy.Deny},
		{"B's default applies in B", "sb1", policy.ActionRead, "", "", "", policy.Allow},
		{"the daemon's default elsewhere", "sa", policy.ActionRead, "", "", "", policy.Deny},
		{"A's store is A's", "sb1", policy.ActionInject, "repoa", "", "api.base.test", policy.Deny},
		{"not for a session without profile", "other", policy.ActionInject, "repoa", "", "api.base.test", policy.Deny},
		{"A's catalog name is A's", "other", policy.ActionInject, "base", "a-key", "api.base.test", policy.Deny},
		{"A injects its own", "sa", policy.ActionInject, "repoa", "a-key", "api.base.test", policy.Allow},
		{"B's store not for A", "sa", policy.ActionRestore, "repob", "", "", policy.Deny},
		{"the built-in rule still applies in B", "sb1", policy.ActionInject, "repob", "", "api.base.test", policy.Allow},
		{"an idle profile's values are used by nobody", "sa", policy.ActionInject, "scrim-session-config-cccc", "", "api.base.test", policy.Deny},
		{"nor restored", "other", policy.ActionRestore, "scrim-session-config-cccc", "", "", policy.Deny},
	} {
		if e := req(c.session, c.act, c.store, c.cname, c.host); e != c.want {
			t.Errorf("%s: %v, want %v", c.name, e, c.want)
		}
	}
	for _, r := range got.Rules {
		if strings.HasPrefix(r.Name, policy.BuiltinPrefix) && strings.Contains(r.When, "agent.session") {
			t.Errorf("built-in rule %s was scoped", r.Name)
		}
	}
	if len(overlayPolicy(base, nil, nil).Rules) != len(base.Rules) {
		t.Error("no profiles changed the rules")
	}
}

func TestLoosensPolicy(t *testing.T) {
	base := policy.Config{Default: "ask", Rules: []policy.RuleSpec{
		{Name: "no-exfil", Decision: "deny", When: `dest.host == "evil.test"`},
		{Name: policy.BuiltinInjectRule, Decision: "deny", When: `op == "inject"`},
	}}
	for _, c := range []struct {
		name string
		repo policy.Config
		want []string
	}{
		{"stricter and keeps nothing out", policy.Config{Default: "deny", Rules: []policy.RuleSpec{{Name: "no-exfil", Decision: "deny"}}}, []string{"no-exfil does not apply"}},
		{"looser default", policy.Config{Default: "allow"}, []string{"default is allow where yours is ask"}},
		{"an allow rule", policy.Config{Default: "deny", Rules: []policy.RuleSpec{{Name: "all", Decision: "allow"}}}, []string{"allows with rule all"}},
	} {
		got := loosensPolicy(base, c.repo)
		for _, w := range c.want {
			if !strings.Contains(got, w) || strings.Count(got, "\n") != 0 {
				t.Errorf("%s: %q lacks %q", c.name, got, w)
			}
		}
		if strings.Contains(got, policy.BuiltinInjectRule) {
			t.Errorf("%s: built-in rules still apply, but %q names one", c.name, got)
		}
	}
	if got := loosensPolicy(policy.Config{Default: "ask"}, policy.Config{Default: "deny"}); got != "" {
		t.Errorf("a stricter repository policy: %q", got)
	}
}

func TestFileWarningsKeepTheSessionsFiles(t *testing.T) {
	ws := []config.Warning{
		{Key: "policy.default", Source: config.Source{Kind: config.SourceFile, Name: "/repo/.scrim.yaml:3"}, Message: "ignored: enforced"},
		{Key: "log.level", Source: config.Source{Kind: config.SourceFile, Name: "/home/u/.config/scrim/config.yaml:2"}, Message: "unknown"},
		{Key: "stores.x", Source: config.Source{Kind: config.SourceFile, Name: "/repo/.scrim.yaml.bak:1"}, Message: "other file"},
	}
	got := fileWarnings(ws, []string{"/repo/.scrim.yaml"})
	if len(got) != 1 || !strings.Contains(got[0], "policy.default") || !strings.Contains(got[0], "ignored: enforced") {
		t.Fatalf("got %q", got)
	}
}

func TestCheckSessionFilesRefusesLooseFiles(t *testing.T) {
	if _, err := checkSessionFiles([]string{"relative.yaml"}); err == nil {
		t.Error("relative path accepted")
	}
	dir := t.TempDir()
	if _, err := checkSessionFiles([]string{dir}); err == nil {
		t.Error("directory accepted")
	}
	p := dir + "/.scrim.yaml"
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := checkSessionFiles([]string{p}); err != nil {
		t.Errorf("private file refused: %v", err)
	}
	if runtime.GOOS == "windows" {
		return // mode bits say nothing there; checkSessionFiles checks the owner only
	}
	if err := os.Chmod(p, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := checkSessionFiles([]string{p}); err == nil || !strings.Contains(err.Error(), "writable by other users") {
		t.Errorf("world-writable file: %v", err)
	}
}
