// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"os"
	"strings"
	"testing"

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
	if err := os.Chmod(p, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := checkSessionFiles([]string{p}); err == nil || !strings.Contains(err.Error(), "writable by other users") {
		t.Errorf("world-writable file: %v", err)
	}
}
