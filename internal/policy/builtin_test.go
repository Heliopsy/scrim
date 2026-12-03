// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/config"
)

func builtinCfg(t *testing.T, env ...string) *config.Config {
	t.Helper()
	c, err := config.Build(config.Options{Registry: config.Default, SystemDir: t.TempDir(), Environ: env})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestBuiltinInjectRule: with the shipped defaults (policy.default deny, no
// rules) an identified agent's injection is allowed, an unknown caller's is
// not, a deny rule in the file still wins, and the rule can be made an ask or
// switched off.
func TestBuiltinInjectRule(t *testing.T) {
	agent := Agent{ID: "dev", Kind: IdentitySession, Session: "s1"}
	inj := Request{Agent: agent, Action: ActionInject, Host: "api.github.com", Method: "GET"}

	c, err := FromConfig(builtinCfg(t))
	if err != nil {
		t.Fatal(err)
	}
	rs := mustCompile(t, c)
	if r := rs.Evaluate(inj); r.Effect != Allow || r.Rule != BuiltinInjectRule {
		t.Fatalf("default config: %+v", r)
	}
	if r := rs.Evaluate(Request{Action: ActionInject, Host: "api.github.com"}); r.Effect != Deny || !r.Default {
		t.Fatalf("unknown caller: %+v", r)
	}
	if r := rs.Evaluate(Request{Agent: agent, Action: ActionWrite}); r.Effect != Deny || !r.Default {
		t.Fatalf("other operations keep the default: %+v", r)
	}
	// The data plane decides it locally for a known caller, and asks for a
	// caller it cannot place.
	s := rs.Snapshot(1, false)
	if r := s.Evaluate(inj); r.Outcome != OutcomeAllow || r.Rule != BuiltinInjectRule {
		t.Fatalf("data plane: %+v", r)
	}
	if r := s.EvaluateUnknownAgent(inj); r.Outcome != OutcomeControlPlane || r.Ask != AskResidual {
		t.Fatalf("data plane, unplaced caller: %+v", r)
	}

	// A deny rule in the file wins over the built-in allow.
	c, err = WithBuiltins(builtinCfg(t), Config{Default: "deny", Rules: []RuleSpec{
		{Name: "no-admin", Decision: "deny", When: `op == "inject" && dest.path.startsWith("/admin")`},
	}})
	if err != nil {
		t.Fatal(err)
	}
	rs = mustCompile(t, c)
	admin := inj
	admin.Path = "/admin/keys"
	if r := rs.Evaluate(admin); r.Effect != Deny || r.Rule != "no-admin" {
		t.Fatalf("deny rule: %+v", r)
	}

	c, _ = FromConfig(builtinCfg(t, "SCRIM_POLICY_BUILTIN_INJECT=ask"))
	if r := mustCompile(t, c).Evaluate(inj); r.Effect != Ask || r.Rule != BuiltinInjectRule {
		t.Fatalf("ask: %+v", r)
	}
	c, _ = FromConfig(builtinCfg(t, "SCRIM_POLICY_BUILTIN_INJECT=off"))
	if r := mustCompile(t, c).Evaluate(inj); r.Effect != Deny || !r.Default || slices.ContainsFunc(c.Rules, func(r RuleSpec) bool { return r.Name == BuiltinInjectRule }) {
		t.Fatalf("off: %+v", r)
	}

	if _, err := WithBuiltins(builtinCfg(t), Config{Rules: []RuleSpec{{Name: "builtin.mine", Decision: "allow"}}}); err == nil ||
		!strings.Contains(err.Error(), "reserved") {
		t.Fatalf("reserved prefix accepted: %v", err)
	}
}

// TestBuiltinUserSSHRule: with the shipped defaults a scrim run session may
// sign with the user's own keys for any host, nobody else may, catalog keys
// keep the default, a deny rule in the file still wins, and the rule can be
// made an ask or switched off.
func TestBuiltinUserSSHRule(t *testing.T) {
	session := Agent{ID: "dev", Kind: IdentitySession, Session: "s1"}
	user := Request{Agent: session, Action: ActionSign, Name: "~/.ssh/id_ed25519", Host: "example.org",
		SSH: SSHRequest{Kind: SSHKindUserauth, User: "git", Key: "SHA256:k", Source: SSHSourceUser}}

	c, err := FromConfig(builtinCfg(t))
	if err != nil {
		t.Fatal(err)
	}
	rs := mustCompile(t, c)
	if r := rs.Evaluate(user); r.Effect != Allow || r.Rule != BuiltinUserSSHRule {
		t.Fatalf("default config: %+v", r)
	}
	list := user
	list.SSH = SSHRequest{Kind: SSHKindList, Key: "SHA256:k", Source: SSHSourceUser}
	if !rs.MayAllow(list, "ssh.kind", "ssh.user", "ssh.namespace") {
		t.Fatal("the user's key is not offered")
	}
	peer := user
	peer.Agent = Agent{ID: "peer:1000", Kind: IdentityPeer}
	if r := rs.Evaluate(peer); r.Effect != Deny || !r.Default {
		t.Fatalf("a caller that is not a session: %+v", r)
	}
	catalog := user
	catalog.SSH.Source = SSHSourceCatalog
	if r := rs.Evaluate(catalog); r.Effect != Deny || !r.Default {
		t.Fatalf("catalog keys keep the default: %+v", r)
	}

	c, err = WithBuiltins(builtinCfg(t), Config{Default: "deny", Rules: []RuleSpec{
		{Name: "no-prod", Decision: "deny", When: `op == "ssh.sign" && dest.host == "prod.example.org"`},
	}})
	if err != nil {
		t.Fatal(err)
	}
	prod := user
	prod.Host = "prod.example.org"
	if r := mustCompile(t, c).Evaluate(prod); r.Effect != Deny || r.Rule != "no-prod" {
		t.Fatalf("deny rule: %+v", r)
	}

	c, _ = FromConfig(builtinCfg(t, "SCRIM_POLICY_BUILTIN_USER_SSH_KEYS=ask"))
	if r := mustCompile(t, c).Evaluate(user); r.Effect != Ask || r.Rule != BuiltinUserSSHRule {
		t.Fatalf("ask: %+v", r)
	}
	c, _ = FromConfig(builtinCfg(t, "SCRIM_POLICY_BUILTIN_USER_SSH_KEYS=off"))
	if r := mustCompile(t, c).Evaluate(user); r.Effect != Deny || !r.Default {
		t.Fatalf("off: %+v", r)
	}
}
