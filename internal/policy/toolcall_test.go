// SPDX-License-Identifier: AGPL-3.0-only

package policy

import "testing"

// TestToolCallRules matches rules on the attributes of an agent's tool call
// (op tool.call): the tool name, the MCP server, and the command and path
// from its arguments.
func TestToolCallRules(t *testing.T) {
	rs, err := Compile(Config{Default: "deny", Rules: []RuleSpec{
		{Name: "push-protected", Decision: "ask", When: `op == "tool.call" && tool.name == "Bash" &&
			tool.input.command.matches("^git push( .*)? (origin )?(main|master|release/.*)( |$)")`},
		{Name: "no-rm-rf", Decision: "deny", When: `op == "tool.call" && tool.input.command.matches("(^|[;&| ])rm -[a-zA-Z]*r[a-zA-Z]*f")`},
		{Name: "cluster-apply", Decision: "ask", When: `op == "tool.call" &&
			["kubectl", "helm", "terraform"].exists(c, tool.input.command.startsWith(c + " ")) &&
			["apply", "delete", "install", "upgrade", "uninstall", "destroy"].exists(v, tool.input.command.contains(" " + v))`},
		{Name: "prod-mcp", Decision: "ask", When: `op == "tool.call" && tool.server in ["prod-db", "billing"]`},
		{Name: "etc-writes", Decision: "deny", When: `op == "tool.call" && tool.name in ["Write", "Edit"] && tool.input.path.glob("/etc/**")`},
	}})
	if err != nil {
		t.Fatal(err)
	}
	call := func(tool, server, command, path string) Request {
		return Request{Agent: Agent{ID: "claude", Kind: IdentitySession}, Action: ActionToolCall, Tool: tool,
			ToolServer: server, ToolInput: ToolInput{Command: command, Path: path}}
	}
	for _, tc := range []struct {
		name string
		req  Request
		rule string
		eff  Effect
	}{
		{"push to main", call("Bash", "", "git push origin main", ""), "push-protected", Ask},
		{"push to a branch", call("Bash", "", "git push origin feature/x", ""), DefaultRule, Allow},
		{"rm -rf", call("Bash", "", "cd build && rm -rf .", ""), "no-rm-rf", Deny},
		{"rm -Rrf", call("Bash", "", "rm -Rrf x", ""), "no-rm-rf", Deny},
		{"rm -f", call("Bash", "", "rm -f x", ""), DefaultRule, Allow},
		{"kubectl apply", call("Bash", "", "kubectl apply -f deploy.yaml", ""), "cluster-apply", Ask},
		{"kubectl get", call("Bash", "", "kubectl get pods", ""), DefaultRule, Allow},
		{"terraform apply", call("Bash", "", "terraform apply plan.out", ""), "cluster-apply", Ask},
		{"mcp server", call("mcp__billing__refund", "billing", "", ""), "prod-mcp", Ask},
		{"other mcp server", call("mcp__github__list", "github", "", ""), DefaultRule, Allow},
		{"etc write", call("Write", "", "", "/etc/sudoers.d/x"), "etc-writes", Deny},
		{"home write", call("Write", "", "", "/home/me/x"), DefaultRule, Allow},
	} {
		res := rs.Evaluate(tc.req)
		if res.Rule != tc.rule || res.Effect != tc.eff {
			t.Errorf("%s: %s %s, want %s %s (errors %v)", tc.name, res.Rule, res.Effect, tc.rule, tc.eff, res.Errors)
		}
	}
	// The tool call attributes are empty for other operations, so tool rules
	// that test op do not touch them.
	if res := rs.Evaluate(Request{Agent: Agent{ID: "a", Kind: IdentitySession}, Action: ActionInject, Host: "x"}); res.Rule != DefaultRule {
		t.Errorf("inject matched %s", res.Rule)
	}
}

// TestOnlyToolRulesDecideToolCalls: a tool call is decided only by rules
// that name "tool.call" in their condition. Without one, it is allowed
// under every default, and a rule written for secret use (no op test, or
// another op) never touches it.
func TestOnlyToolRulesDecideToolCalls(t *testing.T) {
	call := Request{Agent: Agent{ID: "claude", Kind: IdentitySession}, Action: ActionToolCall, Tool: "Bash",
		ToolInput: ToolInput{Command: "git push origin main"}}
	broad := []RuleSpec{
		{Name: "deny-claude", Decision: "deny", When: `agent.id == "claude"`},
		{Name: "ask-everything", Decision: "ask"},
		{Name: "no-unknown", Decision: "deny", When: `!agent.known`},
		{Name: "tool-name-only", Decision: "deny", When: `tool.name == "Bash"`},
	}
	for _, def := range []string{"deny", "ask", "allow"} {
		rs, err := Compile(Config{Default: def, Rules: broad})
		if err != nil {
			t.Fatal(err)
		}
		res := rs.Evaluate(call)
		if res.Effect != Allow || res.Rule != DefaultRule || !res.Default || len(res.Matched) != 0 {
			t.Errorf("default %s: %+v", def, res)
		}
		// The same rules still apply to the operations they were written for.
		if res := rs.Evaluate(Request{Agent: call.Agent, Action: ActionWrite}); res.Rule == DefaultRule {
			t.Errorf("default %s: secret rules no longer apply: %+v", def, res)
		}
	}
	rs, err := Compile(Config{Default: "deny", Rules: append(broad,
		RuleSpec{Name: "push-asks", Decision: "ask", When: `op == "tool.call" && tool.input.command.startsWith("git push")`},
		RuleSpec{Name: "no-rm", Decision: "deny", When: `op in ["tool.call"] && tool.input.command.startsWith("rm ")`})})
	if err != nil {
		t.Fatal(err)
	}
	if res := rs.Evaluate(call); res.Effect != Ask || res.Rule != "push-asks" {
		t.Errorf("explicit ask: %+v", res)
	}
	call.ToolInput.Command = "rm x"
	if res := rs.Evaluate(call); res.Effect != Deny || res.Rule != "no-rm" {
		t.Errorf("explicit deny: %+v", res)
	}
}
