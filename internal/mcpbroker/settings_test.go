// SPDX-License-Identifier: AGPL-3.0-only

package mcpbroker

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/heliopsy/scrim/internal/config"
)

// load builds a configuration from body, the YAML below the header.
func load(t *testing.T, body string) (*config.Config, error) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "config.yaml")
	data := "apiVersion: " + config.APIVersion + "\nkind: " + config.FileKind + "\n" + body
	if err := os.WriteFile(f, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Build(config.Options{ConfigPaths: []string{f}, Environ: []string{"HOME=" + t.TempDir()}})
}

func TestServersFromConfig(t *testing.T) {
	cfg, err := load(t, `mcp:
  servers:
    tix:
      command: tix
      args: [mcp, --config, /dev/null, --no-discovery]
      env:
        TIX_SERVER_URL: https://tix.example.org
        TIX_TOKEN: {secret: "bao://kv/agents/tix#token"}
      network: direct
      deny-tools: [task_delete]
    camoufox:
      command: /opt/camoufox/camoufox-mcp
      args: [work]
      display: true
      network: direct
      as: exec-user
      ask-tools: [browser_*]
    plain:
      command: /usr/bin/plain
`)
	if err != nil {
		t.Fatal(err)
	}
	servers, err := ServersFrom(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tix := servers["tix"]
	if tix == nil || tix.Command != "tix" || len(tix.Args) != 4 || tix.Network != NetworkDirect || tix.Display || tix.As != AsScrim {
		t.Fatalf("tix: %+v", tix)
	}
	if len(tix.Env) != 2 || tix.Env[0].Name != "TIX_SERVER_URL" || tix.Env[1].Value.Ref != "bao://kv/agents/tix#token" {
		t.Errorf("tix env: %+v", tix.Env)
	}
	if got := tix.Tools.Check("task_delete"); got != Denied {
		t.Errorf("task_delete: %v, want denied", got)
	}
	if got := tix.Tools.Check("task_list"); got != Allowed {
		t.Errorf("task_list: %v, want allowed", got)
	}
	cf := servers["camoufox"]
	if cf == nil || !cf.Display || cf.As != AsExecUser || cf.Tools.Check("browser_click") != Ask {
		t.Errorf("camoufox: %+v", cf)
	}
	plain := servers["plain"]
	if plain.Network != NetworkScrim || plain.As != AsScrim || plain.Display {
		t.Errorf("defaults: %+v, want network scrim, as scrim, no display", plain)
	}
	if got := StoreRefs(cfg); len(got) != 1 || got[0] != "bao://kv/agents/tix#token" {
		t.Errorf("store refs: %v", got)
	}
	if r := tix.rendered(); r != "tix mcp --config /dev/null --no-discovery" {
		t.Errorf("rendered: %q", r)
	}
}

func TestServersConfigRefused(t *testing.T) {
	for name, body := range map[string]string{
		"reserved":       "scrim: {command: /bin/true}",
		"no command":     "x: {args: [a]}",
		"relative path":  "x: {command: bin/tix}",
		"literal secret": "x: {command: /bin/true, env: {T: {secret: hunter2hunter2}}}",
		"bad network":    "x: {command: /bin/true, network: vpn}",
		"bad as":         "x: {command: /bin/true, as: root}",
		"unknown field":  "x: {command: /bin/true, shell: true}",
		"bad env name":   "x: {command: /bin/true, env: {'A-B': c}}",
		"bad display":    "x: {command: /bin/true, display: yes-please}",
		"extra key":      "x: {command: /bin/true, args: [{secret: 'env:T', other: 1}]}",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := load(t, "mcp:\n  servers:\n    "+body+"\n"); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestToolPolicy(t *testing.T) {
	p := ToolPolicy{Allow: []string{"task_*", "whoami"}, Deny: []string{"task_delete"}, Ask: []string{"task_close", "task_delete"}}
	for tool, want := range map[string]Verdict{
		"whoami": Allowed, "task_list": Allowed, "task_close": Ask, "task_delete": Denied, "shell": NotListed,
	} {
		if got := p.Check(tool); got != want {
			t.Errorf("%s: %v, want %v", tool, got, want)
		}
	}
	if p.Visible("task_delete") || p.Visible("shell") || !p.Visible("task_close") {
		t.Error("tools/list visibility does not follow the lists")
	}
}
