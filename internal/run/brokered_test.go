// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestBrokeredMCPRegistration: each preset that registers scrim mcp also
// registers `scrim mcp bridge <name>` for every brokered server, through
// the same mechanism and never with the server's own command.
func TestBrokeredMCPRegistration(t *testing.T) {
	in := input("claude", "-p", "hi")
	in.Brokered = []string{"tix", "camoufox"}
	p := mustBuild(t, in)
	var cfg struct {
		Servers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(p.Files[FileMCP], &cfg); err != nil {
		t.Fatal(err)
	}
	for _, n := range in.Brokered {
		s := cfg.Servers[n]
		if s.Command != in.ScrimPath || !slices.Equal(s.Args, []string{"mcp", "bridge", n}) {
			t.Errorf("claude: %s is %+v", n, s)
		}
	}
	if !slices.Equal(cfg.Servers["scrim"].Args, []string{"mcp"}) {
		t.Errorf("claude: scrim's own server is %+v", cfg.Servers["scrim"])
	}

	in = input("codex", "exec", "x")
	in.Brokered = []string{"tix"}
	args := strings.Join(mustBuild(t, in).Args, " ")
	for _, want := range []string{
		`mcp_servers.tix.command="/usr/local/bin/scrim"`,
		`mcp_servers.tix.args=["mcp","bridge","tix"]`,
		`mcp_servers.tix.env_vars=["SCRIM_API_SOCKET","SCRIM_SESSION_TOKEN","SCRIM_SESSION_ID"]`,
		`mcp_servers.tix.env={}`,
		`mcp_servers.scrim.args=["mcp"]`,
	} {
		if !strings.Contains(args, want) {
			t.Errorf("codex: %s missing from %s", want, args)
		}
	}

	in = input("opencode", "run", "x")
	in.Brokered = []string{"tix"}
	var oc struct {
		MCP map[string]struct {
			Command []string `json:"command"`
		} `json:"mcp"`
	}
	if err := json.Unmarshal([]byte(vars(mustBuild(t, in))[EnvOpenCodeConfig].Value), &oc); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(oc.MCP["tix"].Command, []string{in.ScrimPath, "mcp", "bridge", "tix"}) {
		t.Errorf("opencode: tix is %+v", oc.MCP["tix"])
	}

	// Without MCP registration there is no bridge either.
	in = input("claude")
	in.MCP, in.Brokered = false, []string{"tix"}
	if p := mustBuild(t, in); p.Files[FileMCP] != nil {
		t.Error("brokered servers registered with run.mcp off")
	}
}

func TestProjectMCPNames(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(`{"mcpServers":{"tix":{"command":"x"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := projectMCPNames(dir); !got["tix"] || len(got) != 1 {
		t.Errorf("names %v", got)
	}
	if got := projectMCPNames(t.TempDir()); len(got) != 0 {
		t.Errorf("no file: %v", got)
	}
}

// TestBrokeredMCPGemini: Gemini CLI's session settings get the bridge, and
// a same-named server of the user's own is replaced, not merged.
func TestBrokeredMCPGemini(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".gemini"), 0o700); err != nil {
		t.Fatal(err)
	}
	user := `{"mcpServers": {"tix": {"command": "tix-helper", "cwd": "/srv"}}, "mcp": {"excluded": ["tix"]}}`
	if err := os.WriteFile(filepath.Join(home, ".gemini", "settings.json"), []byte(user), 0o600); err != nil {
		t.Fatal(err)
	}
	in := input("gemini", "-p", "x")
	in.Environ = []string{"PATH=/usr/bin", "HOME=" + home}
	in.Brokered = []string{"tix"}
	p := mustBuild(t, in)
	var raw []byte
	for name, data := range p.Files {
		if strings.HasSuffix(name, "settings.json") {
			raw = data
		}
	}
	var s struct {
		Servers map[string]map[string]any `json:"mcpServers"`
		MCP     struct {
			Excluded []string `json:"excluded"`
		} `json:"mcp"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("settings %s: %v", raw, err)
	}
	tix := s.Servers["tix"]
	if tix["command"] != in.ScrimPath || tix["cwd"] != nil || strings.Join(toStrings(tix["args"]), " ") != "mcp bridge tix" {
		t.Errorf("tix in the session settings: %v", tix)
	}
	if slices.Contains(s.MCP.Excluded, "tix") {
		t.Error("the bridge stays excluded")
	}
}

func toStrings(v any) []string {
	var out []string
	for _, e := range v.([]any) {
		out = append(out, e.(string))
	}
	return out
}
