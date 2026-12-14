// SPDX-License-Identifier: AGPL-3.0-only

// Package agentplugins checks scrim's agent plugins (docs/agent-plugins.md)
// offline: the Claude Code and Codex marketplaces and plugins and the Gemini
// CLI extension parse, carry the fields their agent requires, point at files
// that exist, and run scrim commands the real command tree accepts.
package agentplugins

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/cli"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/install"
)

// root is the repository root, from this package's directory.
const root = "../.."

const (
	claudePlugin = "integrations/claude-code/scrim"
	codexPlugin  = "integrations/codex/scrim"
	geminiExt    = "integrations/gemini-extension"
)

// plugins are the three plugin directories, with the agent their hooks
// name and the variable their hook commands start the script from.
var plugins = []struct {
	dir, agent, rootVar, hooksFile string
	seconds                        bool
}{
	{claudePlugin, install.AgentClaude, `"${CLAUDE_PLUGIN_ROOT}"/scripts/scrim-hook`, "hooks/hooks.json", true},
	{codexPlugin, install.AgentCodex, `"${PLUGIN_ROOT}"/scripts/scrim-hook`, "hooks/hooks.json", true},
	{geminiExt, install.AgentGemini, `"${extensionPath}${/}scripts${/}scrim-hook"`, "hooks/hooks.json", false},
}

var kebab = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

func readJSON(t *testing.T, rel string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
}

func exists(t *testing.T, rel string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
		t.Errorf("%s: %v", rel, err)
	}
}

// relPath checks a manifest path: relative to its root, starting with ./,
// never leaving it.
func relPath(t *testing.T, what, p string) string {
	t.Helper()
	if !strings.HasPrefix(p, "./") || slices.Contains(strings.Split(p, "/"), "..") {
		t.Errorf("%s: path %q must start with ./ and stay inside its root", what, p)
	}
	return strings.TrimPrefix(p, "./")
}

// scrimVersion is the release the manifests must carry.
func scrimVersion(t *testing.T) string {
	var m map[string]string
	readJSON(t, ".release-please-manifest.json", &m)
	return m["."]
}

type manifest struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description"`
	License     string `json:"license"`
	Author      struct {
		Name string `json:"name"`
	} `json:"author"`
	Skills     string `json:"skills"`
	MCPServers string `json:"mcpServers"`
	Hooks      string `json:"hooks"`
}

// TestClaudeMarketplace follows code.claude.com/docs/en/plugin-marketplaces:
// name, owner.name and plugins with name and source; relative sources from
// the marketplace root; the entry name equal to the plugin's own.
func TestClaudeMarketplace(t *testing.T) {
	var mk struct {
		Name  string `json:"name"`
		Owner struct {
			Name string `json:"name"`
		} `json:"owner"`
		Plugins []struct {
			Name   string `json:"name"`
			Source string `json:"source"`
		} `json:"plugins"`
	}
	readJSON(t, ".claude-plugin/marketplace.json", &mk)
	if !kebab.MatchString(mk.Name) || mk.Owner.Name == "" || len(mk.Plugins) != 1 {
		t.Fatalf("marketplace: %+v", mk)
	}
	p := mk.Plugins[0]
	if dir := relPath(t, "plugins[0].source", p.Source); dir != claudePlugin {
		t.Fatalf("source %q, want ./%s", p.Source, claudePlugin)
	}
	var m manifest
	readJSON(t, claudePlugin+"/.claude-plugin/plugin.json", &m)
	if m.Name != p.Name || !kebab.MatchString(m.Name) {
		t.Errorf("plugin.json name %q, marketplace entry %q", m.Name, p.Name)
	}
	if m.Version != scrimVersion(t) || m.License == "" || m.Author.Name == "" || m.Description == "" {
		t.Errorf("plugin.json: %+v", m)
	}
	for _, f := range []string{".mcp.json", "hooks/hooks.json", "skills/scrim/SKILL.md", "README.md"} {
		exists(t, claudePlugin+"/"+f)
	}
	// hooks/hooks.json loads by itself; listing it in plugin.json too
	// would load it twice.
	if m.Hooks != "" {
		t.Errorf("plugin.json lists hooks (%q); Claude Code loads hooks/hooks.json on its own", m.Hooks)
	}
}

// TestCodexMarketplace follows developers.openai.com/codex/plugins/build:
// .agents/plugins/marketplace.json, which Codex reads before
// .claude-plugin/marketplace.json, lists the Codex plugin, never the Claude
// Code one, whose hooks answer in Claude Code's protocol.
func TestCodexMarketplace(t *testing.T) {
	var mk struct {
		Name    string `json:"name"`
		Plugins []struct {
			Name   string `json:"name"`
			Source struct {
				Source string `json:"source"`
				Path   string `json:"path"`
			} `json:"source"`
			Policy struct {
				Installation string `json:"installation"`
			} `json:"policy"`
		} `json:"plugins"`
	}
	readJSON(t, ".agents/plugins/marketplace.json", &mk)
	if !kebab.MatchString(mk.Name) || len(mk.Plugins) != 1 {
		t.Fatalf("marketplace: %+v", mk)
	}
	p := mk.Plugins[0]
	if p.Source.Source != "local" || relPath(t, "plugins[0].source.path", p.Source.Path) != codexPlugin {
		t.Fatalf("source %+v, want local ./%s", p.Source, codexPlugin)
	}
	if !slices.Contains([]string{"AVAILABLE", "INSTALLED_BY_DEFAULT", "NOT_AVAILABLE"}, p.Policy.Installation) {
		t.Errorf("policy.installation %q", p.Policy.Installation)
	}
	var m manifest
	readJSON(t, codexPlugin+"/.codex-plugin/plugin.json", &m)
	if m.Name != p.Name || !kebab.MatchString(m.Name) || m.Version != scrimVersion(t) {
		t.Errorf("plugin.json: %+v", m)
	}
	for _, f := range []string{m.Skills, m.MCPServers, m.Hooks} {
		exists(t, codexPlugin+"/"+relPath(t, "plugin.json", f))
	}
	exists(t, codexPlugin+"/skills/scrim/SKILL.md")
	// The Claude Code plugin is not a Codex plugin.
	if _, err := os.Stat(filepath.Join(root, claudePlugin, ".codex-plugin")); err == nil {
		t.Error("the Claude Code plugin has a .codex-plugin manifest")
	}
}

// TestGeminiExtension follows the Gemini CLI extension reference: name in
// lowercase with dashes, a version, the context file present.
func TestGeminiExtension(t *testing.T) {
	var m struct {
		Name            string `json:"name"`
		Version         string `json:"version"`
		Description     string `json:"description"`
		ContextFileName string `json:"contextFileName"`
		Settings        []struct {
			EnvVar string `json:"envVar"`
		} `json:"settings"`
	}
	readJSON(t, geminiExt+"/gemini-extension.json", &m)
	if !kebab.MatchString(m.Name) || m.Version != scrimVersion(t) || m.Description == "" {
		t.Errorf("gemini-extension.json: %+v", m)
	}
	exists(t, geminiExt+"/"+m.ContextFileName)
	exists(t, geminiExt+"/README.md")
	// Gemini CLI never passes a variable named like these to an
	// extension, so a setting that needs one would silently not work.
	for _, s := range m.Settings {
		if regexp.MustCompile(`(?i)TOKEN|SECRET|PASSWORD|KEY|AUTH|CREDENTIAL|CERT`).MatchString(s.EnvVar) {
			t.Errorf("setting %s: Gemini CLI never passes it to an extension", s.EnvVar)
		}
	}
}

// TestVersionsFollowReleases: release-please bumps every manifest version
// with scrim's.
func TestVersionsFollowReleases(t *testing.T) {
	var cfg struct {
		Packages map[string]struct {
			ExtraFiles []struct {
				Type, Path, JSONPath string
			} `json:"extra-files"`
		} `json:"packages"`
	}
	readJSON(t, "release-please-config.json", &cfg)
	for _, want := range []string{
		claudePlugin + "/.claude-plugin/plugin.json",
		codexPlugin + "/.codex-plugin/plugin.json",
		geminiExt + "/gemini-extension.json",
	} {
		found := false
		for _, f := range cfg.Packages["."].ExtraFiles {
			if f.Path == want && f.Type == "json" && f.JSONPath == "$.version" {
				found = true
			}
		}
		if !found {
			t.Errorf("release-please does not bump $.version in %s", want)
		}
	}
}

type hookHandler struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Command   string `json:"command"`
	Timeout   int    `json:"timeout"`
	OnFailure string `json:"onFailure"`
}

type hookGroup struct {
	Matcher string        `json:"matcher"`
	Hooks   []hookHandler `json:"hooks"`
}

// TestHooks checks each plugin's hooks: the events scrim handles for that
// agent (as `scrim install --hooks` installs them) plus SessionStart, each
// running the plugin's script with its own agent, the timeouts install
// uses, and nothing that blocks the agent when scrim is missing.
func TestHooks(t *testing.T) {
	for _, p := range plugins {
		t.Run(p.agent, func(t *testing.T) {
			var f struct {
				Hooks map[string][]hookGroup `json:"hooks"`
			}
			readJSON(t, p.dir+"/"+p.hooksFile, &f)
			want := append([]string{"SessionStart"}, install.EventsFor(p.agent)...)
			var got []string
			for ev := range f.Hooks {
				got = append(got, ev)
			}
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("events %v, want %v", got, want)
			}
			for ev, groups := range f.Hooks {
				if len(groups) != 1 || len(groups[0].Hooks) != 1 {
					t.Fatalf("%s: want one group with one handler", ev)
				}
				h := groups[0].Hooks[0]
				if wantCmd := "sh " + p.rootVar + " " + p.agent + " " + ev; h.Type != "command" || h.Command != wantCmd {
					t.Errorf("%s: command %q, want %q", ev, h.Command, wantCmd)
				}
				if h.OnFailure == "block" {
					t.Errorf("%s: onFailure block would lock out a user without the scrim binary", ev)
				}
				secs := install.HookTimeout
				switch ev {
				case "SessionStart":
					secs = 10
				case "PreToolUse", "BeforeTool":
					secs = install.ToolHookTimeout
				}
				if !p.seconds {
					secs *= 1000
				}
				if h.Timeout != secs {
					t.Errorf("%s: timeout %d, want %d", ev, h.Timeout, secs)
				}
				if p.agent == install.AgentGemini && h.Name == "" {
					t.Errorf("%s: Gemini CLI hooks need a name", ev)
				}
			}
		})
	}
}

// TestHookScriptsAreOneFile: each plugin ships the same script.
func TestHookScriptsAreOneFile(t *testing.T) {
	var first []byte
	for _, p := range plugins {
		path := filepath.Join(root, p.dir, "scripts", "scrim-hook")
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = b
		} else if !bytes.Equal(first, b) {
			t.Errorf("%s differs from %s/scripts/scrim-hook", path, plugins[0].dir)
		}
	}
}

type mcpServer struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
	EnvVars []string `json:"env_vars"`
}

// mcpServers returns each plugin's MCP server, by the file that declares it.
func mcpServers(t *testing.T) map[string]mcpServer {
	out := map[string]mcpServer{}
	for _, f := range []string{claudePlugin + "/.mcp.json", codexPlugin + "/.mcp.json", geminiExt + "/gemini-extension.json"} {
		var doc struct {
			MCPServers map[string]mcpServer `json:"mcpServers"`
		}
		readJSON(t, f, &doc)
		if len(doc.MCPServers) != 1 {
			t.Fatalf("%s: want one MCP server, got %d", f, len(doc.MCPServers))
		}
		for name, s := range doc.MCPServers {
			if name != "scrim" {
				t.Errorf("%s: server %q, want scrim (the name scrim run gives its own, which then wins)", f, name)
			}
			out[f] = s
		}
	}
	return out
}

// TestMCPServersRunScrim: each MCP server is `scrim mcp --plugin`, and the
// real command tree accepts it.
func TestMCPServersRunScrim(t *testing.T) {
	for f, s := range mcpServers(t) {
		if s.Command != "scrim" || !slices.Equal(s.Args, []string{"mcp", "--plugin"}) {
			t.Errorf("%s: %s %v, want scrim mcp --plugin", f, s.Command, s.Args)
		}
		if strings.HasPrefix(f, codexPlugin) {
			// Codex starts MCP servers with a reduced environment.
			for _, v := range []string{"XDG_RUNTIME_DIR", "SCRIM_API_SOCKET", "SCRIM_SESSION_ID"} {
				if !slices.Contains(s.EnvVars, v) {
					t.Errorf("%s: env_vars lacks %s", f, v)
				}
			}
		}
		res := runScrim(t, nil, "", s.Args...)
		if res.code != 0 {
			t.Errorf("%s: scrim %v: exit %d: %s", f, s.Args, res.code, res.stderr)
		}
	}
}

type result struct {
	stdout, stderr string
	code           int
}

// runScrim runs scrim's command tree in this process, with its own home and
// a local API socket nothing listens on.
func runScrim(t *testing.T, extraEnv []string, stdin string, args ...string) result {
	t.Helper()
	dir := t.TempDir()
	var out, errb bytes.Buffer
	e := &cli.Env{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb, Registry: config.Default,
		Environ: append([]string{"HOME=" + dir, "SCRIM_API_SOCKET=" + filepath.Join(dir, "none.sock")}, extraEnv...)}
	code := cli.Run(context.Background(), e, args)
	return result{stdout: out.String(), stderr: errb.String(), code: code}
}
