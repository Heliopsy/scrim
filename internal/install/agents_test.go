// SPDX-License-Identifier: AGPL-3.0-only

package install

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const userSettings = `{
  "theme": "dark",
  "hooks": {
    "PostToolUse": [
      {"matcher": "Edit", "hooks": [{"type": "command", "command": "prettier --write"}]}
    ]
  },
  "permissions": {"deny": ["Read(./.env)"]}
}
`

func TestMergeAndRemoveHooksKeepTheUsersSettings(t *testing.T) {
	merged, err := MergeHooks([]byte(userSettings), "/opt/scrim it's/scrim", AgentClaude, false)
	if err != nil {
		t.Fatal(err)
	}
	if !HasHooks(merged, AgentClaude) {
		t.Fatalf("hooks not installed:\n%s", merged)
	}
	s := string(merged)
	if !strings.Contains(s, "prettier --write") || !strings.Contains(s, `"Read(./.env)"`) {
		t.Fatalf("the user's settings were lost:\n%s", s)
	}
	if strings.Index(s, `"theme"`) > strings.Index(s, `"hooks"`) || strings.Index(s, `"hooks"`) > strings.Index(s, `"permissions"`) {
		t.Fatalf("key order changed:\n%s", s)
	}
	if c := HookCommand("/opt/scrim it's/scrim", AgentClaude, "PostToolUse", false); c != `'/opt/scrim it'\''s/scrim' hooks run --agent claude --event PostToolUse # scrim-hook` {
		t.Fatalf("command not quoted for sh: %s", c)
	}
	if want, _ := json.Marshal(HookCommand("/opt/scrim it's/scrim", AgentClaude, "PostToolUse", false)); !strings.Contains(s, string(want)) {
		t.Fatalf("hook command missing:\n%s", s)
	}
	if !strings.Contains(s, `"onFailure": "block"`) {
		t.Fatalf("the prompt hook does not block on failure:\n%s", s)
	}
	// Merging again replaces scrim's handlers instead of adding more.
	again, err := MergeHooks(merged, "/usr/local/bin/scrim", AgentClaude, false)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(again), HookMarker); n != len(HookEvents) || strings.Contains(string(again), "/opt/scrim") {
		t.Fatalf("second merge left %d scrim handlers:\n%s", n, again)
	}

	back, changed, empty, err := RemoveHooks(again)
	if err != nil || !changed || empty {
		t.Fatalf("remove: changed %v empty %v err %v", changed, empty, err)
	}
	var want, got any
	_ = json.Unmarshal([]byte(userSettings), &want)
	if err := json.Unmarshal(back, &got); err != nil {
		t.Fatal(err)
	}
	wb, _ := json.Marshal(want)
	gb, _ := json.Marshal(got)
	if !bytes.Equal(wb, gb) {
		t.Fatalf("remove did not restore the settings:\n%s", back)
	}

	fresh, err := MergeHooks(nil, "/usr/local/bin/scrim", AgentCodex, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, empty, _ := RemoveHooks(fresh); !empty {
		t.Fatal("a file holding only scrim's hooks is not reported empty after removal")
	}
	if _, err := MergeHooks([]byte(`[1]`), "/s", AgentClaude, false); err == nil {
		t.Fatal("a non-object settings file was accepted")
	}
}

// TestPreToolUseHook: the PreToolUse hook matches every tool, gets the long
// timeout an approval needs, and only with --fail-closed carries the flag
// (and, for Claude Code, blocks when it cannot run).
func TestPreToolUseHook(t *testing.T) {
	type handler struct {
		Command   string `json:"command"`
		Timeout   int    `json:"timeout"`
		OnFailure string `json:"onFailure"`
	}
	type group struct {
		Matcher string    `json:"matcher"`
		Hooks   []handler `json:"hooks"`
	}
	for _, tc := range []struct {
		agent      string
		failClosed bool
		onFailure  string
	}{
		{AgentClaude, false, ""}, {AgentClaude, true, "block"}, {AgentCodex, false, ""}, {AgentCodex, true, ""},
	} {
		doc, err := MergeHooks(nil, "/usr/local/bin/scrim", tc.agent, tc.failClosed)
		if err != nil {
			t.Fatal(err)
		}
		var f struct {
			Hooks map[string][]group `json:"hooks"`
		}
		if err := json.Unmarshal(doc, &f); err != nil {
			t.Fatal(err)
		}
		g := f.Hooks["PreToolUse"]
		if len(g) != 1 || g[0].Matcher != "*" || len(g[0].Hooks) != 1 {
			t.Fatalf("%s: PreToolUse groups %+v", tc.agent, g)
		}
		h := g[0].Hooks[0]
		want := "'/usr/local/bin/scrim' hooks run --agent " + tc.agent + " --event PreToolUse "
		if tc.failClosed {
			want += FailClosedFlag + " "
		}
		if h.Command != want+HookMarker || h.Timeout != ToolHookTimeout || h.OnFailure != tc.onFailure {
			t.Errorf("%s fail-closed %v: handler %+v", tc.agent, tc.failClosed, h)
		}
		if tc.failClosed && strings.Contains(string(doc), "PostToolUse "+FailClosedFlag) {
			t.Errorf("%s: --fail-closed reached another event:\n%s", tc.agent, doc)
		}
	}
}

func agentInstaller(t *testing.T, mode Mode) (*Installer, *bytes.Buffer) {
	t.Helper()
	home := t.TempDir()
	out := &bytes.Buffer{}
	in := &Installer{Mode: mode, Out: out, Root: t.TempDir(), Home: home,
		StateDir:        filepath.Join(home, ".local", "state", "scrim"),
		ClaudeConfigDir: filepath.Join(home, ".claude"), CodexHome: filepath.Join(home, ".codex"), GeminiHome: home,
		HookExecutable: "/usr/local/bin/scrim", Agents: []string{AgentClaude, AgentCodex},
		Managed: ManagedOptions{AnthropicBaseURL: "http://127.0.0.1:9790/anthropic", OpenAIBaseURL: "http://127.0.0.1:9790/openai/v1"}}
	return in, out
}

func TestHooksInstallAndUninstall(t *testing.T) {
	in, out := agentInstaller(t, ModeHooks)
	in.Agents = append(in.Agents, AgentGemini)
	ctx := context.Background()
	if err := os.MkdirAll(in.ClaudeConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	claude := filepath.Join(in.ClaudeConfigDir, "settings.json")
	if err := os.WriteFile(claude, []byte(userSettings), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := in.Install(ctx); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	codex := filepath.Join(in.CodexHome, "hooks.json")
	gemini := filepath.Join(in.GeminiHome, ".gemini", "settings.json")
	for agent, p := range map[string]string{AgentClaude: claude, AgentCodex: codex, AgentGemini: gemini} {
		b, err := os.ReadFile(p) //nolint:gosec // test file
		if err != nil || !HasHooks(b, agent) {
			t.Fatalf("%s: hooks missing (%v)", p, err)
		}
	}
	if b, _ := os.ReadFile(gemini); !strings.Contains(string(b), `"BeforeTool"`) || strings.Contains(string(b), "PostToolUse") || //nolint:gosec // test file
		!strings.Contains(string(b), `"timeout": 660000`) {
		t.Fatalf("Gemini CLI hooks:\n%s", b)
	}
	st, found, err := ReadAgentMode(in.ManifestPath(), in.Root)
	if err != nil || !found || st.Mode != ModeHooks || len(st.Agents) != 3 || len(st.Changed) != 0 {
		t.Fatalf("state = %+v, %v, %v", st, found, err)
	}
	// Installing again changes nothing.
	out.Reset()
	if err := in.Install(ctx); err != nil || strings.Contains(out.String(), "+ ") {
		t.Fatalf("second install made changes (%v):\n%s", err, out)
	}

	// A hand edit that drops scrim's hooks shows as changed.
	if err := os.WriteFile(codex, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := ReadAgentMode(in.ManifestPath(), in.Root); len(st.Changed) != 1 || st.Changed[0] != codex {
		t.Fatalf("changed = %v", st.Changed)
	}
	if err := os.Remove(codex); err != nil {
		t.Fatal(err)
	}

	un, _ := agentInstaller(t, ModeHooks)
	un.Home, un.StateDir, un.ClaudeConfigDir, un.CodexHome, un.GeminiHome = in.Home, in.StateDir, in.ClaudeConfigDir, in.CodexHome, in.GeminiHome
	if err := un.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(claude) //nolint:gosec // test file
	if strings.Contains(string(b), HookMarker) || !strings.Contains(string(b), "prettier --write") {
		t.Fatalf("uninstall left:\n%s", b)
	}
	for _, p := range []string{in.CodexHome, filepath.Dir(gemini), in.ManifestPath(), in.StateDir} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s still exists", p)
		}
	}
}

func TestManagedSettingsInstallAndUninstall(t *testing.T) {
	in, out := agentInstaller(t, ModeManaged)
	ctx := context.Background()
	if err := in.Install(ctx); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var claude struct {
		AllowedProviders []string          `json:"allowedProviders"`
		Env              map[string]string `json:"env"`
	}
	b, err := os.ReadFile(filepath.Join(in.Root, ClaudeManagedDropIn))
	if err != nil || json.Unmarshal(b, &claude) != nil {
		t.Fatalf("drop-in: %v\n%s", err, b)
	}
	if len(claude.AllowedProviders) != 1 || claude.AllowedProviders[0] != "customEndpoint" ||
		claude.Env["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:9790/anthropic" || len(claude.Env) != 1 {
		t.Fatalf("drop-in = %+v", claude)
	}
	codex, _ := os.ReadFile(filepath.Join(in.Root, CodexRequirements))
	if !strings.Contains(string(codex), "model_provider = \"scrim\"") || !strings.Contains(string(codex), `base_url = "http://127.0.0.1:9790/openai/v1"`) {
		t.Fatalf("requirements:\n%s", codex)
	}
	if in.ManifestPath() != filepath.Join(in.Root, ManagedManifest) {
		t.Fatalf("manifest at %s", in.ManifestPath())
	}
	st, found, err := ReadAgentMode(in.ManifestPath(), in.Root)
	if err != nil || !found || len(st.Agents) != 2 || len(st.Files) != 2 || len(st.Changed) != 0 {
		t.Fatalf("state = %+v %v %v", st, found, err)
	}

	un, _ := agentInstaller(t, ModeManaged)
	un.Root = in.Root
	if err := un.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"etc/claude-code", "etc/codex", "etc/scrim"} {
		if _, err := os.Stat(filepath.Join(in.Root, p)); !os.IsNotExist(err) {
			t.Fatalf("%s still exists after uninstall", p)
		}
	}
}

func TestManagedSettingsLeaveTheAdministratorsFiles(t *testing.T) {
	in, out := agentInstaller(t, ModeManaged)
	for p, content := range map[string]string{
		ClaudeManagedFile: `{"allowedProviders": ["anthropic"], "model": "opus"}`,
		CodexRequirements: "allowed_sandbox_modes = [\"read-only\"]\n",
	} {
		full := filepath.Join(in.Root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil { //nolint:gosec // test file
			t.Fatal(err)
		}
	}
	err := in.Install(context.Background())
	if err == nil || !strings.Contains(err.Error(), "add these lines to it yourself") {
		t.Fatalf("an existing requirements.toml was not refused: %v", err)
	}
	if !strings.Contains(out.String(), `allows the provider "anthropic"`) {
		t.Fatalf("no warning about the wider allowedProviders:\n%s", out)
	}
	if b, _ := os.ReadFile(filepath.Join(in.Root, ClaudeManagedFile)); !strings.Contains(string(b), `"opus"`) {
		t.Fatal("the administrator's managed-settings.json was changed")
	}
}

func TestClaudeManagedSettingsForwardProxy(t *testing.T) {
	b, err := ClaudeManagedSettings(ManagedOptions{AnthropicBaseURL: "http://127.0.0.1:1/anthropic", ForwardProxy: "http://127.0.0.1:2"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"HTTPS_PROXY": "http://127.0.0.1:2"`) || !strings.Contains(string(b), `"NO_PROXY"`) {
		t.Fatalf("%s", b)
	}
}

// projectInstaller is an installer for the project hooks of a new project
// directory, sharing home and state with nothing else.
func projectInstaller(t *testing.T) (*Installer, *bytes.Buffer) {
	t.Helper()
	in, out := agentInstaller(t, ModeProjectHooks)
	in.Agents = []string{AgentClaude}
	in.ProjectDir = t.TempDir()
	return in, out
}

func TestProjectHooksGoIntoTheProjectOnly(t *testing.T) {
	in, out := projectInstaller(t)
	ctx := context.Background()
	local := filepath.Join(in.ProjectDir, ".claude", "settings.local.json")
	shared := filepath.Join(in.ProjectDir, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(local), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(local, []byte(userSettings), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shared, []byte(`{"model": "sonnet"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := in.Install(ctx); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b, err := os.ReadFile(local) //nolint:gosec // test file
	if err != nil || !HasHooks(b, AgentClaude) || !strings.Contains(string(b), "prettier --write") || !strings.Contains(string(b), `"theme": "dark"`) {
		t.Fatalf("project settings after install (%v):\n%s", err, b)
	}
	if b, _ := os.ReadFile(shared); string(b) != `{"model": "sonnet"}`+"\n" { //nolint:gosec // test file
		t.Fatalf("the shared project settings changed:\n%s", b)
	}
	if _, err := os.Stat(in.ClaudeConfigDir); !os.IsNotExist(err) {
		t.Fatalf("the user's Claude Code configuration was touched: %v", err)
	}
	if want := filepath.Join(in.StateDir, ProjectHooksManifestName(in.ProjectDir)); in.ManifestPath() != want {
		t.Fatalf("manifest = %s, want %s", in.ManifestPath(), want)
	}
	if _, err := os.Stat(filepath.Join(in.StateDir, HooksManifestName)); !os.IsNotExist(err) {
		t.Fatal("project hooks were recorded as the user's hooks")
	}
	st, found, err := ReadAgentMode(in.ManifestPath(), in.Root)
	if err != nil || !found || st.Mode != ModeProjectHooks || st.Project != in.ProjectDir ||
		len(st.Agents) != 1 || st.Agents[0] != AgentClaude || len(st.Files) != 1 || st.Files[0] != local || len(st.Changed) != 0 {
		t.Fatalf("state = %+v, %v, %v", st, found, err)
	}
	if !strings.Contains(out.String(), "scrim uninstall --hooks --project") {
		t.Fatalf("summary does not name the uninstall:\n%s", out)
	}

	// Another project has its own manifest.
	other, _ := projectInstaller(t)
	if other.ManifestPath() == in.ManifestPath() {
		t.Fatal("two projects share a manifest")
	}

	un, _ := agentInstaller(t, ModeProjectHooks)
	un.StateDir, un.ProjectDir = in.StateDir, in.ProjectDir
	if err := un.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(local) //nolint:gosec // test file
	if strings.Contains(string(b), HookMarker) || !strings.Contains(string(b), "prettier --write") || !strings.Contains(string(b), `"theme": "dark"`) {
		t.Fatalf("uninstall left:\n%s", b)
	}
	if _, err := os.Stat(un.ManifestPath()); !os.IsNotExist(err) {
		t.Fatal("the project manifest is still there")
	}
}

func TestProjectHooksCreatedFilesAreRemoved(t *testing.T) {
	in, out := projectInstaller(t)
	ctx := context.Background()
	if err := in.Install(ctx); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	dir := filepath.Join(in.ProjectDir, ".claude")
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("%s: %v %v", dir, st, err)
	}
	un, _ := agentInstaller(t, ModeProjectHooks)
	un.StateDir, un.ProjectDir = in.StateDir, in.ProjectDir
	if err := un.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("%s is still there", dir)
	}
	if entries, _ := os.ReadDir(in.ProjectDir); len(entries) != 0 {
		t.Fatalf("the project holds %v", entries)
	}
}

func TestProjectHooksRefuseCodex(t *testing.T) {
	in, _ := projectInstaller(t)
	in.Agents = []string{AgentClaude, AgentCodex}
	if err := in.Install(context.Background()); err == nil || !strings.Contains(err.Error(), "Claude Code only") {
		t.Fatalf("err = %v", err)
	}
	for _, p := range []string{filepath.Join(in.ProjectDir, ".claude"), in.StateDir} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("a refused install created %s", p)
		}
	}
}

// TestInstalledHookFindsWhatInstallWrote checks the lookup the agent plugins
// use to defer to hooks `scrim install --hooks` wrote: the user files of each
// agent, and Claude Code's project-local settings.
func TestInstalledHookFindsWhatInstallWrote(t *testing.T) {
	home := t.TempDir()
	project := t.TempDir()
	env := map[string]string{"HOME": home}
	getenv := func(k string) string { return env[k] }

	for _, agent := range HookAgents {
		for _, ev := range EventsFor(agent) {
			if p, ok := InstalledHook(agent, ev, getenv); ok {
				t.Fatalf("%s %s: found hooks at %s before install", agent, ev, p)
			}
		}
	}

	write := func(path string, doc []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, doc, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	merge := func(agent string) []byte {
		t.Helper()
		b, err := MergeHooks(nil, "/usr/local/bin/scrim", agent, false)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write(filepath.Join(home, ".codex", "hooks.json"), merge(AgentCodex))
	write(filepath.Join(home, ".gemini", "settings.json"), merge(AgentGemini))
	for _, c := range []struct{ agent, event string }{
		{AgentCodex, "PreToolUse"}, {AgentCodex, "PostToolUse"}, {AgentCodex, "UserPromptSubmit"},
		{AgentGemini, "BeforeTool"},
	} {
		if _, ok := InstalledHook(c.agent, c.event, getenv); !ok {
			t.Errorf("%s %s: installed hook not found", c.agent, c.event)
		}
	}
	if _, ok := InstalledHook(AgentClaude, "PreToolUse", getenv); ok {
		t.Fatal("Claude Code hooks found with none installed")
	}

	// A user's own hook on the same event is not scrim's.
	write(filepath.Join(home, ".claude", "settings.json"), []byte(userSettings))
	if _, ok := InstalledHook(AgentClaude, "PostToolUse", getenv); ok {
		t.Fatal("a user's own hook was taken for scrim's")
	}

	// Project hooks count only for the project Claude Code runs in.
	write(filepath.Join(project, filepath.FromSlash(ClaudeProjectSettings)), merge(AgentClaude))
	if _, ok := InstalledHook(AgentClaude, "PostToolUse", getenv); ok {
		t.Fatal("project hooks found without CLAUDE_PROJECT_DIR")
	}
	env["CLAUDE_PROJECT_DIR"] = project
	if p, ok := InstalledHook(AgentClaude, "PostToolUse", getenv); !ok || !strings.HasPrefix(p, project) {
		t.Fatalf("project hooks not found: %q %v", p, ok)
	}

	// $CLAUDE_CONFIG_DIR, $CODEX_HOME and $GEMINI_CLI_HOME move the user files.
	delete(env, "CLAUDE_PROJECT_DIR")
	other := t.TempDir()
	env["CLAUDE_CONFIG_DIR"], env["CODEX_HOME"], env["GEMINI_CLI_HOME"] = other, other, other
	write(filepath.Join(other, "settings.json"), merge(AgentClaude))
	if _, ok := InstalledHook(AgentClaude, "UserPromptSubmit", getenv); !ok {
		t.Fatal("hooks under $CLAUDE_CONFIG_DIR not found")
	}
	if _, ok := InstalledHook(AgentCodex, "PreToolUse", getenv); ok {
		t.Fatal("$CODEX_HOME ignored")
	}
	if _, ok := InstalledHook(AgentGemini, "BeforeTool", getenv); ok {
		t.Fatal("$GEMINI_CLI_HOME ignored")
	}
}
