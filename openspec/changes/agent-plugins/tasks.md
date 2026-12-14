# Tasks

## 1. scrim

- [x] 1.1 `install.InstalledHook` finds a scrim handler for an agent and event in the files install writes (user files under `$CLAUDE_CONFIG_DIR`, `$CODEX_HOME`, `$GEMINI_CLI_HOME` or `~`, and the project's `.claude/settings.local.json` under `$CLAUDE_PROJECT_DIR`); verify: `TestInstalledHookFindsWhatInstallWrote`
- [x] 1.2 `agenthooks.PluginDefers`; verify: `TestPluginDefers`
- [x] 1.3 `scrim hooks run --plugin`; verify: `TestHooksRunPluginDefersToInstalledHooks`, `TestHooksRunPluginUnderScrimRun`
- [x] 1.4 `scrim mcp --plugin` serves no tools under scrim run; verify: `TestMCPPluginUnderScrimRun`

## 2. Plugins

- [x] 2.1 Claude Code marketplace and plugin; verify: `claude plugin validate --strict` (2.1.346), install into an isolated `CLAUDE_CONFIG_DIR`, `claude plugin details scrim` lists the four hooks, the MCP server and the skill
- [x] 2.2 Codex marketplace and plugin; verify: in an isolated `CODEX_HOME` (0.171.0), `codex plugin marketplace add` reads `.agents/plugins/marketplace.json`, `codex plugin add scrim@scrim` installs it, `codex mcp list` shows `scrim mcp --plugin` with its env_vars, and a config `scrim` server replaces it
- [x] 2.3 Gemini CLI extension source; verify: `gemini extensions validate` and `link` (0.42.0) in an isolated `GEMINI_CLI_HOME`
- [x] 2.4 release-please bumps the manifest versions; verify: `TestVersionsFollowReleases`
- [x] 2.5 Offline checks; verify: `go test ./test/agentplugins/`
- [x] 2.6 Real sessions with the installed plugins against a running scrim and a fake model: the missing-binary notice, a tool rule's deny, PostToolUse redaction outside `scrim run`, the redaction hooks standing down under it, and no hook running twice next to `scrim install --hooks`; verify: `TestAgentPlugins` in `test/e2e/session` (Claude Code 2.1.330, Codex 0.171.0, Gemini CLI 0.72.0)

## 3. Docs

- [x] 3.1 docs/agent-plugins.md, README, docs/README.md, docs/interception.md, CLI reference

## 4. Owner

- [ ] 4.1 Create `heliopsy/scrim-gemini` with the `gemini-cli-extension` topic and a first release
