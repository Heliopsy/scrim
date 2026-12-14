## Why

scrim's hooks and MCP server reach Claude Code, Codex and Gemini CLI only through `scrim install
--hooks` (which edits the agents' settings files) or `claude mcp add`. Each of the three agents now
installs plugins or extensions from a repository, which is how their users expect to add a tool.
A plugin next to `scrim install --hooks` would run every hook twice, and next to `scrim run` it
would register a second scrim MCP server and redact what the session already redacts. Codex also
reads `.claude-plugin/marketplace.json`, so a Claude Code marketplace alone would make Codex run
hooks with `--agent claude`, which answer in Claude Code's protocol.

## What Changes

- A Claude Code marketplace (`.claude-plugin/marketplace.json`) with one plugin
  (`integrations/claude-code/scrim`): `PreToolUse`, `PostToolUse` and `UserPromptSubmit` hooks
  running `scrim hooks run --agent claude --plugin`, a `SessionStart` notice, `scrim mcp --plugin`
  as an MCP server, and a skill explaining how to work with scrim.
- A Codex marketplace (`.agents/plugins/marketplace.json`, read by Codex before the Claude Code
  file) with its own plugin (`integrations/codex/scrim`) whose hooks run with `--agent codex`.
- The Gemini CLI extension source (`integrations/gemini-extension`): `BeforeTool` hook, `SessionStart`
  notice, `scrim mcp --plugin`, `GEMINI.md`. It is published from a separate repository
  (`heliopsy/scrim-gemini`), as Gemini CLI installs from a repository root.
- Every hook runs one POSIX sh script that does nothing, and lets the call through, when `scrim` is
  not on `PATH`; the `SessionStart` hook then tells the user once, and names a `scrim` too old for
  the plugin. No plugin hook sets `onFailure: "block"`.
- `scrim hooks run --plugin`: the hook does nothing when `scrim install --hooks` (or `--project`)
  installed scrim's own hook for the same agent and event, found by reading the files install
  writes for the handler marker; and under `scrim run` (`SCRIM_SESSION_ID` set) the `PostToolUse`
  and `UserPromptSubmit` hooks do nothing, since the session redacts every request. Tool-call hooks
  keep running under `scrim run`, which decides tool calls only through a hook.
- `scrim mcp --plugin`: inside a `scrim run` session it serves no tools and says the session's own
  `scrim` server has them.
- release-please bumps `version` in the three manifests.
- `test/agentplugins`: offline checks of every manifest, marketplace, hook and MCP entry, the hook
  script against a fake `scrim` and without one, and the resulting command lines against the real
  command tree.
- docs/agent-plugins.md, linked from the README and docs/README.md.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `interception`: agent plugins and extensions for Claude Code, Codex and Gemini CLI, and how they
  defer to `scrim install --hooks` and `scrim run`.

## Impact

- New: `.claude-plugin/`, `.agents/plugins/`, `integrations/`, `test/agentplugins/`,
  docs/agent-plugins.md.
- `internal/cli` (`--plugin` on `scrim hooks run` and `scrim mcp`), `internal/agenthooks`
  (`PluginDefers`), `internal/install` (`AgentHomes`, `InstalledHook`), `internal/mcp`
  (`NewInRunServer`), release-please-config.json, the CLI reference.
- No configuration key, boundary protocol or state change. Without `--plugin` nothing changes.
