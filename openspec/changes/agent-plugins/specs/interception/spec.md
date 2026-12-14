## ADDED Requirements

### Requirement: Agent plugins do not duplicate scrim's hooks

scrim SHALL ship a plugin for Claude Code and for Codex and an extension for Gemini CLI that run
scrim's hooks and MCP server. A plugin hook SHALL do nothing when `scrim install --hooks` installed
scrim's own hook for the same agent and event. Inside a `scrim run` session, a plugin SHALL leave
tool-result and prompt redaction to the session while still deciding tool calls, and its MCP server
SHALL offer no tools.

#### Scenario: Plugin next to installed hooks

- **WHEN** the Claude Code plugin is enabled and `scrim install --hooks` installed scrim's hooks in
  the user's settings
- **THEN** a tool result is redacted once, by the installed hook, and the plugin's hook answers
  nothing

#### Scenario: Plugin under scrim run

- **WHEN** Claude Code runs under `scrim run` with the plugin enabled
- **THEN** the plugin's PostToolUse and UserPromptSubmit hooks answer nothing, its PreToolUse hook
  decides the tool call as the session, and its MCP server lists no tools

#### Scenario: Codex reads its own marketplace

- **WHEN** a user adds scrim's repository as a Codex marketplace
- **THEN** Codex lists the Codex plugin, whose hooks run with `--agent codex`, and not the Claude Code
  plugin

### Requirement: Agent plugins never block without scrim

A plugin SHALL never block the agent because the scrim binary is missing or too old for it, and
SHALL tell the user once per session when it is.

#### Scenario: Binary missing

- **WHEN** the plugin is enabled and `scrim` is not on `PATH`
- **THEN** every tool call and prompt goes ahead, and the session starts with a message saying scrim
  is not installed and where to get it
