## ADDED Requirements

### Requirement: Agent presets register brokered MCP servers

Each agent preset that registers `scrim mcp` SHALL register `scrim mcp bridge <name>` for every
brokered MCP server the daemon reports for the session, through the same mechanism. The entry SHALL
replace a server of the same name in the agent's own configuration for the session only, and
`scrim run` SHALL say so.

#### Scenario: Brokered server registered

- **WHEN** `mcp.servers.tix` is configured, the project's `.mcp.json` has a `tix` server and a user
  runs `scrim run -- claude`
- **THEN** Claude Code's `--mcp-config` holds `tix` as `scrim mcp bridge tix`, which takes precedence
  over the project entry, and `scrim run` says it replaced it

#### Scenario: Codex session with a brokered server

- **WHEN** `mcp.servers.tix` is configured and a user runs `scrim run -- codex exec "list my tasks"`
- **THEN** Codex gets `-c mcp_servers.tix.*` options starting `scrim mcp bridge tix`, and
  `~/.codex/config.toml` is unchanged
