## MODIFIED Requirements

### Requirement: Agent presets

`scrim run` SHALL add what each supported agent needs for the session only: for Claude Code an MCP
configuration on its command line, for Codex its base URL, MCP server and CA overrides as `-c`
options with the session variables passed to the MCP server by name. Each preset that registers
`scrim mcp` SHALL register `scrim mcp bridge <name>` for every brokered MCP server the daemon reports
for the session, through the same mechanism, replacing a server of the same name in the agent's own
configuration for the session and saying so. A preset SHALL refuse an inherited setting that would
send the agent around scrim.

#### Scenario: Codex session

- **WHEN** a user runs `scrim run -- codex exec "fix the test"`
- **THEN** Codex sends its Responses requests to scrim's LLM proxy, starts `scrim mcp` with the session
  token, and `~/.codex/config.toml` is unchanged

#### Scenario: Brokered server registered

- **WHEN** `mcp.servers.tix` is configured, the project's `.mcp.json` has a `tix` server and a user
  runs `scrim run -- claude`
- **THEN** Claude Code's `--mcp-config` holds `tix` as `scrim mcp bridge tix`, which takes precedence
  over the project entry, and `scrim run` says it replaced it

#### Scenario: Cloud provider mode not served

- **WHEN** `CLAUDE_CODE_USE_BEDROCK` is set, scrim has no `bedrock` provider route and the user runs
  `scrim run -- claude`
- **THEN** `scrim run` refuses, because Claude Code would reach Bedrock directly

#### Scenario: Cloud provider mode served

- **WHEN** `CLAUDE_CODE_USE_BEDROCK` is set, scrim has a `bedrock` provider route and the user runs
  `scrim run -- claude`
- **THEN** Claude Code sends its Bedrock requests to scrim's route with its own AWS authentication
  turned off, inherited provider keys are removed from its environment, and scrim signs each
  redacted request with the credentials it holds

