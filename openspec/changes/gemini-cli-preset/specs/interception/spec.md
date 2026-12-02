## MODIFIED Requirements

### Requirement: Agent presets

`scrim run` SHALL add what each supported agent needs for the session only: for Claude Code an MCP
configuration on its command line, for Codex its base URL, MCP server and CA overrides as `-c`
options, for OpenCode inline configuration with its served providers' base URLs, the session header
and the MCP server, for Gemini CLI a session home whose settings select the Gemini API key and
register the MCP server, session variables passed by name or by reference. A preset SHALL refuse a
setting that would send the agent around scrim, or point the agent's unserved modes at an address
where scrim refuses them. A preset SHALL NOT change the agent's own configuration files.

#### Scenario: Codex session

- **WHEN** a user runs `scrim run -- codex exec "fix the test"`
- **THEN** Codex sends its Responses requests to scrim's LLM proxy, starts `scrim mcp` with the session
  token, and `~/.codex/config.toml` is unchanged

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

#### Scenario: OpenCode session

- **WHEN** a user runs `scrim run -- opencode run "fix the test"`
- **THEN** OpenCode sends its anthropic, openai and google requests to scrim's LLM proxy with the session
  header, its other providers are disabled, it starts `scrim mcp` with the session token, and no
  OpenCode configuration file changes

#### Scenario: OpenCode provider list narrowed

- **WHEN** the user's OpenCode configuration sets `enabled_providers` to `["anthropic", "openrouter"]` and the user runs `scrim run -- opencode`
- **THEN** the session enables only `anthropic`
- **AND** when the list holds none of the providers scrim serves, `scrim run` refuses to start OpenCode

#### Scenario: OpenCode model of another provider

- **WHEN** a user runs `scrim run -- opencode run -m openrouter/some-model "fix the test"`
- **THEN** `scrim run` refuses, because OpenCode would reach that provider directly

#### Scenario: Codex with a custom model provider

- **WHEN** `~/.codex/config.toml` selects `model_provider = "azure"` and the user runs `scrim run -- codex`
- **THEN** `scrim run` warns that Codex's model requests go to that provider's base URL, not through scrim

#### Scenario: Gemini CLI session

- **WHEN** a user runs `scrim run -- gemini -p "fix the test"` with `GEMINI_API_KEY` set
- **THEN** Gemini CLI sends its Gemini API requests to scrim's LLM proxy with the session header,
  starts `scrim mcp` with the session token from the session's copy of its settings, finds its
  other files in `~/.gemini` as before, and `~/.gemini/settings.json` is unchanged
- **AND** the session token is not written to any file

#### Scenario: Gemini CLI set to Google account sign-in

- **WHEN** the user's Gemini CLI settings select `oauth-personal`, or `GOOGLE_GENAI_USE_GCA` or
  `GOOGLE_GENAI_USE_VERTEXAI` is `true`, and the user runs `scrim run -- gemini`
- **THEN** the session selects and enforces the Gemini API key, and `scrim run` says so before the
  agent starts
- **AND** when a workspace setting or a project `.env` selects Code Assist or Vertex AI again, their
  requests go to a path of scrim's LLM proxy that is not a route, and scrim forwards nothing

#### Scenario: Gemini CLI settings that cannot be read

- **WHEN** `~/.gemini/settings.json` is not a JSON object and the user runs `scrim run -- gemini`
- **THEN** `scrim run` refuses to start Gemini CLI, naming the file
