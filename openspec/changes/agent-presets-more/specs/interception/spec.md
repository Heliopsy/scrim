## MODIFIED Requirements

### Requirement: Wrapper environment

`scrim run` SHALL point the provider SDKs at the LLM proxy (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`,
`GOOGLE_GEMINI_BASE_URL`, and the names frameworks read before them: `ANTHROPIC_API_URL`,
`ANTHROPIC_API_BASE`, `OPENAI_API_BASE`), remove an inherited `GEMINI_API_BASE`,
point the proxy variables at the forward proxy when it runs, trust scrim's CA for the child only
through a per-session bundle, and remove inherited proxy settings that would bypass the forward
proxy. The session token SHALL never appear on a command line or in `scrim run`'s output.

#### Scenario: Inherited NO_PROXY bypass

- **WHEN** the user's environment sets `NO_PROXY=*` and scrim's forward proxy runs
- **THEN** the agent's `NO_PROXY` lists only loopback and chained local upstreams, and `scrim run` warns

#### Scenario: Print the environment

- **WHEN** a user runs `scrim run --print-env -- claude`
- **THEN** every variable, argument and file is shown, the token as a secret marker, and no session is minted

#### Scenario: git through the forward proxy

- **WHEN** git runs in a `scrim run` session and fetches from a host a credential is bound to
- **THEN** git sends the session's proxy credentials with its `CONNECT` (`GIT_HTTP_PROXY_AUTHMETHOD=basic`)
  instead of waiting for a challenge the forward proxy never sends, so its requests are identified and
  the credential is injected

#### Scenario: Framework base URL variables

- **WHEN** the user's environment sets `OPENAI_API_BASE` or `ANTHROPIC_API_URL` to a gateway and a
  LangChain application runs under `scrim run`
- **THEN** both point at scrim's LLM proxy in the form LangChain reads them, `scrim run` warns that
  they were replaced, and the application's model requests reach the provider redacted
- **AND** an inherited `GEMINI_API_BASE` is removed with a warning, so LiteLLM's Gemini requests go to
  Google's host through the forward proxy

### Requirement: Agent presets

`scrim run` SHALL configure each supported agent (Claude Code, Codex, OpenCode, Gemini CLI, Goose,
Crush, Kilo Code, Aider) for the session only: scrim's base URLs, the session header where the agent can send one, and `scrim mcp`
with the session variables passed by name or by reference. A preset SHALL refuse a setting that
would send the agent around scrim, or point an unserved mode at an address where scrim refuses it,
and SHALL NOT change the agent's own configuration files. A preset SHALL keep the agent from
attaching to a shared server or daemon of the same agent started with another environment. For an
agent that takes its model URLs only from its own settings (Zed), `scrim run` SHALL say before it
starts that the agent's model requests do not go to the LLM proxy.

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

#### Scenario: Goose session

- **WHEN** a user runs `scrim run -- goose run -t "fix the test"` with `GOOSE_PROVIDER=anthropic`
- **THEN** Goose sends its model requests to scrim's LLM proxy through `ANTHROPIC_HOST`, starts
  `scrim mcp` from `--with-extension` with the session variables inherited, and
  `~/.config/goose/config.yaml` is unchanged
- **AND** when Goose is set to a provider other than `anthropic`, `openai` or `google`, `scrim run`
  warns

#### Scenario: Crush session

- **WHEN** a user runs `scrim run -- crush run "fix the test"`
- **THEN** Crush's `anthropic`, `openai` and `gemini` providers send their requests to scrim's LLM
  proxy through the endpoint variables of its provider catalog, Crush does not attach to a shared
  Crush server, and `scrim run` warns when the user's global `crush.json` sets a `base_url` for one of
  them

#### Scenario: Kilo Code session

- **WHEN** a user runs `scrim run -- kilo run "fix the test"`
- **THEN** Kilo's inline configuration (`KILO_CONFIG_CONTENT`) points its anthropic, openai and google
  providers at scrim's LLM proxy with the session header, disables the Kilo Gateway and its other
  providers, registers `scrim mcp`, Kilo serves the session itself instead of a running Kilo daemon,
  and no Kilo configuration file changes
- **AND** `scrim run -- kilo run -m kilo/some-model` is refused

#### Scenario: Aider and a project .env

- **WHEN** a project's `.env` sets `OPENAI_API_BASE` to a gateway and the user runs `scrim run -- aider`
- **THEN** Aider is started with `--set-env` for each base URL, which it applies after its `.env`
  files, so its model requests go to scrim's LLM proxy, and the session token is not on its command line

#### Scenario: Zed

- **WHEN** a user runs `scrim run -- zed .`
- **THEN** `scrim run` warns that Zed takes its model URLs only from its settings and that its model
  requests do not go to the LLM proxy unless those settings point there

### Requirement: Wrapper keeps chained proxies behind scrim

`scrim run` SHALL refuse to start a context-compression wrapper (caveman) or a model router
(claude-code-router, `ccr`) in front of the agent, since it would receive requests before redaction, and SHALL warn when it replaces an inherited provider base
URL, pointing the user to chaining that proxy behind scrim.

#### Scenario: caveman as the wrapped command

- **WHEN** a user runs `scrim run -- caveman claude`
- **THEN** `scrim run` refuses and explains how to chain caveman behind scrim

#### Scenario: claude-code-router as the wrapped command

- **WHEN** a user runs `scrim run -- ccr my-profile`
- **THEN** `scrim run` refuses and explains how to run the router outside `scrim run` and chain it
  behind scrim with `--chain`
