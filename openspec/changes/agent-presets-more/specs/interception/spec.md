## ADDED Requirements

### Requirement: Framework base URL variables

`scrim run` SHALL also set the base URL variables SDKs and frameworks read before the standard ones
(`ANTHROPIC_API_URL`, `ANTHROPIC_API_BASE`, `OPENAI_API_BASE`), each in the form its readers expect,
replacing inherited values with a warning, and SHALL remove an inherited `GEMINI_API_BASE` with a
warning.

#### Scenario: Framework base URL variables

- **WHEN** the user's environment sets `OPENAI_API_BASE` or `ANTHROPIC_API_URL` to a gateway and a
  LangChain application runs under `scrim run`
- **THEN** both point at scrim's LLM proxy in the form LangChain reads them, `scrim run` warns that
  they were replaced, and the application's model requests reach the provider redacted
- **AND** an inherited `GEMINI_API_BASE` is removed with a warning, so LiteLLM's Gemini requests go to
  Google's host through the forward proxy

### Requirement: Presets for more agents

`scrim run` SHALL have presets for Goose, Crush, Kilo Code and Aider that send their model requests to
the LLM proxy for the session only, through environment variables or arguments, without changing the
agent's configuration files, and SHALL keep the agent from attaching to a shared server or daemon of
the same agent started with another environment. For Zed, whose model URLs come only from its
settings, `scrim run` SHALL warn that its model requests do not go to the LLM proxy.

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

## MODIFIED Requirements

### Requirement: Wrapper keeps chained proxies behind scrim

`scrim run` SHALL refuse to start a context-compression wrapper (caveman) or a model router
(claude-code-router, `ccr`) in front of the agent, since it would receive requests before redaction,
and SHALL warn when it replaces an inherited provider base URL, pointing the user to chaining that
proxy behind scrim.

#### Scenario: caveman as the wrapped command

- **WHEN** a user runs `scrim run -- caveman claude`
- **THEN** `scrim run` refuses and explains how to chain caveman behind scrim

#### Scenario: claude-code-router as the wrapped command

- **WHEN** a user runs `scrim run -- ccr my-profile`
- **THEN** `scrim run` refuses and explains how to run the router outside `scrim run` and chain it
  behind scrim with `--chain`
