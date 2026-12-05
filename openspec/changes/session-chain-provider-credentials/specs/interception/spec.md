## ADDED Requirements

### Requirement: Wrapper picks the session's chain

`scrim run` SHALL ask for the session's chained upstream when it mints the session: `--no-chain` (or
`run.chain: none`) for none, `--chain URL` (or `run.chain: URL`) for another chain the daemon allows,
and the daemon's configured chain otherwise. It SHALL refuse to start the agent when the daemon
refuses the choice.

#### Scenario: Agent without the chain

- **WHEN** a user runs `scrim run --no-chain -- codex exec "fix the test"` on a daemon chained to
  caveman
- **THEN** Codex's identified provider requests reach the provider without passing caveman

#### Scenario: Both flags

- **WHEN** a user runs `scrim run --chain http://127.0.0.1:8787 --no-chain -- claude`
- **THEN** `scrim run` refuses with status 125

### Requirement: Wrapper gives provider keys by reference

When the daemon holds a provider credential (`proxy.credentials.<kind>`), `scrim run` SHALL give the
agent a placeholder derived from its session token, shaped like the provider's keys, in the variables
the provider's clients read that key from, and SHALL never put the credential's value in the agent's
environment or files or print the placeholder.

#### Scenario: Launcher exports the OAuth token

- **WHEN** a launcher exports `CLAUDE_CODE_OAUTH_TOKEN`, scrim holds it as
  `proxy.credentials.anthropic-oauth`, and the user runs `scrim run -- claude`
- **THEN** Claude Code's `CLAUDE_CODE_OAUTH_TOKEN` is a placeholder starting with `sk-ant-oat01-`, the
  token is in no variable of its environment, and its requests reach the provider with the token

#### Scenario: Gemini CLI with the key held by scrim

- **WHEN** scrim holds `proxy.credentials.gemini-api-key`, the launcher exports `GEMINI_API_KEY` and
  sets `GEMINI_API_KEY_AUTH_MECHANISM=bearer`, and the user runs `scrim run -- gemini -p "..."`
- **THEN** Gemini CLI's `GEMINI_API_KEY` is the session's placeholder, `GEMINI_API_KEY_AUTH_MECHANISM`
  is not in its environment, and the provider receives the real key in `x-goog-api-key`

#### Scenario: OpenCode signed in

- **WHEN** scrim holds `proxy.credentials.anthropic-api-key` and OpenCode has a key from
  `opencode auth login`
- **THEN** OpenCode's inline configuration reads the anthropic key from `ANTHROPIC_API_KEY`, the
  placeholder, so its requests carry it instead of the stored key

### Requirement: Wrapper removes competing provider keys

For each provider credential the daemon holds, `scrim run` SHALL remove the inherited variables the
agent would send in place of the placeholder. A variable an `env:` reference of
`proxy.credentials.<kind>` names SHALL hold that kind's placeholder when the daemon holds the kind and
the session has a token, and SHALL be removed otherwise.

#### Scenario: API key and OAuth token both exported

- **WHEN** scrim holds `proxy.credentials.anthropic-oauth` and the user's environment sets
  `ANTHROPIC_API_KEY`
- **THEN** the agent's environment has no `ANTHROPIC_API_KEY`, so Claude Code sends the placeholder

#### Scenario: Launcher copies the key from the variable scrim reads

- **WHEN** `proxy.credentials.anthropic-oauth` is `env:MY_CLAUDE_TOKEN` and the agent's launcher
  runs `export CLAUDE_CODE_OAUTH_TOKEN="$MY_CLAUDE_TOKEN"` inside the session
- **THEN** `MY_CLAUDE_TOKEN` holds the session's placeholder, the launcher exports the placeholder,
  and the real token is in no variable of the session
