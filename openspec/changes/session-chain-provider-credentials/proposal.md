## Why

Two gaps showed up in a real setup running Claude Code, Codex, OpenCode and Gemini CLI through
`scrim run` with caveman as scrim's chained upstream.

- `proxy.chain.url` is daemon-wide. Every session on a daemon goes through the chain, so one agent
  cannot use caveman while another skips it.
- Provider keys (`ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`, `OPENAI_API_KEY`, `GEMINI_API_KEY`)
  live in the agent's environment and pass through to the provider. The agent holds its own LLM
  credential and can print or send it anywhere. The user's launcher exported
  `CLAUDE_CODE_OAUTH_TOKEN` into every session.

## What Changes

- New: per-session chain. `scrim run --chain URL`, `--no-chain` and the setting `run.chain` pick the
  session's chained upstream when the session is minted (`POST /v1/sessions`, field `chain`). A URL
  must be `proxy.chain.url` or listed in the new `proxy.chain.allowed`; anything else refuses the
  mint, so a process of the user cannot point a session's provider traffic at a host of its
  choosing. The choice is stored with the session (state schema 4, column `sessions.chain`) and no
  API changes it afterwards. The control plane lists the live sessions with their choice in the
  snapshot (`Snapshot.sessions`, `SessionRoute`); the data plane applies a session's choice only to
  requests that carry that session's token, checked like redaction scopes. Redaction stays before
  the chain and placeholder resolution after it. A request without a proven session takes the
  route's chain as before.
- New: provider credentials by reference. `proxy.credentials.anthropic-api-key`,
  `proxy.credentials.anthropic-oauth`, `proxy.credentials.openai-api-key` and
  `proxy.credentials.gemini-api-key` take an `env:`, `file:`, `cred:` or store reference. With one
  set, `scrim run` gives every agent a placeholder in the provider's variables
  (`ANTHROPIC_API_KEY`; `CLAUDE_CODE_OAUTH_TOKEN`; `OPENAI_API_KEY` and `CODEX_API_KEY`;
  `GEMINI_API_KEY`, `GOOGLE_API_KEY` and `GOOGLE_GENERATIVE_AI_API_KEY`), shaped like the provider's
  keys and derived from the session token by HMAC, and removes the competing inherited variables and
  any variable an `env:` reference names. The LLM proxy puts the real value in the provider's header
  (`x-api-key`, `Authorization: Bearer`, `x-goog-api-key`) in place of a live session's placeholder,
  after redaction and the guard, on the copy that leaves for the provider or the chain. OpenCode's
  inline configuration reads the key from the placeholder variable, over a key from
  `opencode auth login`.
- Decided: a request whose key is not a live session's placeholder passes through unchanged, as
  today, so agents with their own keys keep working. A placeholder whose credential the snapshot
  does not hold is refused with `credential_unavailable` before the body is read.
- Decided: the chained upstream receives the real credential, as it received the agent's own key
  before: it is an upstream the operator configured (`proxy.chain.url` or `proxy.chain.allowed`).
- Claude Code's subscription login (`~/.claude/.credentials.json`) is not supported by reference:
  its access token expires within hours and Claude Code refreshes it with a refresh token that
  rotates on use, so scrim would have to own the refresh and keep fresh tokens away from the agent.
  The long-lived token from `claude setup-token` works (`proxy.credentials.anthropic-oauth`), and
  Claude Code sends it unchanged as a bearer token with no refresh. The same holds for Codex's
  ChatGPT sign-in (`~/.codex/auth.json`); its API key works.
- Proto: `Snapshot.sessions`, `SessionRoute`, `Route.credentials`, `RouteCredential` (compatible
  additions; no secret field). `GET /v1/daemon` and `GET /v1/endpoints` list the credential kinds
  the daemon holds.

## Impact

- Affected specs: llm-proxy, interception.
- Affected code: dataplane/crates/scrim-llm (credential.rs, the chain choice in the gate's admission,
  proxy and WebSocket paths), dataplane/crates/scrim-dataplane (sessions.rs, gate, snapshot),
  internal/providercred (kinds, placeholder derivation), internal/daemon (settings, snapshot, session
  tokens, endpoints), internal/identity and internal/state (session chain, schema 4), internal/localapi,
  internal/run and internal/cli (`--chain`, `--no-chain`, placeholders), test/e2e/session.
- Docs: docs/run.md, docs/running.md, docs/configuration.md (generated), docs/limitations.md,
  docs/reference/cli/run.md (generated).
- Gemini CLI preset: with `proxy.credentials.gemini-api-key`, Gemini CLI gets the placeholder in
  `GEMINI_API_KEY`, which it prefers over a key it stored, and sends it in `x-goog-api-key`.
  `scrim run` removes `GEMINI_API_KEY_AUTH_MECHANISM`, so it is not also sent as a bearer token.
  Gemini CLI 0.72.0 never sends a `key=` query parameter on its model requests (checked in its
  bundle: the Gen AI SDK uses `x-goog-api-key`); only its voice transcription does, on a WebSocket
  straight to Google, so `key=` is not replaced and voice input does not work with a held key.
