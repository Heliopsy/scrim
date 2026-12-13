## 1. Per-session chain

- [x] 1.1 `proxy.chain.allowed`, `run.chain`, `scrim run --chain` and `--no-chain`
- [x] 1.2 Chain stored with the session at mint (identity, state schema 4), checked against the configuration
- [x] 1.3 `Snapshot.sessions` with each live session's choice; data plane applies it to requests with the session's token
- [x] 1.4 HTTP and WebSocket paths take the request's chain; auth routes never chained
- [x] 1.5 Allowed loopback chains reached directly by agents (bypass)

## 2. Provider credentials by reference

- [x] 2.1 `proxy.credentials.<kind>` settings; values carry a `scrim-config://` reference in the snapshot
- [x] 2.2 Placeholder derivation shared by `internal/providercred` and `scrim-llm` (pinned test vector)
- [x] 2.3 `Route.credentials`; the LLM proxy replaces a live session's placeholder after redaction and the guard
- [x] 2.4 Missing value refused with `credential_unavailable` before the body is read
- [x] 2.5 `scrim run` sets the placeholders, removes competing variables and `env:` sources; OpenCode `apiKey`
- [x] 2.6 Claude Code behaviour checked: `CLAUDE_CODE_OAUTH_TOKEN` sent as `Authorization: Bearer` with no refresh and no format check
- [x] 2.7 Gemini CLI preset: placeholder in `GEMINI_API_KEY`, bearer mechanism removed; `key=` checked unused by model requests in 0.72.0

## 3. Tests and docs

- [x] 3.1 Rust: credential module, sessions module, proxy test with a stand-in chain (watched fail)
- [x] 3.2 Go: placeholders in the plan, mint chain check, snapshot routes and sessions
- [x] 3.3 e2e: `--no-chain`, default and `--chain` sessions on one daemon, both redacted, real token at the provider, refused chain; real Claude Code with the OAuth token by reference; `TestGeminiSession` with the Gemini key by reference
- [x] 3.4 docs/run.md, docs/running.md, docs/limitations.md, generated configuration and CLI docs
