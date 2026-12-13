## 1. Session renewal

- [x] 1.1 `state.Tx.ExtendSession` in memstate and sqlstate; contract case `SessionExtend`
- [x] 1.2 `identity.SessionStore.ExtendSession` (memory, state backend with audit `session.renewed`)
- [x] 1.3 `identity.Manager.Renew`: root only, capped by `session.max-ttl` from the mint, revives an expired session for its live root, refuses a revoked one; token handed to `OnMint` again
- [x] 1.4 `POST /v1/sessions/self/renew` and `Client.RenewSession`, audited as `session_renew`; `RenewUnsupported` for an older daemon
- [x] 1.5 `scrim run` renews while the agent runs; logs once against an older daemon; retries quietly while the daemon is away
- [x] 1.6 Tests: identity (short TTL renewed past it, expires when renewal stops, suspend, cap, refusals), sessionstate (SQLite audit), localapi route, run renewal against a real API with a 400ms TTL

## 2. Session DNS names

- [x] 2.1 Address-to-name memory for the session's life, bounded LRU of 16384
- [x] 2.2 Tests: names kept past the old 10 minute TTL, newer answer replaces, LRU eviction

## 3. Docs and settings

- [x] 3.1 `session.ttl` and `session.max-ttl` descriptions, `just config-docs`
- [x] 3.2 docs/identity.md (Renewal), docs/run.md, docs/agent-tools.md
