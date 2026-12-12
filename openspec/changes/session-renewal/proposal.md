## Why

A `scrim run` session expired `session.ttl` (default 12h) after it was minted, whatever the agent
was doing. Nothing renewed it. A Claude Code left open overnight woke up without its session
identity: calls from the session were refused as `expired`, so "Always" on an approval could not
leave a grant for the session and asks were refused, although `scrim run` and the agent were still
running.

Separately, the session network named a redirected connection by the address's DNS name only for
10 minutes after the answer. HTTP and ssh clients keep pooled connections and resolved addresses
much longer, so after 10 minutes their connections reached scrim as bare IPs: a grant such as
`connection://github.com:22` no longer matched and a new approval showed an IP.

## What Changes

- New local API route `POST /v1/sessions/self/renew`. The session's root process (`scrim run`,
  matched by PID and start time, same user, with the session token) moves the session's expiry to
  now plus `session.ttl` (or the `--ttl` it asks for), never past `session.max-ttl` from the mint.
  The live root may renew a session that expired while the machine was suspended; a revoked session
  is never renewed. Renewals are audited (`session_renew`, `session.renewed`) with the new expiry.
- The renewed token goes back to the daemon's redaction set with its new expiry, so a valid token
  never drops out of the set and the session stays live in the data plane snapshot.
- `scrim run` renews its session once half its lifetime is left, checking the wall clock at least
  once a minute. A daemon without the route makes it log once and carry on; a daemon that is away
  is retried quietly.
- State: `state.Tx.ExtendSession` (memory, SQLite, PostgreSQL) and
  `identity.SessionStore.ExtendSession`, with a contract case.
- The session DNS keeps address-to-name for the session's life in a bounded LRU (16384 addresses),
  a newer answer replacing the name.
- Settings descriptions of `session.ttl` and `session.max-ttl`; docs identity.md, run.md,
  agent-tools.md.

## Impact

- `internal/identity` (`Manager.Renew`, `RefusedNotRoot`), `internal/identity/sessionstate`,
  `internal/state` (+ memstate, sqlstate, statetest), `internal/localapi` (route and client),
  `internal/run` (renewal, session DNS names), `internal/agentapi` (setting descriptions).
- A new `scrim run` against an older daemon works as before (the session ends at its expiry). An
  older `scrim run` against a new daemon never calls the route and is unaffected.
- `session.max-ttl` now bounds a session's whole life, renewals included.
