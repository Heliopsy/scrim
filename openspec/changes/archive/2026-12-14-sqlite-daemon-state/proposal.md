## Why

Two problems with the SQLite state backend while a single scrim daemon runs:

- An approval left pending when the daemon stopped stayed pending after the restart until its
  deadline. The operation waiting on it died with the old process, so the approval showed as
  pending in `scrim approvals` and in the desktop notification, and could still be answered into a
  request nothing would ever read. SQLite is single-process (an exclusive lock on the file, and
  `deployment.replicas` above 1 refuses it), so no other process can be holding that request.
- `scrim audit log` failed with "in use by process N" while the daemon held the file, and
  `scrim catalog show`, `suggest` and `labels` built the whole composition root, which opens the
  state backend: with the daemon running, `labels` failed and `show` and `suggest` silently lost
  every bulk and metadata entry, because the store lister swallowed the error.

## What Changes

- On start, a daemon on a single-process state backend (`sqlite`, `memory`) expires every approval
  still pending from before it started (`approval.Service.Recover`, called from `app.RunPolicy`).
  The expiry is audited as `approval.expired` with `cause=restart`, emits the decided event and
  counts in `scrim_approvals_settled_total{via="restart"}`. An answer to such an approval is
  refused as already decided. With `postgres` nothing changes: another replica may hold the
  request, and the deadline sweep expires it when none does.
- `scrim audit log` opens a SQLite file held by a running scrim read-only, without its lock, as
  `scrim status` does, and refuses with both versions named when the holder runs a different
  schema version.
- The catalog commands open only the secret stores (`Env.Stores`), never the state backend. A store
  that cannot be opened is reported as an error instead of a catalog without its entries.

## Impact

- `internal/approval` (`Recover`), `internal/app` (`RunPolicy`, start time), `internal/cli`
  (`audit log`, `catalog`, `Env.Stores`).
- Tests: `TestRecoverExpiresLeftoverApprovalsOnSQLite`, `TestDaemonStartExpiresLeftoverApprovalsOnSQLite`,
  `TestRestartWithSQLite` (now asserts expiry), new `TestRestartWithPostgres` (asserts survival,
  runs in the scale CI job), `TestAuditLogWhileDaemonHoldsState`, `TestCatalogWhileDaemonHoldsState`.
- Docs: approvals.md, state-and-observability.md.
