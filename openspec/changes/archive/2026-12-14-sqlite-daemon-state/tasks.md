## 1. Approvals across a restart

- [x] 1.1 `approval.Service.Recover` expires approvals pending from before the start on `sqlite` and `memory`, audited with `cause=restart`; no-op on `postgres`
- [x] 1.2 `app.RunPolicy` calls it with the time `app.New` began, before the sweeper starts
- [x] 1.3 Tests: approval unit test over SQLite, daemon start path in `internal/app`, `TestRestartWithSQLite` asserts expiry, `TestRestartWithPostgres` asserts survival (scale CI job)

## 2. Commands while the daemon holds SQLite

- [x] 2.1 `scrim audit log` falls back to a read-only open when the file is locked, checking the schema version
- [x] 2.2 Catalog commands open only the stores (`Env.Stores`); a store that cannot be opened is an error
- [x] 2.3 Tests: both commands with the SQLite state held open as the daemon does

## 3. Docs

- [x] 3.1 docs/approvals.md, docs/state-and-observability.md
