## Why

"Always" on an `egress.raw` approval (a connection scrim cannot read, such as git over ssh to a
public forge) left no usable grant: the next `scrim run` session asked again for the same host and
port, and `scrim grants list` said "no grants". The grant was created, but its expiry
(9999-12-31) was stored by the SQL backends as Unix nanoseconds in an int64, which wraps for any
time after April 2262; it came back as 1816-03-29, so the grant was expired from the moment it was
stored. The in-memory backend kept the time as is, which is why the gate tests passed.

A second gap: when "always" could not leave a grant (a request with no known agent identity or no
reference), the approval was settled as allow-once without telling the approver.

## What Changes

- The SQL state backends (SQLite, PostgreSQL) clamp a time outside the int64 nanosecond range to
  the nearest end instead of wrapping it. `state.NoExpiry` is the latest instant every backend
  keeps exactly (2262-04-11T23:47:16.854775807Z), and an "always" grant expires then.
- `Decide` reads an "always" grant back inside the same transaction and refuses the decision with
  `approval.ErrAlwaysNoGrant` when the stored grant does not cover the request, or when no grant
  can be built for it. The approval stays pending; the approver gets the reason (400 from the admin
  API, printed by `scrim approve`, logged by the desktop notifier) and can allow once or deny.
- `scrim grants list` shows `never` as the expiry of a grant without expiry.
- Docs: approvals.md, run.md.

## Impact

- `internal/state` (`NoExpiry`), `internal/state/sqlstate` (`ts`), `internal/grant`,
  `internal/approval`, `internal/cli` (`grants list`).
- Tests: state contract case `GrantWithoutExpiry` (memory, SQLite, PostgreSQL),
  `TestEgressRawAlwaysWithSQLite` and `TestAlwaysWithoutGrantIsRefused` in `internal/gate`.
- Grants already stored by 3.0.2 and earlier with the wrapped expiry stay expired (no schema
  migration, so a downgrade keeps working); `scrim grants list --all` shows them inactive, and
  answering "always" once more leaves a working grant.
