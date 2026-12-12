## 1. State

- [x] 1.1 `state.NoExpiry`, the latest time every backend stores exactly
- [x] 1.2 SQL backends clamp times outside the int64 nanosecond range instead of wrapping them
- [x] 1.3 Contract case: a grant expiring at `NoExpiry` or in year 9999 stays usable and listed

## 2. Approvals

- [x] 2.1 "Always" grants expire at `state.NoExpiry`
- [x] 2.2 "Always" that cannot leave a covering grant is refused with the reason; the approval stays pending
- [x] 2.3 Gate tests: `egress.raw` "always" over SQLite covers a later session after a restart until revoked; "always" without identity is refused
- [x] 2.4 `scrim grants list` shows `never` for a grant without expiry

## 3. Verification and docs

- [x] 3.1 End to end with an isolated daemon: "always" on `connection://github.com:22`, a second `scrim run` session connects without asking (3.0.2 asks again)
- [x] 3.2 docs/approvals.md, docs/run.md
