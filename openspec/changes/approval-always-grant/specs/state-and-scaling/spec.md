## ADDED Requirements

### Requirement: Times beyond the storable range are clamped

Every state backend SHALL return a stored grant expiry no earlier than `state.NoExpiry`
(2262-04-11T23:47:16.854775807Z, the latest instant an int64 of Unix nanoseconds holds) when the
expiry written was that time or later. A backend SHALL NOT store such a time as an earlier one.

#### Scenario: Grant without expiry in SQLite

- **WHEN** a grant expiring on 9999-12-31 is stored in the SQLite or PostgreSQL backend
- **THEN** it is read back expiring at `state.NoExpiry`, is usable, and is listed among usable
  grants
