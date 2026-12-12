## MODIFIED Requirements

### Requirement: Durability of approvals and grants

The system SHALL persist pending approvals and grants in the configured state backend so they survive
a restart. With the memory backend, a restart SHALL drop them, denying held operations rather than
approving them. With a single-process state backend (`sqlite`, `memory`), a starting daemon SHALL
expire every approval still pending from before it started, since the operation waiting on it ended
with the previous process; the expiry SHALL be audited like a deadline expiry, and a later answer to
such an approval SHALL be refused as already decided. With a shared state backend (`postgres`)
pending approvals SHALL survive a restart and stay answerable until their deadline, because another
replica may hold the request.

#### Scenario: Restart with SQLite

- **WHEN** scrim restarts while a grant is active and the state backend is SQLite
- **THEN** the grant is still honoured until its expiry

#### Scenario: Pending approvals do not outlive a single-process restart

- **WHEN** the scrim daemon restarts on the SQLite backend while an approval is pending
- **THEN** the new daemon marks that approval expired when it starts, and the audit log records
  `approval.expired` for it with `cause=restart`
- **AND** an approval the new daemon creates stays pending
- **AND** approving the expired approval afterwards is refused as already decided

#### Scenario: Restart with a shared backend

- **WHEN** a scrim replica restarts on the PostgreSQL backend while an approval is pending
- **THEN** the approval is still pending after the restart and can be approved or denied until its
  deadline

#### Scenario: Restart with memory state

- **WHEN** scrim restarts with the memory backend
- **THEN** previous grants are gone and pending operations end as denied
