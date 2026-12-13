## ADDED Requirements

### Requirement: Operator routes refuse session processes

The agent API SHALL refuse a caller without a token whose process belongs to an active `scrim run`
session, or whose process tree cannot be read while a session is active, on its operator routes:
listing scrim's own files, minting a session and revoking a session other than the caller's own.
`scrim run` SHALL make these calls before it mints its session.

#### Scenario: Agent drops its token

- **WHEN** a process of a session unsets `SCRIM_SESSION_TOKEN` and asks the agent API for scrim's
  own files or a new session
- **THEN** both are refused as forbidden and audited

#### Scenario: Ending its own session

- **WHEN** the process that minted a session revokes that session by ID without the token
- **THEN** the session is revoked
