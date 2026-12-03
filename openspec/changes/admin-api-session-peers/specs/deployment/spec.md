## MODIFIED Requirements

### Requirement: Operator authentication on the admin API

The admin API SHALL attribute every request to an operator from the connection: on its Unix socket
only the user scrim runs as or root, by peer credentials; on a TCP listener only a request
presenting the configured `admin.token`. The daemon SHALL refuse to start a TCP admin listener
without a token. On the Unix socket it SHALL refuse a peer process that belongs to an active `scrim
run` session (the session's root or one of its descendants, matched by process ID and start time,
of any user), and, while any session is active, a peer whose process tree it cannot read. Each such
refusal SHALL be audited with the peer's user, process and session.

#### Scenario: Another local user

- **WHEN** a different local user connects to the admin socket
- **THEN** every operator call is refused as unauthenticated

#### Scenario: TCP without a token

- **WHEN** `admin.url` is a TCP address and `admin.token` is not set
- **THEN** the daemon refuses to start and names `admin.token`

#### Scenario: Agent of a user-level install

- **WHEN** an agent started by `scrim run`, running as the daemon's user, or a child of it without
  the session token, connects to the admin socket by its path and approves a pending approval
- **THEN** the call is refused as unauthenticated, the approval stays pending, and the refusal is
  audited with the session's ID

#### Scenario: Terminal outside any session

- **WHEN** the same user approves from a process that is not in any session's process tree
- **THEN** the approval is approved

#### Scenario: Process tree cannot be read

- **WHEN** a session is active and the peer's process, or one of its parents, cannot be looked up
- **THEN** the call is refused

#### Scenario: Reused process ID

- **WHEN** a session's root has exited and an unrelated process reused its process ID
- **THEN** that process and its children are not taken for the session
