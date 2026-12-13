## ADDED Requirements

### Requirement: A session is known to the data plane before its agent starts

The daemon SHALL answer a session mint only after the data plane has applied a snapshot that lists
the session, whether or not the session has project values or a repository configuration. If the
data plane does not take the snapshot, the daemon SHALL end the session and fail the mint.

#### Scenario: First connection of a session without project values

- **WHEN** a `scrim run` session with no project values and no repository configuration opens a
  raw connection to `203.0.113.10:22` as its first action
- **THEN** an `egress.raw` approval names `connection://203.0.113.10:22`, and a denied connection
  is closed without any bytes reaching the program

### Requirement: Unproven redirected connections are refused

The forward proxy SHALL refuse a `CONNECT` marked `X-Scrim-Egress: redirected` that does not prove
a live session listed in the data plane's snapshot, with 403 `egress_denied`, a warning in the data
plane's log and an audit entry. It SHALL NOT serve such a connection as an ordinary `CONNECT`.

#### Scenario: Session the data plane does not list

- **WHEN** a redirected `CONNECT` to `203.0.113.10:22` carries a session token the snapshot does
  not list
- **THEN** the `CONNECT` is answered 403, nothing is relayed, no TLS is attempted, and no
  `egress.raw` decision is asked
