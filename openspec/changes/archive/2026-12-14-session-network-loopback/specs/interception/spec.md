## ADDED Requirements

### Requirement: Session loopback

In the `scrim` network, connections to loopback addresses (`127.0.0.0/8`, `::1`) SHALL stay in the
session's network namespace: they SHALL NOT be redirected to scrim, a server a program of the
session listens on SHALL be reached directly on the address and family it listens on, and a
loopback port that neither the session nor the host listens on SHALL refuse the connection. DNS
queries to any address, loopback included, SHALL still go to scrim's resolver.

#### Scenario: Dev server on IPv4 only

- **WHEN** a program in the session listens on `127.0.0.1:8000` and another runs
  `curl http://localhost:8000`
- **THEN** curl reaches the server, falling back from `::1` to `127.0.0.1` as it does outside a
  session

#### Scenario: Closed port

- **WHEN** a program in the session connects to a loopback port nothing in the session listens on
- **THEN** the connection is refused at once

#### Scenario: Hung server

- **WHEN** a server in the session accepts no connections and another server in the session is
  fetched
- **THEN** the second fetch is answered without waiting for the first

### Requirement: Host loopback services are asked about per port

In the `scrim` network, a connection to a loopback port the host listens on and no socket of the
session serves SHALL reach scrim with its destination unchanged and SHALL be decided as
`egress.raw` with the reference `connection://localhost:<port>`, for either address family; an
"Always" answer SHALL leave a grant on that reference. A redirected connection to a loopback or
unspecified address SHALL never be relayed without a decision, whatever name the client gives it.

#### Scenario: Host database, asked once

- **WHEN** a program in the session connects to `127.0.0.1:5432`, where a database outside the
  session listens, and the approval is answered "Always"
- **THEN** the connection reaches the database, and a later session connects to it without asking

#### Scenario: Port closed on the host too

- **WHEN** a program in the session connects to a loopback port neither the session nor the host
  listens on
- **THEN** the connection is refused at once and nothing is asked

#### Scenario: Session server on a port the host uses

- **WHEN** the host listens on `127.0.0.1:3000` and a server in the session listens on the same port
- **THEN** a program in the session reaches the session's server, without asking

#### Scenario: Forged name

- **WHEN** a client holding the session's proxy credentials sends `CONNECT 127.0.0.1:22` with
  `X-Scrim-Egress: redirected` and `X-Scrim-Egress-Name: github.com`
- **THEN** the connection is decided as `connection://localhost:22`, and no grant for `github.com`
  applies

### Requirement: Session IPv6

In the `scrim` network, the session SHALL get an IPv6 default route only when the host has an IPv6
route to the internet; without it an IPv6 connection out of the session SHALL fail at once with
"network unreachable". When a redirected connection scrim cannot read is to an IPv6 address the
host cannot connect to, and the session's DNS named that address, scrim SHALL try the name's IPv4
addresses of the same kind (public or private), never a loopback or unspecified one.

#### Scenario: Host without IPv6

- **WHEN** the host has no IPv6 route to the internet and `ssh -6 git@gitlab.com` runs in the
  session
- **THEN** ssh fails at once with "Network is unreachable", and plain `ssh` connects over IPv4

### Requirement: Session temporary directory

A session in namespaces of its own (the namespace view or a `scrim` or `proxy-only` network) SHALL
get `TMPDIR` pointing at a directory of the session, under `$XDG_CACHE_HOME/scrim/sessions/<id>`,
removed when the session ends, unless `XDG_RUNTIME_DIR` is unset (scrim's runtime directory then
lives under the temporary directory, and `TMPDIR` is left as it is).

#### Scenario: Daemon started in the session

- **WHEN** a program in the session starts `gopls -remote=auto`
- **THEN** its daemon's socket is in the session's temporary directory, and `gopls` outside the
  session does not connect to it

### Requirement: Session cache sweep

`scrim run` SHALL hold a lock on the session's cache directory while the session runs, and SHALL
remove, when a session starts, the cache directories of sessions whose lock nobody holds, and those
without a lock file once they are a day old, including podman stores whose files belong to
subordinate IDs.

#### Scenario: scrim run was killed

- **WHEN** `scrim run` was killed with `SIGKILL` while its session's podman store held images, and
  a new session starts
- **THEN** the old session's cache directory is removed

### Requirement: Session network failures are logged

A connection out of the session that scrim could not carry (no original destination, the forward
proxy unreachable or refusing it, a raw connection that cannot connect) SHALL be logged at warning
level with its destination, by `scrim run` to `run-daemon.log` in scrim's state directory, never to
the agent's terminal.

#### Scenario: Forward proxy gone

- **WHEN** scrim's forward proxy stops while a session runs and a program connects out
- **THEN** `run-daemon.log` has a warning naming the destination

### Requirement: Keeper answers belong to their request

Every request `scrim run` sends to the session's keeper SHALL carry an ID that the keeper's answer
repeats, and `scrim run` SHALL drop answers to earlier requests, so an answer that arrives after its
request timed out is never taken for a later request's.

#### Scenario: Late answer

- **WHEN** a re-cover request times out, its answer arrives later, and the next re-cover fails
- **THEN** the failure is reported, not the late answer's success
