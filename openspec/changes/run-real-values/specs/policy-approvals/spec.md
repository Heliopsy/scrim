## ADDED Requirements

### Requirement: Egress decisions

The system SHALL decide a watched value toward a host its binding does not name as the operation
`egress` (`secret.*`, `dest.*`, caller), and an unreadable connection to a public address as
`egress.raw` (`dest.host`, `secret.ref` `connection://<host>:<port>`, caller). A deny rule SHALL refuse, an allow rule SHALL let
it through, and with no matching rule the system SHALL ask, whatever `policy.default` says.
Break-glass deny-all SHALL refuse both without asking.

#### Scenario: No rule

- **WHEN** no rule names `egress` and `policy.default` is `allow`
- **THEN** a watched value toward an unbound host is held for an approval

#### Scenario: Allow rule

- **WHEN** a rule `op == "egress" && dest.host == "paste.example"` allows
- **THEN** the request is sent without an approval

#### Scenario: Break-glass

- **WHEN** break-glass deny-all is on
- **THEN** every `egress` and `egress.raw` operation is refused without an approval

### Requirement: Allow once, always or deny

Approving an `egress` or `egress.raw` approval SHALL release the held operation only. Approving it
with "always" SHALL also create a grant for the caller's agent identity with scope `host` and no
expiry or use limit, on `value://<fingerprint>` (an HMAC of the value with the placeholder key) and
the host for `egress`, and on `connection://<host>:<port>` for `egress.raw`. `grants.max-ttl` SHALL
NOT shorten it, and no grant SHALL contain a value.

#### Scenario: Once

- **WHEN** an `egress` approval is approved without "always"
- **THEN** the held request is sent and the next one with the same value and host asks again

#### Scenario: Always across sessions

- **WHEN** an `egress` approval for a value toward `paste.example` is approved with "always"
- **THEN** `scrim grants list` shows a grant on `value://<fingerprint>` toward `paste.example` with no
  expiry
- **AND** a later session of the same agent identity sends the same value there without asking,
  until the grant is revoked

#### Scenario: Rotated value

- **WHEN** the value changes in `.env`
- **THEN** its fingerprint differs and the next request with it toward `paste.example` asks

### Requirement: Desktop notifier

The system SHALL offer a `desktop` notifier that sends each approval as a freedesktop notification
on the daemon's session bus with the actions "Allow once", "Always" and "Deny", and settles the
approval when one is invoked. With `notify.desktop.enabled: auto` (the default) it SHALL be on when
the daemon runs as a user other than root with a notification server on its session bus. A
delivery failure SHALL NOT approve anything.

#### Scenario: No notifier configured

- **WHEN** a user-level daemon with no notifier configured raises an `egress` approval for a session
  with a closed network
- **THEN** a desktop notification shows the reference, the host and the three actions
- **AND** choosing "Deny" refuses the held request

#### Scenario: No session bus

- **WHEN** the daemon runs as a system service
- **THEN** the desktop notifier is off and the approval is delivered to the other notifiers

### Requirement: Desktop actions only where a session cannot press them

The desktop notifier SHALL offer actions only for approvals of a `scrim run` session started with
a closed network, which cannot reach the session bus; every other approval SHALL get the text and
the `scrim approve` commands only. An action SHALL be accepted only from the bus name that owns
`org.freedesktop.Notifications`.

#### Scenario: Session with an open network

- **WHEN** the approval belongs to a session started with `run.network: open`
- **THEN** the notification shows the `scrim approve` commands and no actions

#### Scenario: Another bus client sends the action

- **WHEN** a process on the session bus other than the notification server emits `ActionInvoked`
  for the notification
- **THEN** the approval stays pending

### Requirement: Session terminal prompt

`scrim run` SHALL print each pending approval raised for its session on its own terminal, with the
commands that approve it once, approve it always and deny it. The local API SHALL list a session's
pending approvals only to that session's root process.

#### Scenario: Ask while the agent runs

- **WHEN** a program in the session triggers an `egress` approval
- **THEN** `scrim run` prints the approval's summary and `scrim approve <id>`,
  `scrim approve <id> --always` and `scrim deny <id>`

#### Scenario: Agent lists approvals

- **WHEN** a process of the session calls the session approvals endpoint with the session token
- **THEN** it is refused
