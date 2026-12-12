## ADDED Requirements

### Requirement: Identical requests share one approval

Egress requests (`egress`, `egress.raw`) that wait for an approval at the same time and ask the
same question (same agent and session, action, reference, grant reference, destination and rule)
SHALL wait on one pending approval with one notification. A request that joins a pending approval
SHALL NOT count against `ratelimit.approvals`. Allowing the approval once SHALL release every
request waiting on it. Requests of other actions SHALL each get their own approval.

#### Scenario: Parallel connections to one host

- **WHEN** a session opens five connections to `github.com:22` at once and no rule or grant
  allows them
- **THEN** one approval is pending and one notification is sent
- **AND** allowing it once lets all five connections through

#### Scenario: Another port is another approval

- **WHEN** one connection to `github.com:22` and one to `github.com:443` wait at the same time
- **THEN** each has its own approval

### Requirement: An approval nobody waits on is abandoned

When every request waiting on a pending approval has gone away, scrim SHALL mark the approval
expired by `scrim:abandoned`, record an `approval.abandoned` audit entry and withdraw its
notifications, so that a later decision is refused instead of appearing to release something.

#### Scenario: Client gives up

- **WHEN** the only connection waiting on an approval is closed by its client
- **THEN** the approval is no longer pending, its notification is closed
- **AND** `scrim approve <id>` answers that it was already decided

### Requirement: The data plane withdraws asks nobody waits for

The data plane SHALL withdraw an ask (`AskRequest.withdraw`) when the request waiting on it goes
away or its deadline passes, but only to a control plane that said it understands withdrawals
(`HelloRequest.ask_withdraw`). A raw connection waiting for a decision SHALL stop waiting when its
client closes it. The control plane SHALL stop waiting on a withdrawn ask's behalf.

#### Scenario: Older control plane

- **WHEN** the control plane's Hello does not set `ask_withdraw` and a waiting request goes away
- **THEN** the data plane sends no withdrawal

#### Scenario: Raw connection closed while waiting

- **WHEN** a connection to `github.com:22` waits for a decision and its client closes it
- **THEN** the data plane withdraws the ask and records the refusal

### Requirement: Refused approval requests are announced

When `ratelimit.approvals` refuses an agent's request for an approval, scrim SHALL tell the human
through every notifier that can show a notice, naming the limit and how to stop the requests, at
most once every 10 minutes per agent. The default limit SHALL suit interactive use: a burst of 30
and 300 per hour.

#### Scenario: Burst exhausted

- **WHEN** an agent's approval requests exceed `ratelimit.approvals.burst`
- **THEN** the next request is refused without an approval and one desktop notification says that
  the agent's approval requests are being refused by `ratelimit.approvals`
- **AND** further refusals within 10 minutes show nothing more

### Requirement: A settled approval's notification is closed

When an approval leaves pending by any channel (a button, `scrim approve`, a decision link, the
admin API, break-glass, expiry or abandonment), every notifier that can take a request back SHALL
be told, and the desktop notifier SHALL close the notifications it showed for that approval.
Desktop notifications SHALL use normal urgency, not critical.

#### Scenario: Approved from the terminal

- **WHEN** a desktop notification with buttons is showing and the approval is approved with
  `scrim approve`
- **THEN** the notification is closed

### Requirement: A failed button press is shown

When a desktop button press cannot settle its approval, the desktop notifier SHALL show why. When
Always cannot leave a grant, the approval stays pending and the notification SHALL be shown again
with the reason and the buttons that still work (Allow once, Deny). A press on an approval that
expired or was already decided SHALL show a short notice without buttons.

#### Scenario: Always refused

- **WHEN** Always is pressed on an approval for which no lasting grant can be left
- **THEN** a notification with the reason and Allow once and Deny buttons is shown
- **AND** pressing Allow once allows the request

#### Scenario: Pressed too late

- **WHEN** a button is pressed after the approval expired
- **THEN** a notice says the approval expired before the answer arrived

### Requirement: Refusals name the approval and a next step

A request refused after an approval (denied, timed out, abandoned) or by the approvals rate limit
SHALL tell the agent the approval id, if one was created, and one line on what to do next. The
control plane SHALL send both in `AskAnswer.approval_id` and `AskAnswer.hint`; the tool proxy's
403 `egress_denied` body SHALL carry them as `error.approval_id` and `error.hint`. Neither SHALL
contain a value.

#### Scenario: Approval timed out

- **WHEN** a request carrying a session value waits on an approval that times out
- **THEN** the agent gets 403 `egress_denied` whose body names the approval id
- **AND** a hint naming `scrim approvals watch` and `scrim approve --latest`

### Requirement: Approval timeout below agent tool timeouts

`approvals.timeout` SHALL default to 90 seconds, below the two minutes agent shell tools commonly
wait for a command (Claude Code's `BASH_DEFAULT_TIMEOUT_MS`), so that an answer given late still
reaches the waiting command.

#### Scenario: Default

- **WHEN** neither `approvals.timeout` nor a rule's `approval.timeout` is set
- **THEN** an approval expires 90 seconds after it was created

### Requirement: Deciding the latest approval

`scrim approve --latest [--always]` and `scrim deny --latest` SHALL decide the newest pending
approval of the caller's own `scrim run` sessions (sessions bound to the user the admin socket's
peer runs as) and print which approval they decided.

#### Scenario: Latest

- **WHEN** two approvals of the caller's session and a newer one of another user's session are
  pending, and the caller runs `scrim approve --latest`
- **THEN** the newer of the caller's two approvals is approved and named in the output
- **AND** the other user's approval stays pending

### Requirement: Answering approvals from a terminal

`scrim approvals watch` SHALL show each new pending approval of the caller's own sessions and ask
for the answer in its own terminal: allow once, always (egress only), deny or skip. With
`--no-prompt`, or once its input ends, it SHALL only print the approvals and their commands.

#### Scenario: Watch

- **WHEN** `scrim approvals watch` runs in a second terminal and a session asks for an approval
- **THEN** the approval is shown with a prompt, and typing `a` approves it always
