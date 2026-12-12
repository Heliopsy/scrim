## ADDED Requirements

### Requirement: Sessions last as long as their scrim run

`scrim run` SHALL renew its session while its agent runs, before the session expires. A renewal
SHALL move the expiry to the renewal time plus `session.ttl` (or the lifetime `scrim run` asked
for), and never later than `session.max-ttl` after the session was minted. A `scrim run` whose
daemon cannot renew sessions SHALL run the agent as before and say so once.

#### Scenario: Agent left open overnight

- **WHEN** an agent started by `scrim run` keeps running longer than `session.ttl`
- **THEN** its session token is still accepted from the session's process tree, and approvals and
  asks of the session still work

#### Scenario: Renewal stops

- **WHEN** `scrim run` stops renewing its session without ending it
- **THEN** the session's token is refused as expired `session.ttl` after the last renewal

#### Scenario: Maximum lifetime

- **WHEN** a session reaches `session.max-ttl` after it was minted
- **THEN** it expires, and a further renewal is refused

#### Scenario: Older daemon

- **WHEN** `scrim run` talks to a daemon that has no renewal route
- **THEN** the agent runs as before, `scrim run` logs once that the session cannot be renewed, and
  the session ends at its expiry

### Requirement: Only the session's root renews it

Only the session's root process, matched by PID and start time, presenting the session's token as
the session's user, SHALL renew a session. The live root MAY renew a session that expired; a
revoked session SHALL NOT be renewed. A renewal SHALL be stored in the state backend and audited
with the new expiry, without the token or its hash, and the renewed token SHALL stay in the
redaction set until its new expiry.

#### Scenario: Agent tries to renew

- **WHEN** a process of the session other than its `scrim run` presents the token to renew it
- **THEN** the renewal is refused and audited as `not the session's root process`

#### Scenario: Wake from suspend

- **WHEN** a machine wakes from suspend after the session's expiry with `scrim run` still running
- **THEN** `scrim run` renews the session within a minute and the session's token is accepted
  again

#### Scenario: Revoked session

- **WHEN** the root of a revoked session asks to renew it
- **THEN** the renewal is refused and the session stays revoked

#### Scenario: Renewed token echoed

- **WHEN** an agent prints its session token after the session's first expiry, the session having
  been renewed
- **THEN** the token is redacted from the provider request
