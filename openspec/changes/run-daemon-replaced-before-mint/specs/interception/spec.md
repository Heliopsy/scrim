## MODIFIED Requirements

### Requirement: Wrapper daemon outlives the run that started it

When no scrim daemon answers, `scrim run` SHALL start one as a process of its own, detached from the
terminal and from every session's process tree. That daemon SHALL keep running while any `scrim run`
session of the user is open and SHALL exit `run.daemon-idle-timeout` after the last one ended.
Concurrent runs SHALL start at most one daemon between them. The daemon SHALL read the user/global
configuration only.

#### Scenario: Run in a repository with its own configuration

- **WHEN** no daemon runs and `scrim run` starts in a repository with a `.scrim.yaml`
- **THEN** the daemon it starts gets neither `--config` nor `SCRIM_CONFIG` and reads the user's
  configuration
- **AND** the session gets the repository's configuration at mint

#### Scenario: First run exits while a second session works

- **WHEN** no daemon runs, a user starts `scrim run -- claude` in one terminal and another
  `scrim run -- claude` in a second, and the first agent exits
- **THEN** the first `scrim run` returns to the shell at once
- **AND** the second session's next model request and tool request still go through scrim

#### Scenario: Last session ends

- **WHEN** the last `scrim run` session using a daemon that `scrim run` started has ended
- **THEN** the daemon exits after `run.daemon-idle-timeout`, and the next `scrim run` starts the
  installed version

#### Scenario: Data plane slow to start

- **WHEN** `scrim run` starts a daemon whose data plane takes longer than
  `run.daemon-idle-timeout` to become ready
- **THEN** the daemon does not exit before its data plane is ready, and the idle timeout counts
  from then

#### Scenario: scrim proxy started after a session

- **WHEN** a user starts `scrim proxy` while the daemon a `scrim run` started has no session left
- **THEN** that daemon stops and has exited before `scrim proxy` opens the state and takes its
  listeners; while it still serves a session, `scrim proxy` refuses and says so
- **AND** a `scrim run` started meanwhile starts no other daemon and uses the one `scrim proxy`
  starts
- **AND** a background daemon that is still exiting when `scrim proxy` starts is waited for before
  `scrim proxy` opens the state

#### Scenario: Run finds a daemon starting or stopping

- **WHEN** `scrim run` finds a daemon that is not ready yet, or one that stops before the run has
  read its CA certificate
- **THEN** the run waits for the starting one to be ready, and uses or starts the next daemon in
  place of the stopping one once it has exited, without failing on either

#### Scenario: Background daemon replaced before the session is minted

- **WHEN** `scrim run` has found the daemon an earlier `scrim run` started, and that daemon stops
  (its idle timeout, or `scrim proxy` stopping it to take its place) before the run has minted its
  session
- **THEN** the run uses the next daemon, the one `scrim proxy` starts or one it starts itself,
  instead of refusing to start the agent
- **AND** a daemon the run did not find this way (a service, or one run by `scrim proxy`) that
  stops answering still makes the run refuse, as before

#### Scenario: Two runs start together

- **WHEN** two `scrim run` start at the same moment with no daemon running
- **THEN** one daemon starts and both sessions use it
