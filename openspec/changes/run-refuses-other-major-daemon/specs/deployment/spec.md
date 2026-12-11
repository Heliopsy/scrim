## ADDED Requirements

### Requirement: A session refuses a daemon of another major version

When `scrim run` reuses a running daemon, it SHALL compare the daemon's major version with its own
and, when both are release versions and they differ, SHALL refuse to start the agent with an error
naming the daemon's process id, both versions and how to make the old daemon exit.

#### Scenario: 2.x daemon still running after an upgrade

- **WHEN** a 3.x `scrim run` finds a 2.x daemon running for this user
- **THEN** it refuses to start the agent and the error names the daemon's pid and version 2.x

#### Scenario: Old daemon gone

- **WHEN** the 2.x daemon has exited
- **THEN** the next 3.x `scrim run` starts its own daemon and the session starts
