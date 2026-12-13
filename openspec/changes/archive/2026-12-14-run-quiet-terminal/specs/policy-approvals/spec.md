## ADDED Requirements

### Requirement: Session approvals while the agent owns the terminal

`scrim run` SHALL NOT print an approval raised for its session into the agent's terminal while the
agent runs. The local API SHALL return with a minted session the names of the daemon's notifiers
that show approvals outside a terminal. When those include the desktop notifier, the desktop
notification SHALL be the only prompt.

#### Scenario: Desktop notifier

- **WHEN** a program in a session whose daemon has a desktop notifier triggers an `egress.raw`
  approval while the agent runs
- **THEN** a desktop notification shows it
- **AND** nothing about it is written to the terminal `scrim run` was started from, before, during
  or after the agent's run

### Requirement: Session approvals without a desktop notifier

When the daemon names no desktop notifier, or does not name its notifiers, `scrim run` SHALL print
before the agent starts one line saying that no desktop notification shows approvals and how to
answer them from another terminal, and SHALL list after the agent exits the approvals asked while it
ran.

#### Scenario: No desktop notifier

- **WHEN** the daemon has no desktop notifier and a program in the session triggers an approval
- **THEN** `scrim run` prints before the agent starts how to answer approvals from another terminal
- **AND** nothing is written to the terminal while the agent runs
- **AND** after the agent exits `scrim run` lists the approval's ID and what it was asked for

### Requirement: Terminal notifier writes to the log stream

The terminal notifier SHALL write to the control plane's log stream, which for a daemon `scrim run`
starts in its own process is that daemon's log file, never the agent's terminal.

#### Scenario: Daemon started by scrim run

- **WHEN** `scrim run` starts the daemon in its own process and an approval is raised
- **THEN** the terminal notifier's lines go to `run-daemon.log` and not to the agent's terminal
