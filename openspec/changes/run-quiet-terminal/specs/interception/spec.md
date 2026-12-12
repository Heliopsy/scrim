## ADDED Requirements

### Requirement: Nothing written into the agent's terminal while it runs

`scrim run` SHALL write nothing to its standard error between starting the agent and the agent's
exit. Its notices, warnings and log lines produced in that window SHALL be held, up to a bound, and
written after the agent exits, with a count of what the bound dropped. The agent's own streams SHALL
be passed through unchanged.

#### Scenario: Project file changes while the agent runs

- **WHEN** a project file changes while the agent runs and `scrim run` has a warning about it
- **THEN** the warning is written after the agent exits, not while it runs

#### Scenario: Full-screen agent

- **WHEN** the agent and `scrim run` share one terminal and the agent marks its start and end on it
- **THEN** no line of `scrim run`'s appears between the two marks
