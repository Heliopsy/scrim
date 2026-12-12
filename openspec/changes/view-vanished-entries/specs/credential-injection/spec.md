## ADDED Requirements

### Requirement: Covered paths that vanish before they are mounted

When a covered path the namespace view planned to hide or replace no longer exists when the view is
mounted, or when the keeper covers it again, `scrim run` SHALL skip that path, log it at debug
level and start or keep running the agent. Every other covered path SHALL still be covered, and any
other mount failure SHALL still refuse the start.

#### Scenario: Directory removed between planning and mounting

- **WHEN** the home walk plans to hide `~/proj/.env` and another process removes `~/proj` before
  the view is mounted
- **THEN** the session starts and the other hidden files cannot be read from it

#### Scenario: Covered path removed while the session runs

- **WHEN** a covered file is removed with its directory while the session runs
- **THEN** the keeper skips it and the agent keeps running

#### Scenario: Mount fails over a path that still exists

- **WHEN** a mount of the view fails for a covered path that still exists
- **THEN** `scrim run` exits 125 and the agent is not started
