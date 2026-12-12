## ADDED Requirements

### Requirement: Sessions read scrim's config files read-only

With the namespace view, `scrim run` SHALL show each of scrim's config files whose secret fields
hold no literal as a read-only copy of its content, mounted over the file, and SHALL hide a config
file with a literal secret. A process in the session SHALL NOT be able to write a config file.

#### Scenario: Repository that tracks the scrim config

- **WHEN** a repository tracks the config file scrim was started with, the file holds only
  references, and a session runs `git status` and `git stash`
- **THEN** git does not report the config file as modified and the stash succeeds

#### Scenario: Agent edits its policy

- **WHEN** a process in the session writes the config file
- **THEN** the write fails and the file outside the session is unchanged

#### Scenario: Literal secret in the config

- **WHEN** a secret field in the config file holds a literal
- **THEN** the session cannot read the file
