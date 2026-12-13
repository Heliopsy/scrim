## ADDED Requirements

### Requirement: Project-scoped agent hooks

scrim SHALL install its agent hooks for Claude Code into one project's personal settings file
instead of the user configuration when asked, recorded in a manifest of that project apart from the
user hooks, and the matching uninstall SHALL revert exactly that change. Status SHALL report the
hooks with the project directory. Other agents SHALL be refused.

#### Scenario: Hooks for one project

- **WHEN** the user installs the hooks for the project in the current directory
- **THEN** the project's Claude Code local settings hold scrim's hooks, the user's Claude Code
  configuration and the project's shared settings are unchanged, and status lists the hooks with the
  project directory

#### Scenario: Project hooks uninstalled

- **WHEN** the project hooks are uninstalled in that directory
- **THEN** scrim's handlers are removed, the project's other settings stay, and a file or directory
  install created is removed once nothing else is in it

#### Scenario: Agent without project hooks

- **WHEN** the project mode is asked for an agent other than Claude Code
- **THEN** install refuses and changes nothing
