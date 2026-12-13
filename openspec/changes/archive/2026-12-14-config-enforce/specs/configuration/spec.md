## ADDED Requirements

### Requirement: A more general config file can enforce settings

Config files SHALL be layered system, user, then project (a session's repository files), a more
specific layer overriding a more general one by default. A setting, section or collection a file's
top-level `enforce` list names SHALL keep that layer's value, or the default, in every more
specific layer, where a value set for it SHALL be ignored with a warning naming the key and both
files. A lower `enforce` list SHALL NOT unlock it.

#### Scenario: Repository configuration wins by default

- **WHEN** the user configuration sets `policy.default: ask`, has no `enforce` list, and a
  repository's `.scrim.yaml` sets `policy.default: allow`
- **THEN** the repository's sessions get allow, with no warning

#### Scenario: User configuration locks policy.default

- **WHEN** the user configuration has `enforce: [policy.default]` and `policy.default: ask`, and a
  repository's `.scrim.yaml` sets `policy.default: allow`
- **THEN** the repository's sessions get ask

#### Scenario: Repository attempt warns

- **WHEN** a repository's file sets a setting the user configuration enforces
- **THEN** the session starts and `scrim run` prints a warning naming the setting, the repository's
  file and the user configuration file

#### Scenario: Locked policy keeps a repository's rules out

- **WHEN** the user configuration enforces `policy` and a repository sets `policy.rules-file`
- **THEN** the repository's rules file is ignored with a warning and its sessions are decided by the
  user's rules

#### Scenario: System lock beats the user configuration

- **WHEN** `/etc/scrim/config.yaml` has `enforce: [policy.default]` and `policy.default: deny`,
  and the user configuration, which shadows it, sets `policy.default: allow`
- **THEN** the effective `policy.default` is deny, and the system file's other settings do not
  apply

#### Scenario: Unknown enforce entry

- **WHEN** a config file's `enforce` list names `policy.defualt`
- **THEN** the configuration is refused with an error naming the entry

### Requirement: The system file enforces over a user file that shadows it

The system file SHALL be read for its `enforce` list also when a user file shadows it, and only the
settings it enforces SHALL apply from it. A shadowed system file without `enforce` SHALL NOT be read.

#### Scenario: Shadowed system file without enforce

- **WHEN** the system file sets `policy.default: allow` without `enforce` and a user file exists
- **THEN** the system file is not read and the user file alone applies
