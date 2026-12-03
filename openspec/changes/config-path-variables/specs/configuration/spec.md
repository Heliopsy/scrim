## ADDED Requirements

### Requirement: Paths with home and environment variables

A setting or collection field that holds a filesystem path, and the path of a `file:` reference,
SHALL have a leading `~` or `~/` expanded to `$HOME` and each `${NAME}` expanded to the variable
`NAME` of scrim's environment when the configuration is built. The four XDG base directory
variables other than `XDG_RUNTIME_DIR` SHALL take their XDG defaults below `$HOME` when unset,
empty or not absolute. A running daemon SHALL expand with the environment it started with.

#### Scenario: Home-relative store root

- **WHEN** a config file sets `stores.team.root: ~/secrets` and
  `stores.team.age-identity: file:${XDG_CONFIG_HOME}/sops/age/keys.txt`, with `HOME=/home/u` and
  `XDG_CONFIG_HOME` unset
- **THEN** the store's root is `/home/u/secrets`, the identity is read from
  `/home/u/.config/sops/age/keys.txt`, and `scrim status` lists both with the form written

#### Scenario: Reload with a changed environment

- **WHEN** a daemon started with `HOME=/home/a` reloads after its config file changed
- **THEN** `~` still expands to `/home/a`

### Requirement: Path expansion refuses missing values and stays out of secrets

An unset or empty variable, `~` without an absolute `HOME`, and a path that expands to a relative
path SHALL be an error naming the setting and its source; scrim SHALL NOT substitute an empty
string. Strings that are not paths, `env:`, `cred:` and store references, literal secrets and
resolved values SHALL NOT be expanded.

#### Scenario: Unset variable

- **WHEN** `policy.rules-file` is `${RULES_DIR}/rules.yaml` and `RULES_DIR` is not set
- **THEN** start-up stops, or a reload is rejected, with an error naming `policy.rules-file`, its
  source and `${RULES_DIR}`

#### Scenario: Secret references and other strings

- **WHEN** a secret setting is `env:TOKEN` whose value contains `${HOME}`, or a setting that is not
  a path contains `~/`
- **THEN** neither is expanded

#### Scenario: Secret reference syntax in a path

- **WHEN** a path setting contains `${env:NAME}`
- **THEN** the configuration is rejected with an error that names the form `${NAME}`
