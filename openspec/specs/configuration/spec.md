# configuration Specification

## Purpose
Defines how every scrim setting is named, supplied, validated, inspected and reloaded, so that any
behaviour can be tuned through a config file, environment variables or flags with predictable
precedence and without ever exposing a secret value.

## Requirements

### Requirement: Canonical setting keys

Every setting SHALL have exactly one canonical dotted key (for example `proxy.listen`,
`approvals.timeout`). The same key SHALL address the setting in the config file, the environment
variable name, the flag name and every diagnostic output.

#### Scenario: One key across all sources

- **WHEN** a user looks up the setting `approvals.timeout` in the documentation
- **THEN** the documentation names the file key `approvals.timeout`, the variable `SCRIM_APPROVALS_TIMEOUT` and the flag `--approvals-timeout`
- **AND** `scrim config show --effective` reports it under `approvals.timeout`

### Requirement: Versioned config file

scrim SHALL read configuration from YAML files that declare `apiVersion` and `kind`. A file without
them, or with an `apiVersion` this release does not support, SHALL be rejected with an error naming
the file and the supported versions.

#### Scenario: Unsupported apiVersion

- **WHEN** a config file declares `apiVersion: scrim.dev/v9`
- **THEN** scrim refuses to start
- **AND** the error names the file and lists the supported `apiVersion` values

### Requirement: Environment variable for every setting

Every setting SHALL be settable through an environment variable named `SCRIM_` followed by its key
upper-cased, with `.` and `-` replaced by `_`. List and map values SHALL use a documented encoding
(JSON or comma-separated with a documented escape) that round-trips every value the file can hold.

#### Scenario: Nested key from the environment

- **WHEN** `SCRIM_PROXY_UPSTREAM_ANTHROPIC=http://127.0.0.1:9000` is set
- **THEN** the effective value of `proxy.upstream.anthropic` is `http://127.0.0.1:9000`

#### Scenario: List value from the environment

- **WHEN** `SCRIM_PROXY_NO_PROXY='["127.0.0.1","localhost"]'` is set
- **THEN** the effective value of `proxy.no-proxy` is the two-element list

### Requirement: Collections of named instances

Sections that hold any number of named instances (for example secret store instances under
`stores`) SHALL address each field by the dotted key `<collection>.<name>.<field>`. The environment
SHALL be able to replace a whole collection with a JSON object and override any field already
present by its variable name; a variable under a collection's prefix that matches no known instance
SHALL be reported as a warning. Secret fields of an instance SHALL follow the secret-valued setting
rules.

#### Scenario: Store token from a file reference

- **WHEN** the file declares `stores.bao-prod` with `token: file:/run/secrets/bao` and that file exists
- **THEN** the token is resolved at start-up
- **AND** `scrim config show` lists `stores.bao-prod.token` with the reference and a masked value

#### Scenario: Field override from the environment

- **WHEN** the file declares `stores.bao-prod.address` and `SCRIM_STORES_BAO_PROD_ADDRESS` is set
- **THEN** the effective address is the variable's value and its source is the variable

### Requirement: Flags for operational settings

Settings an operator commonly changes per invocation (listen addresses, config path, log level,
state backend, interception mode, profile) SHALL also be available as command-line flags named from
their key.

#### Scenario: Flag sets the listen address

- **WHEN** scrim starts with `--proxy-listen 127.0.0.1:9790`
- **THEN** the LLM proxy listens on `127.0.0.1:9790`

### Requirement: Source precedence

When a setting is supplied by several sources, scrim SHALL apply flag over environment over config
file over profile over built-in default, and SHALL apply later files over earlier ones within the
file layer.

#### Scenario: Flag beats environment and file

- **WHEN** the file sets `log.level: info`, `SCRIM_LOG_LEVEL=warn` is set and `--log-level debug` is passed
- **THEN** the effective log level is `debug`
- **AND** its reported source is `flag`

### Requirement: Config file discovery

scrim SHALL load the file named by `--config` or `SCRIM_CONFIG` when given, and otherwise SHALL search
`$XDG_CONFIG_HOME/scrim/config.yaml`, then `~/.config/scrim/config.yaml`, then
`/etc/scrim/config.yaml`, using the first that exists. A path given explicitly that does not exist
SHALL be an error.

#### Scenario: Explicit path missing

- **WHEN** `SCRIM_CONFIG=/nonexistent.yaml` is set
- **THEN** scrim refuses to start with an error naming that path

#### Scenario: Fallback to system path

- **WHEN** no explicit path is given and only `/etc/scrim/config.yaml` exists
- **THEN** scrim loads `/etc/scrim/config.yaml`

### Requirement: Includes and overlays

A config file SHALL be able to include other files and directories of files (for example
`/etc/scrim/conf.d/*.yaml`), merged in a documented, deterministic order where maps merge by key and
scalars and lists are replaced. An include cycle or a missing required include SHALL be an error.

#### Scenario: Drop-in overrides base

- **WHEN** the base file sets `approvals.timeout: 120s` and an included drop-in sets `approvals.timeout: 60s`
- **THEN** the effective value is `60s`
- **AND** its reported source names the drop-in file

### Requirement: Profiles as overridable presets

scrim SHALL ship named profiles (at least `local`, `k8s` and `ci`) that set defaults for a deployment
shape. A profile SHALL sit below files, environment and flags in precedence, so any value it sets
can be overridden.

#### Scenario: Override a profile default

- **WHEN** profile `ci` sets `state.backend: memory` and the file sets `state.backend: sqlite`
- **THEN** the effective state backend is `sqlite`

### Requirement: Secret-valued settings by reference

Settings that hold credentials (store tokens, placeholder key, CA key, notifier tokens, database
passwords) SHALL accept references (`env:NAME`, `file:/path`, `cred:NAME` for a systemd credential,
or `<scheme>://<path>[#field]`) as well as literals, unless the setting requires a reference, in
which case a literal SHALL be rejected. A reference that cannot be resolved, or resolves to an
empty value, SHALL stop start-up or reload, never fall back to an empty value.

#### Scenario: Unresolvable reference

- **WHEN** `stores.openbao.token` is `file:/run/secrets/bao-token` and that file does not exist
- **THEN** scrim refuses to start and names the setting and the reference
- **AND** no store connection is attempted with an empty token

#### Scenario: Literal secret discouraged

- **WHEN** a secret-valued setting is given as a literal in a config file
- **THEN** scrim starts and logs a warning naming the setting, without its value

#### Scenario: Literal rejected where a reference is required

- **WHEN** a secret-valued setting that requires a reference is given as a literal, in a file or the environment
- **THEN** scrim refuses to start and names the setting and its source
- **AND** the error does not contain the literal

### Requirement: Store references in settings

A store reference in a secret-valued setting SHALL be read from the store instance its scheme names
whenever the configuration is built, at start-up and on every reload, so a rotated value applies
with the next reload, or the next restart for a setting that needs one. A command that builds its
configuration without stores SHALL read the store reference of a setting it sends (the admin token,
the state DSN, the CA key) from its store.

#### Scenario: Setting from a store reference

- **WHEN** `admin.token` is `bao://kv/scrim#admin-token` and the `bao` store holds it
- **THEN** the daemon guards its admin listener with the stored token
- **AND** `scrim approve` reads the token from the store and sends it
- **AND** after the secret is rotated, the next reload or restart uses the new value

#### Scenario: Store reference that does not resolve

- **WHEN** `notify.webhook.secret` names a secret the store does not have, or a scheme no store has
- **THEN** scrim refuses to start, or rejects the reload and keeps the running value, naming the
  setting and the reference

### Requirement: Store credentials from another store

A credential field of a store instance (`stores.<name>.token` and the like) SHALL accept a reference
into another configured store, read through that store each time the instance logs in. A reference
into the instance itself (by name or alias), into no configured store, or a chain of such references
that returns to a store already in it SHALL be rejected naming the field or the stores involved.

#### Scenario: Credential from another store

- **WHEN** `stores.team.age-identity` is `keys://age` and the `keys` store holds the age key
- **THEN** the `team` store decrypts with the key it reads from `keys` and holds it for redaction

#### Scenario: Credential cycle

- **WHEN** `stores.bao.token` is `bao://kv/scrim#token`, or `stores.a.token` names store `b` whose
  token names store `a`
- **THEN** the configuration is rejected naming the field or the cycle, and no store is contacted

### Requirement: Published JSON Schema

Each release SHALL publish a JSON Schema for every supported `apiVersion`, generated from the same
definitions scrim validates against, and `scrim config schema` SHALL print it.

#### Scenario: Schema matches the binary

- **WHEN** a user runs `scrim config schema` and validates a file against it with an external tool
- **THEN** a file the external tool accepts is also accepted by `scrim config validate`, except for checks a schema cannot express (value ranges, cross-setting rules, references that must resolve), which `scrim config validate` reports by key

#### Scenario: Committed schema does not drift

- **WHEN** a setting is added or changed without regenerating the committed schema and reference
- **THEN** the test suite fails and names the stale file

### Requirement: Strict validation of unknown keys

scrim SHALL reject a config containing keys it does not know, naming each unknown key and the
closest known key, unless `config.strict` is set to `false`, in which case unknown keys SHALL be
reported as warnings.

#### Scenario: Typo in a key

- **WHEN** a file contains `aprovals.timeout: 60s`
- **THEN** validation fails and suggests `approvals.timeout`

### Requirement: Config validation command

`scrim config validate` SHALL check the full merged configuration (files, environment, flags,
references resolvable) without starting any listener, and SHALL exit non-zero with every error
listed when the configuration is invalid.

#### Scenario: Validate before deploy

- **WHEN** an operator runs `scrim config validate` against an invalid configuration
- **THEN** every problem is listed with its key and source
- **AND** the command exits non-zero

### Requirement: Effective configuration with provenance

`scrim config show --effective` SHALL print every setting's effective value and its source (default,
profile, file path, environment variable or flag). Secret-valued settings SHALL be shown as masked
with only their reference form, never their resolved value.

#### Scenario: Masked secret setting

- **WHEN** `stores.infisical.client-secret` is set from `env:INF_SECRET`
- **THEN** the output shows the reference `env:INF_SECRET` and a masked value
- **AND** the resolved secret does not appear anywhere in the output

### Requirement: Hot reload

scrim SHALL reload configuration on file change or on a reload signal. A reload SHALL either apply
completely and atomically or be rejected completely, keeping the previous configuration running and
reporting why.

#### Scenario: Invalid reload is rejected

- **WHEN** a running scrim's config file is edited into an invalid state
- **THEN** scrim keeps serving with the previous configuration
- **AND** logs and reports in status that the reload was rejected and why

#### Scenario: Valid reload applies

- **WHEN** the config file changes `approvals.timeout` to a valid value
- **THEN** new approval requests use the new timeout without a restart
- **AND** components subscribed to configuration changes are notified once with the new version

#### Scenario: Rotated secret file

- **WHEN** a file named by a `file:` reference changes and scrim reloads
- **THEN** the new value is used and the setting is reported as changed, without its value in any log

### Requirement: Settings that need a restart

Settings that cannot change at runtime (for example a listen address or the state backend) SHALL be
marked as such in the schema, and a reload that changes them SHALL report that a restart is needed
instead of applying them partially.

#### Scenario: Listen address change on reload

- **WHEN** a reload changes `proxy.listen`
- **THEN** scrim keeps the current listener and reports that `proxy.listen` requires a restart

### Requirement: Explicitly named weakening settings

Every setting that weakens a security invariant SHALL be named for what it weakens (for example
`redaction.allow-unredacted-on-error`), SHALL default to the safe value, SHALL log a warning at
start-up and on reload while active, and SHALL be listed in `scrim status`.

#### Scenario: Weakened setting is visible

- **WHEN** a setting that weakens an invariant is enabled
- **THEN** scrim logs a warning at start-up naming it
- **AND** `scrim status` lists it under weakened protections

### Requirement: Documentation generated from the schema

The reference documentation of every setting (key, type, default, environment variable, flag,
reloadable or not, weakening or not) SHALL be generated from the schema, and a release SHALL fail if
a setting lacks a description.

#### Scenario: Undocumented setting

- **WHEN** a setting is added without a description
- **THEN** the release check fails and names the setting

### Requirement: Weakening values

A weakening setting with more than one safe value (for example `redaction.binary`, whose `scan` and
`block` are safe and whose `pass` weakens) SHALL name its weakening values, and SHALL be logged and
reported as weakened only while it holds one of them. No built-in profile SHALL set a weakening
value.

#### Scenario: Only the weakening value is reported

- **WHEN** `redaction.binary` is set to `block`
- **THEN** neither `scrim status` nor `scrim doctor` reports it as weakened
- **AND** when it is set to `pass`, both report it as weakened

#### Scenario: Profiles cannot weaken

- **WHEN** a built-in profile sets a setting to one of its weakening values
- **THEN** registering the setting fails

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

### Requirement: Configuration per repository for scrim run sessions

The daemon that serves `scrim run` sessions SHALL run on the user/global configuration only. Each
session SHALL get its repository's configuration files (`--config` or `SCRIM_CONFIG`, otherwise
`.scrim.yaml` and `.scrim.local.yaml` of its repository) layered over it, read by the daemon, which
SHALL refuse a file another user owns or other users can write.

#### Scenario: Session outside any repository

- **WHEN** a session starts in a directory with no repository configuration
- **THEN** it gets the user/global configuration alone

#### Scenario: Repository configuration changed

- **WHEN** a repository's configuration file changes and a new session starts there
- **THEN** the new session gets the changed configuration and running sessions keep theirs

### Requirement: Repository configuration applies to its sessions only

A session's stores, catalog entries, policy rules, brokered MCP servers, provider chain and own
files SHALL come from its layered configuration. One repository's rules SHALL NOT decide another
repository's sessions, and its secrets SHALL NOT be injected or restored for them. A daemon-wide
setting a repository sets differently SHALL keep the daemon's value, with a warning at session
start.

#### Scenario: Two repositories, one daemon

- **WHEN** sessions start from repositories A and B, each with its own store and catalog entry and
  B with its own rules, on one daemon
- **THEN** each session's own files are hidden from it, each repository's values are redacted, B's
  rules decide B's sessions only, and A's secret is not injected for B's session

#### Scenario: Daemon-wide setting in a repository

- **WHEN** a repository's configuration sets a listener or the state backend to another value
- **THEN** the session starts with a warning naming the setting and the daemon keeps its value

#### Scenario: Conflicting store

- **WHEN** a repository defines a store of the same name as the user configuration's, differently
- **THEN** the session is refused with an error naming the store

### Requirement: Repository secrets stay protected in every session

Once a session has named a repository's configuration files, the daemon SHALL hide the files that
configuration reads secrets from, and SHALL redact its stores' values, in every session, also after
that repository's sessions ended and after a daemon restart. It SHALL keep the paths of those files
in its state and SHALL forget a set whose files went away. Between the repository's sessions its
values SHALL NOT be injected or restored for any session.

#### Scenario: Session in another repository after B's session ended

- **WHEN** a session in repository B ends and a session starts in repository A
- **THEN** B's store and config files are hidden in A's session and B's value sent from A reaches
  the provider as a placeholder

#### Scenario: Daemon restart

- **WHEN** the daemon restarts and a session starts in repository A before any B session
- **THEN** B's files are hidden and B's value is redacted in A's session

#### Scenario: Configuration removed

- **WHEN** B's configuration file is deleted
- **THEN** the daemon forgets B's configuration and deletes it from its state

### Requirement: Only scrim run names a session's configuration files

The daemon SHALL accept session configuration files, at mint and in the own-paths query, only from a
mapped local user with `sessions:mint` whose process is outside every session, and SHALL refuse them
from a session token or a process of a session before reading any of them. It SHALL refuse a path
that contains `..`, is not absolute, or does not resolve inside the directory the client names for
them, and a directory that does not belong to the user.

#### Scenario: A session names config files

- **WHEN** a process of a `scrim run` session, with or without the session's token, mints a session
  or asks for scrim's own paths naming config files
- **THEN** the request is refused as forbidden and the daemon reads none of the files

#### Scenario: A config file outside the repository

- **WHEN** `scrim run` names a config file that resolves, through a symbolic link, outside the
  repository root it names
- **THEN** the mint is refused with an error naming the file

### Requirement: A looser repository policy is shown

When a repository's policy replaces the user configuration's for its sessions and is looser (a
looser default, a rule that allows, or a user rule that stops applying), `scrim run` SHALL say so in
one line at start. The session SHALL still start.

#### Scenario: Repository allows by default

- **WHEN** the user configuration's `policy.default` is ask and a repository's `.scrim.yaml` sets
  allow
- **THEN** the session starts and `scrim run` prints one line naming both defaults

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
