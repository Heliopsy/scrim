## ADDED Requirements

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
