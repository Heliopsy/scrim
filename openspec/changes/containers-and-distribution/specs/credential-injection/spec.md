## ADDED Requirements

### Requirement: Seccomp filter diagnosed

After the namespace view or the session network namespace fails to start, scrim SHALL check whether
a seccomp filter on its own process refuses new user namespaces, with a call the kernel rejects as
invalid before any permission check, so the check creates nothing. When the filter is the cause,
the reason SHALL name it, and it SHALL NOT be blamed on AppArmor or the host's user namespace
settings.

#### Scenario: Docker's default seccomp profile

- **WHEN** the probe fails in a container under Docker's default seccomp profile without
  `CAP_SYS_ADMIN`
- **THEN** the reason says a seccomp filter refuses new namespaces, and names no AppArmor cause

#### Scenario: No filter

- **WHEN** the probe fails on a host without a seccomp filter
- **THEN** no seccomp cause or fix is reported

### Requirement: Seccomp fix shown where the view is reported

With a seccomp cause, the fix SHALL say how to allow the namespaces: inside a container, a seccomp
profile that allows them or podman's default profile; elsewhere, starting outside the sandbox or
service that applies the filter. `scrim run` SHALL print it with the fallback warning or the
refusal, `scrim status` with the filesystem view and the agent network, and `scrim doctor` as the
fix of `run-fs-view` and `run-network`.

#### Scenario: Doctor in the container

- **WHEN** `scrim doctor` runs under Docker's default seccomp profile
- **THEN** `run-fs-view` and `run-network` warn, name the seccomp filter and give the fix

### Requirement: Seccomp fallback needs run.allow-degraded

When a seccomp filter refuses the namespaces, `scrim run` SHALL refuse to start the agent with
`run.fs-view: auto` and `run.network: auto`, naming the filter, the fix and `run.allow-degraded`.
With the weakening setting `run.allow-degraded` (off by default, lockable with `enforce:`) it SHALL
start the agent with the home mirror and the open network and warn. Other causes keep falling back.

#### Scenario: Default settings

- **WHEN** `scrim run` starts under Docker's default seccomp profile with the default settings
- **THEN** it refuses to start the agent with status 125, naming the seccomp filter, the fix and
  `run.allow-degraded`, and `scrim doctor` fails `run-fs-view` and `run-network`

#### Scenario: Degraded mode allowed

- **WHEN** `run.allow-degraded` is set under the same profile
- **THEN** `scrim run` starts the agent with the home mirror and the open network, and its warnings
  name the seccomp filter and the fix

#### Scenario: No seccomp filter

- **WHEN** `scrim run` starts where the namespaces work, with or without `run.allow-degraded`
- **THEN** the session gets the namespace view and the scrim network

#### Scenario: Namespace view required

- **WHEN** `run.fs-view` is `namespace` under the same profile
- **THEN** `scrim run` refuses to start the agent, naming the seccomp filter and the fix
