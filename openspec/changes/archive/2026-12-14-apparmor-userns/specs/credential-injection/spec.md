## ADDED Requirements

### Requirement: AppArmor user namespace restriction diagnosed

After a permission failure of the namespace view or the proxy-only namespace, with
`kernel.apparmor_restrict_unprivileged_userns` at 1, scrim SHALL decide from its own AppArmor label
and the scrim profiles in `/etc/apparmor.d` whether the restriction is the cause, and SHALL name it
with the one-time fix for the binary that ran, `sudo <path> install --apparmor`. Disabling the
restriction SHALL be only the alternative; other failures SHALL NOT be blamed on AppArmor.

#### Scenario: Ubuntu without a profile

- **WHEN** `scrim run` with `run.fs-view: namespace` starts on Ubuntu 24.04 with the restriction on and no profile for the scrim binary
- **THEN** it exits 125 naming the restriction, the binary's path and `sudo <path> install --apparmor`

#### Scenario: Moved binary

- **WHEN** a scrim profile exists for `/home/bob/.local/bin/scrim` and a copy at another path probes
- **THEN** the cause names the copy's path and the path the existing profile covers, and the fix names the copy

#### Scenario: Profile written but not loaded

- **WHEN** scrim's profile for the binary is in `/etc/apparmor.d` but not loaded
- **THEN** the cause says so and the fix is `sudo apparmor_parser -r` with the profile's file

#### Scenario: Not the restriction

- **WHEN** the probe fails for another reason, or the restriction is off
- **THEN** no AppArmor cause or fix is reported

### Requirement: AppArmor fix shown where the view is reported

`scrim run` SHALL print the AppArmor fix with the fallback warning or the refusal, `scrim status`
SHALL show it with the filesystem view and the agent network, and `scrim doctor` SHALL give it as
the fix of `run-fs-view` and `run-network`.

#### Scenario: Doctor on Ubuntu

- **WHEN** `scrim doctor` runs on Ubuntu 24.04 with the restriction on and no profile for the binary
- **THEN** `run-fs-view` warns with `sudo <path> install --apparmor` as the fix

## MODIFIED Requirements

### Requirement: Session home mirror

The session home SHALL link every other entry to the real home, so the agent's writes there land in
the real files, and SHALL move the XDG base directory variables that point into the real home along
with `HOME`. `scrim run` SHALL print the fallback and its gaps before the agent starts, and `scrim
doctor` SHALL warn about it with the fix.

#### Scenario: Linux host without user namespaces

- **WHEN** `scrim run` starts an agent on a Linux host whose AppArmor policy forbids unprivileged
  user namespaces, with `run.fs-view` left at `auto`
- **THEN** the agent gets the session home, `scrim status` names the reason, and `scrim run` and
  `scrim doctor` give `sudo <path of scrim> install --apparmor` as the fix
