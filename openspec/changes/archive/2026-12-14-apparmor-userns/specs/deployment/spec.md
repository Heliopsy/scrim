## ADDED Requirements

### Requirement: AppArmor profile for the namespace view

`scrim install --apparmor`, run as root, SHALL write `/etc/apparmor.d/scrim-<hash of the path>`, a
profile with `flags=(unconfined)` and the `userns` rule attached to the resolved path of the running
scrim binary only, load it with `apparmor_parser -r`, and record both in `/etc/scrim/apparmor.json`
so that `scrim uninstall --apparmor` unloads and removes it. Run again for the same path it SHALL
change nothing; for another path it SHALL add that path's profile.

#### Scenario: User install on Ubuntu

- **WHEN** root runs `/home/bob/.local/bin/scrim install --apparmor` on Ubuntu 24.04 with the restriction on
- **THEN** the profile for that path is loaded, bob's `scrim run` gets the namespace view and a hidden ssh key is unreadable in the session, and `scrim uninstall --apparmor` brings the refusal back

#### Scenario: Upgrade in place

- **WHEN** the binary at a path with a profile is replaced
- **THEN** the profile still applies, and `scrim install --apparmor` run again changes nothing

### Requirement: AppArmor profile install checks

`scrim install --apparmor` SHALL refuse on a kernel without the restriction, without AppArmor's
userspace, and for a path the profile cannot name literally, and SHALL point out a binary that a
user other than root can replace.

#### Scenario: Binary in the user's home

- **WHEN** the binary is owned by a user other than root
- **THEN** the install says so and how to give a root-owned copy the profile instead

### Requirement: System install writes the AppArmor profile

`scrim install --system` SHALL write and load the profile for `/usr/local/bin/scrim` when the
kernel has the restriction and AppArmor's userspace is installed, and `scrim uninstall --system`
SHALL remove it.

#### Scenario: System install

- **WHEN** `scrim install --system` runs on a kernel with the restriction
- **THEN** `/usr/local/bin/scrim` has a loaded profile that `scrim uninstall --system` unloads and removes
