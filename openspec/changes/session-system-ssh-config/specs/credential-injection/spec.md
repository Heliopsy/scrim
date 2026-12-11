## ADDED Requirements

### Requirement: ssh reads the system configuration in a session

With the namespace view, `scrim run` SHALL show the system ssh client configuration
(`/etc/ssh/ssh_config` and the files in `/etc/ssh/ssh_config.d`) as read-only copies owned by the
session's user, so that OpenSSH's ownership check of included configuration files passes inside the
session's user namespace.

#### Scenario: systemd's ssh drop-in on OpenSSH 10

- **WHEN** `/etc/ssh/ssh_config.d` holds a root-owned file and a session runs `ssh` or `git` over ssh
- **THEN** ssh reads its configuration and connects instead of failing with "Bad owner or
  permissions"
