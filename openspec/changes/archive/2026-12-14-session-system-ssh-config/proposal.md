## Why

In a `scrim run` session with the namespace view, every ssh and git over ssh call failed on Ubuntu
with OpenSSH 10.2: `Bad owner or permissions on /etc/ssh/ssh_config.d/20-systemd-ssh-proxy.conf`.
The session's user namespace maps only the user's own ID, so root-owned files show as owned by
`nobody`, and OpenSSH 10 refuses an included configuration file owned by anyone but root or the
user. systemd ships that file on current Ubuntu, so the documented "ssh and git over SSH work in a
session" was false there.

## What Changes

- With the namespace view, `scrim run` copies `/etc/ssh/ssh_config` and each file in
  `/etc/ssh/ssh_config.d` into the session directory and bind-mounts the copies, owned by the user
  and read-only, over the originals.
- docs/run.md names the copies.

## Impact

- Code: `internal/run` (sshconfig.go, run.go), `internal/fsview` (an origin name).
- Specs: credential-injection.
- A change to the system ssh configuration during a session is not seen by it until the next one.
