## Why

On Ubuntu 23.10 and later, 24.04 LTS included, `kernel.apparmor_restrict_unprivileged_userns=1`
denies unprivileged user namespaces to every program without an AppArmor profile that allows them.
`scrim run` needs one for its namespace view, so on a default Ubuntu host it falls back to the home
mirror: `.env` files, ssh keys and age keys stay readable to the agent by their real paths, and
`run.network: proxy-only` is unavailable. Reproduced in an Ubuntu 24.04 VM: `unshare -Urm` fails
writing `uid_map`, and scrim's probe fails with "making the mount tree private: permission denied"
because unconfined programs are moved into the `unprivileged_userns` profile, which denies every
capability. The only advice scrim gave was to turn the sysctl off for the whole machine, or to
write a profile by hand.

## What Changes

- When the namespace view or the proxy-only namespace fails for lack of permission, scrim works out
  whether the AppArmor restriction is the cause: the sysctl is on, and no profile that allows user
  namespaces applies to the scrim binary (its own AppArmor label is `unconfined`). It names the
  cause (no profile for this path, scrim's profiles covering other paths, a scrim profile written
  but not loaded, or another profile confining scrim) and the one-time fix for the binary that ran:
  `sudo <path> install --apparmor`. Turning the sysctl off is mentioned only as the blunt
  alternative. `scrim run` (warning or refusal), `scrim status` and `scrim doctor` show it.
- `scrim install --apparmor` (root) writes `/etc/apparmor.d/scrim-<hash of the path>`, a profile in
  the form of Ubuntu's own exceptions (`flags=(unconfined)`, `userns,`) attached to the running
  binary's resolved path, and loads it with `apparmor_parser -r`. It is recorded in
  `/etc/scrim/apparmor.json`; `scrim uninstall --apparmor` unloads and removes it. A path that
  AppArmor cannot name literally is refused; a binary a non-root user can replace gets a note.
- `scrim install --system` writes and loads the same profile for `/usr/local/bin/scrim` when the
  kernel has the restriction (and AppArmor's userspace is installed); `scrim uninstall --system`
  removes it.
- The release builds no deb or rpm packages, so there is no package hook.

## Impact

- Affected specs: credential-injection (detection and fix), deployment (the profile install).
- Affected code: new `internal/apparmor`; `internal/fsview` (probe diagnosis, `Availability.Fix`,
  `Plan.FallbackFix`), `internal/run`, `internal/status`, `internal/install`, `internal/cli`.
- Tests: `internal/apparmor`, `internal/fsview`, `internal/install`, `internal/cli` and status
  goldens; `test/fsview/apparmor-vm-test.sh` (CI job `apparmor`) in an Ubuntu 24.04 VM, with the
  VM steps shared with the eBPF install test in `test/vm/vm.sh`.
- Docs: install.md (Ubuntu section), run.md, service.md, limitations.md, CLI reference.
- Behaviour users notice: on Ubuntu, `scrim run` and `scrim doctor` print the profile command
  instead of the sysctl; `scrim install --system` adds an AppArmor profile; new
  `scrim install --apparmor` and `scrim uninstall --apparmor`.
