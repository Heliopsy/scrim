## Why

Every release-blocking bug of the 3.0 week passed the test suites: they ran `scrim proxy` with
memory state, agents in `-p` mode without a terminal, fixture repositories that track nothing
sensitive, ssh with `-F /dev/null`, fresh installs, AppArmor's user namespace restriction off,
and a handful of short synthetic values. The leak matrix scores a withheld request as contained,
so a release that refuses every request of a real conversation passes it: availability was never
tested.

## What Changes

- A real-use acceptance suite, `test/e2e/acceptance` (`just acceptance`), runs scrim the way its
  owner uses it: the daemon `scrim run` starts, on SQLite state; a user configuration plus a
  project `.scrim.yaml` committed as a symbolic link to a tracked file, treating every `.env` key
  as a secret, with a sops store over a committed encrypted file; about 300 values of real shapes;
  git and ssh with the system configuration; a long real Claude Code conversation; a full-screen
  agent and an interactive Claude Code under a terminal; concurrent sessions; a daemon restart;
  an upgrade from the latest published release.
- A withheld or refused provider request fails a scenario, like a leak does.
- Workflow `acceptance.yaml` runs it on pull requests that touch the code and on the release pull
  request (release-please dispatches it), and nightly; its AppArmor VM run (the git and ssh
  scenarios with the restriction on) runs nightly and on the release pull request. The release
  workflow runs it against the release binaries before signing.
- A scenario that fails because of a known open bug names the branch that fixes it; it still
  fails unless `ACCEPTANCE_KNOWN_BUGS=1` is set.
- `test/e2e/sandbox.sh` takes `SCRIM_SANDBOX_ADDRS`, addresses added to the namespace's loopback;
  `test/fsview/apparmor-vm-test.sh` takes `SCRIM_VM_GUEST` and `SCRIM_VM_CONTAINERFILE`.

## Impact

- Tests and CI only; no product behaviour changes.
- `test/e2e/acceptance`, `test/e2e/sandbox.sh`, `test/fsview/apparmor-vm-test.sh`, `justfile`,
  `.github/workflows/acceptance.yaml`, `release.yaml`, `release-please.yaml`, `docs/run.md`,
  `AGENTS.md`.
