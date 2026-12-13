## 1. Suite

- [x] 1.1 World: a home, XDG and runtime directories of its own, a user configuration, the fake provider, SQLite state, the daemon `scrim run` starts
- [x] 1.2 Fixture project: committed `.scrim.yaml` symbolic link to a tracked config with `all-keys:.env`, a sops store over a committed encrypted file, `.gitignore`, about 300 values, a bare remote and a colleague's commit
- [x] 1.3 Scenarios: git workflow, ssh and git over ssh with `approve --always` across a daemon restart, long conversation and PDF read with zero leaks and zero refusals, full-screen program and interactive Claude Code under a terminal, concurrent sessions, daemon restart, upgrade from the latest release
- [x] 1.4 Known bugs name their fixing branch; `ACCEPTANCE_KNOWN_BUGS=1` skips them

## 2. Runners

- [x] 2.1 `test/e2e/acceptance/run.sh` (`just acceptance`): builds, downloads the previous release and checks it against `checksums.txt`, runs in the sandbox
- [x] 2.2 `test/e2e/acceptance/apparmor-vm.sh` (`just acceptance-apparmor`): the git and ssh scenarios in the AppArmor VM with the restriction on
- [x] 2.3 Workflow `acceptance.yaml`, dispatched on the release pull request; release workflow job `acceptance` before `sign`

## 3. Docs

- [x] 3.1 `docs/run.md` "Tests", `AGENTS.md` release pipeline
