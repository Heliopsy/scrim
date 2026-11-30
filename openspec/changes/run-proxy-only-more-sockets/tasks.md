# Tasks

## 1. Masks

- [x] 1.1 Extend `launcherSockets` with container engines, multiplexers, editor servers, gvfs, the accessibility bus, ssh and gpg agents and ssh `ControlMaster` sockets; verify: `TestLauncherSocketsList`
- [x] 1.2 Masks from environment variables (D-Bus addresses, `DOCKER_HOST`, `CONTAINER_HOST`, `SSH_AUTH_SOCK` and others); verify: `TestDBusPaths`, `TestLauncherSocketsList`
- [x] 1.3 Leave scrim's own paths unmasked; verify: `TestLauncherSocketsKeep`
- [x] 1.4 Sockets unreachable in the session and reachable with `open`; verify: `TestRunNetworkMasksResolversAndDisplays`, watched failing with the new entries removed
- [x] 1.5 Log the masked paths at debug level

## 2. Docs

- [x] 2.1 run.md (Agent network, Tests), interception.md, limitations.md
