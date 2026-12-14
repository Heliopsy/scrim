# Tasks

## 1. Preset

- [x] 1.1 `--standalone=true` placed per command, `--server`, `--standalone=false` and `attach` refused; verify: `TestOpenCodeOwnServer`, `TestOpenCodeRefusesOutsideServer`
- [x] 1.2 OpenCode's service ports from the default, its registration and its service configuration; verify: `TestOpenCodeServicePortsHidden`

## 2. Network

- [x] 2.1 Hidden host ports left out of the scrim network's redirect and its host port watch; verify: `TestWithoutPorts`, e2e `TestOpenCodeOutsideService/scrim`
- [x] 2.2 Warning on an open network when the service listens; verify: e2e `TestOpenCodeOutsideService/open`

## 3. Docs

- [x] 3.1 docs/run.md: OpenCode 2's background service, Cline's hub
