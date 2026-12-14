## Why

OpenCode 2 (`@opencode/cli`, 2.0.0 and later) runs its sessions in a server, and by default every
command attaches to one background service per user (`opencode serve --service`), found through a
registration file in `$XDG_STATE_HOME/opencode/service.json` and listening on the host's loopback,
port 49374 (`0xc0de`) unless configured. That service loads OpenCode's configuration and sends the
model requests with its own environment. When it was started outside the session (by an earlier
`opencode` run outside scrim, or the desktop app), `scrim run -- opencode` sets
`OPENCODE_CONFIG_CONTENT` in a client whose configuration nobody reads: the prompts, tool results and
the project's secrets go to the provider directly, around scrim. With an open network (macOS, hosts
without user namespaces) this happens silently; with the scrim network it takes one "Always" on
`connection://localhost:49374`. The preset was tested with OpenCode 1.19.6 only, which runs its server
in process.

## What Changes

- The opencode preset adds `--standalone=true` (a server for the command alone, a child of OpenCode
  in the session), after the command name for `run`, `mini`, `api`, `stats`, `models`, `auth <cmd>`
  and `session <cmd>` (OpenCode 2.0 and 2.1 take it there only) and first for the default command.
  OpenCode 1 ignores it; the `=true` form keeps it from taking the next argument.
- The preset refuses `--server`, `--standalone=false` and `opencode attach`, which name a server
  outside the session.
- With the scrim network, the ports OpenCode's service may listen on (49374, the port its
  registration file names, the port its service configuration sets) are kept out of the host ports
  the session reaches, so no grant lets the session, or an `opencode` the agent starts itself,
  attach to it.
- With an open network, `scrim run` warns when something listens on one of those ports.
- Cline's CLI has the same pattern (a shared hub on 127.0.0.1:25463); scrim has no Cline preset, and
  docs/run.md says how to keep it in process.

## Impact

- `internal/run/opencode.go`, `internal/run/network.go`, `internal/run/egress_linux.go`,
  `internal/run/env.go`; docs/run.md.
- Tests: `TestOpenCodeOwnServer`, `TestOpenCodeRefusesOutsideServer`,
  `TestOpenCodeServicePortsHidden`, `TestWithoutPorts`; e2e `TestOpenCodeOutsideService` (OpenCode 2
  with its service running outside the session, open and scrim networks).
