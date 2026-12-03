## Why

Under `scrim run` an agent's MCP servers start inside the session. A server that needs a secret
(tix reads `TIX_TOKEN`, started through a helper that decrypts it with sops and an age key), a
display (camoufox, a stealth Firefox) or its own network cannot work there: the namespace view hides
the sops stores, age keys and `~/.ssh/id_*`, `HTTPS_PROXY` sends Firefox through scrim's MITM (a lost
TLS fingerprint and certificate errors), and `run.network: proxy-only` takes the display away. The
server dies and the agent shows `CONNECTION_CLOSED`. scrim already injects secrets into HTTP traffic
and runs allowed commands outside the session (the exec broker), but it does neither for MCP
servers, and MCP servers are how agents use most tools.

## What Changes

- New collection `mcp.servers.<name>`: `command`, `args`, `env` (each value a string or
  `{secret: <reference>}`: store, `env:`, `file:` or `cred:`), `network` (`scrim`, the default, or
  `direct`), `display`, `as` (`scrim`, the default, or `exec-user`), `allow-tools`, `deny-tools`,
  `ask-tools`. The name `scrim` is reserved. Store references are redact targets of their stores.
- New: the daemon starts a configured server outside the session when the session's bridge connects,
  as scrim's own user or `exec.user`, with an environment built from nothing, its secret values in
  the redaction set first. One process per session and server, killed when the bridge disconnects,
  the session ends, a new bridge replaces it, or scrim exits. Each store secret is decided as
  `op == "exec"` (`tool.name` `mcp:<name>`), allowed by the server's configuration unless a rule
  denies or asks; each start is audited as `mcp.server`.
- New: `scrim mcp bridge <name>`, a stdio relay to the server over the local agent API socket
  (`POST /v1/mcp/servers/{name}/connect`, upgraded to the JSON-RPC stream), authenticated by the
  session token. It names a configured server and nothing else.
- New: every message from the server goes through the data plane's redactor and the exec broker's
  own check for the values the server was started with; binary content (image and audio data,
  resource blobs) is checked decoded and withheld when it holds one of them. A message that cannot
  be redacted is withheld (a response becomes a JSON-RPC error). Tool calls go through the server's
  tool lists and the policy engine (`op == "mcp.tool"`, `tool.name` `<server>/<tool>`); `ask-tools`
  always wait for an approval. Hidden tools are taken out of `tools/list`. Batches are refused.
- New: `PUT /v1/sessions/self/mcp` lists the servers for the caller; `scrim run` passes its display
  variables once, for servers with `display: true`.
- Changed: `scrim run` registers `scrim mcp bridge <name>` for each server next to `scrim mcp`,
  through each preset's own mechanism (Claude Code `--mcp-config`, Codex `-c mcp_servers.<name>`,
  OpenCode `OPENCODE_CONFIG_CONTENT`, Gemini CLI's session settings), says what it registered and that it replaces a project
  `.mcp.json` entry of the same name, and warns when a server runs as the agent's own user while the
  session shares its user namespace.
- Changed: `test/exec/separate-user.sh` also runs the MCP broker's separate-user test.

## Impact

- Specs: agent-tools (new requirements for brokered MCP servers, the bridge, its redaction and tool
  policy), interception (new requirement: agent presets register brokered servers).
- Code: new `internal/mcpbroker`, `internal/testing/fakemcp`; `internal/execbroker` (shared pieces
  exported), `internal/localapi` (routes and client), `internal/agentapi`, `internal/daemon` (wiring,
  value source), `internal/cli` (`scrim mcp bridge`), `internal/run` (registration, notices).
- Users: nothing changes until `mcp.servers` is configured. Docs: agent-tools.md, run.md,
  limitations.md, the generated configuration and CLI references.
