# Tasks

## 1. Configuration and broker

- [x] 1.1 `internal/mcpbroker`: `mcp.servers` collection, values and secret references, tool lists; store references as redact targets; verify: `TestServersFromConfig`, `TestServersConfigRefused`, `TestToolPolicy`
- [x] 1.2 Start outside the session as scrim's user or `exec.user` (never root), clean environment, display and network variables, values registered for redaction before start, one process per session and server, stopped on disconnect, session end, replacement and exit; verify: `TestBrokerRunsTheConfiguredServerOutsideWithRedaction`, `TestBrokerStartsConfiguredServersOnly`, `TestBrokerSessionEndStopsTheServer`, `TestBrokerNewBridgeReplacesTheOld`, `TestBrokerScrimNetwork`, `TestBrokerSessionInfo`, `TestBrokerStoreSecretDecided`
- [x] 1.3 Relay: redaction of every server message, the broker's own check, binary parts, withheld responses, tool lists, policy decisions and approvals, batches refused; verify: `TestRelay*`, `TestBrokerPolicyRules`, watched failing with redaction and the tool lists removed
- [x] 1.4 `/proc` environ: readable from the server's user namespace by the same user, not from the session's user namespace or by another user; verify: `TestSameUserServerEnviron`, `TestSeparateUserServer` (`test/exec/separate-user.sh`)

## 2. API, CLI and scrim run

- [x] 2.1 `PUT /v1/sessions/self/mcp`, `POST /v1/mcp/servers/{name}/connect` with the upgrade, client; verify: `internal/localapi` `TestMCPRoutes`
- [x] 2.2 `scrim mcp bridge <name>`; daemon wiring with the data plane redactor and the session-end hooks
- [x] 2.3 `scrim run` registers bridges in the Claude Code, Codex, OpenCode and Gemini CLI presets, prints what it registered, the `.mcp.json` replacement and the same-user warning; verify: `TestBrokeredMCPRegistration`, `TestBrokeredMCPGemini`, `TestProjectMCPNames`
- [x] 2.4 End to end with Claude Code: the fake server needing a token works through the bridge, the model sees the placeholder, the server runs in scrim's mount namespace, an unconfigured server is refused; verify: `test/e2e/session` `TestClaudeCodeBrokeredMCP` (also in the proxy-only network), watched failing without the registration

## 3. Docs

- [x] 3.1 docs/agent-tools.md "Brokered MCP servers", docs/run.md, docs/limitations.md, generated configuration and CLI references
