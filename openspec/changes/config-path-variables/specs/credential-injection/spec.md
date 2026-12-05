## ADDED Requirements

### Requirement: Every file reference in the configuration is one of scrim's own files

The files scrim reports as its own, and `scrim run` hides from sessions, SHALL include the target of
every `file:` reference anywhere in the configuration: secret settings and secret fields, entries of
map and list settings, and any field of a collection instance, nested values included (an MCP
server's `env` or `args` item `{secret: file:...}`). The path SHALL be expanded as when scrim
resolves the reference.

#### Scenario: MCP server secret file

- **WHEN** `mcp.servers.local.env.TOKEN` is `{secret: "file:${HOME}/.config/mcp/token"}` and a
  session runs under the namespace view
- **THEN** the session cannot read that file, and the daemon still can

#### Scenario: Per-agent store credential file

- **WHEN** `identity.store-credentials` maps `bao/agent-a` to `file:/srv/creds/a`
- **THEN** `/srv/creds/a` is listed among scrim's own files
