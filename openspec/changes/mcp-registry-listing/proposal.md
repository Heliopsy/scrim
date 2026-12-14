## Why

`scrim mcp` is not listed in any MCP directory, so agents and people who search the official MCP
Registry, or the directories that read it, do not find it. The Registry is self-service from a
release workflow with GitHub OIDC; Glama needs a `glama.json` to let an organisation's repository
be claimed. Users who run an LLM gateway or a context proxy have no page that says how scrim fits
next to it, and where a gateway's defaults would let secrets through.

## What Changes

- New: `server.json` at the repository root, the official MCP Registry entry
  `io.github.Heliopsy/scrim`, with a `websiteUrl` and no package. No package type gives a server that
  works on its own: an OCI image cannot authenticate to the host daemon, and an MCPB bundle would
  carry a second scrim binary that still needs the daemon.
- New: release job `mcp-registry`, after the published release verifies. It sets the version from
  the tag, validates, logs in with the workflow's GitHub OIDC token and publishes. A pre-release, or
  a version the Registry already has, is skipped with a notice.
- New: CI job `mcp-metadata` checks `server.json` and `glama.json` against their published schemas,
  the Registry name against the repository owner and the version against release-please's.
- New: `glama.json` naming the listing's maintainer.
- Docs: "MCP directories" in docs/agent-tools.md; docs/gateways.md for Headroom chained behind
  scrim, calling `/v1/redact` from a gateway, and the fail-closed settings of Portkey, ContextForge
  and LiteLLM.

No change to scrim's binaries, image, settings or API.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `deployment`: releases are listed in the official MCP Registry.
