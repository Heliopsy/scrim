# Tasks

## 1. Listing files

- [x] 1.1 `server.json` (schema 2025-12-11, `websiteUrl`, no package) and `glama.json`; verify: `check-jsonschema` against both published schemas, `mcp-publisher validate`
- [x] 1.2 release-please moves `server.json`'s version; verify: `extra-files` entry with `$.version`
- [x] 1.3 CI job `mcp-metadata`; verify: its steps pass on the tree, fail with a lower-case owner

## 2. Release

- [x] 2.1 `mcp-publisher` pinned with its sha256 in `scripts/release/release.env`, installed by `tools.sh`; verify: `scripts/release/tools.sh DIR mcp-publisher`
- [x] 2.2 Release job `mcp-registry` after `verify`, OIDC, skips pre-releases and listed versions; verify: the check step against the live Registry (an unlisted version, a listed one, a pre-release), actionlint
- [ ] 2.3 First listing at the next release; verify: the Registry answers the version

## 3. Docs

- [x] 3.1 docs/agent-tools.md "MCP directories", including the Glama image
- [x] 3.2 docs/gateways.md, linked from README.md and docs/README.md
