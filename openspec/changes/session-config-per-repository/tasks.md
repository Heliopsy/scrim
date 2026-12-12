## 1. Implementation

- [x] 1.1 Session config resolution and layered build in internal/config
- [x] 1.2 Mint and own-paths carry the session's config files
- [x] 1.3 Daemon profiles: stores, catalog, policy overlay, MCP servers, chain, own paths
- [x] 1.4 The daemon `scrim run` starts reads the user/global configuration only
- [x] 1.5 `scrim status` lists active profiles
- [x] 1.6 Unit tests, end-to-end test with two repositories on the real data plane
- [x] 1.7 docs/run.md, docs/configuration.md, docs/upgrading.md
- [x] 1.8 Known profiles outlive their sessions, persisted in state (schema 5), own paths and redaction for every session
- [x] 1.9 End-to-end test: B's files and values protected in A after B's session and after a restart
