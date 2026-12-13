# Tasks

## 1. Expansion

- [x] 1.1 `config.ExpandPath`: `~`, `~/`, `${NAME}`, XDG defaults, errors for unset, empty, `${env:NAME}` and relative results; verify: `TestExpandPath`
- [x] 1.2 `Spec.Path`, `Spec.PathPrefix`, `CollectionSpec.PathFields`, `CollectionSpec.PathPrefixes`; `KeyMaterial` implies `Path`; registration rejects a path on other kinds and a field that is both secret and path; verify: `TestPathRegistrationRules`
- [x] 1.3 `Build` expands file, environment and flag values of path settings before parsing, collection path fields after the environment applies, and the path of `file:` references in secret settings and secret fields; `ResolveRef` expands `file:` paths; verify: `TestBuildExpandsPathSettings`, `TestBuildExpandsPathsFromEnvAndFlags`, `TestBuildPathExpansionErrorsNameTheSetting`, `TestBuildExpandsCollectionPathFields`, `TestBuildExpandsOnlyTheFilePathOfSecretReferences`, each watched failing with the expansion removed from `Build`
- [x] 1.4 A reload expands with the environment the Manager started with; verify: `TestPathExpansionUsesTheEnvironmentTheManagerStartedWith`

## 2. Settings and status

- [x] 2.1 Mark the path settings and collection fields (sockets, CA and certificate files, key and state directories, `catalog.files`, `ssh-agent.known-hosts`, `admin.url` and `databases.<name>.listen` in `unix:` form, store `root` and `tls.ca-file`, plugin `command`, exec `path`, `interpreter` and `read-only-dirs`, MCP server `command`; verify: `internal/mcpbroker` `TestServerCommandAndFileRefsExpandPaths`, watched failing without the path field)
- [x] 2.2 `scrim status` lists expanded paths under Configuration; verify: `internal/status` golden `status-healthy`

## 3. Docs

- [x] 3.1 docs/configuration.md "Paths and variables", `just config-docs`; docs/stores/sops.md and docs/stores/local.md

## 4. Own files

- [x] 4.1 `Config.OwnPaths` lists the target of every `file:` reference in any setting value or collection instance field, expanded; verify: `TestOwnPathsFileReferencesAnywhere`, and `internal/run` `TestFSViewHidesMCPServerFileSecrets` (namespace view cannot read an `mcp.servers` env secret file), both watched failing without the walk
