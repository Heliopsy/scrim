# Tasks

## 1. Profile

- [x] 1.1 `internal/fsview/seatbelt.go`: glob to anchored, case-insensitive regex (`*`, `?`, classes, `**`), refusal of what cannot be translated exactly; verify: `TestGlobRegex` (against the namespace view's matcher, both cases, data volume prefix), `TestGlobRegexRefuses`, watched failing without case folding and with `/` allowed in a negated class
- [x] 1.2 Profile generation: patterns in order with `!` as allow, contents of hidden directories after them, entries, profile paths, own files and admin paths last, resolved paths, `file-write-unlink` on parents, `network-outbound` on sockets; verify: `TestSeatbeltProfile` (evaluates the profile last-match-wins), watched failing without the contents rules and without the parent rules
- [x] 1.3 `run.fs-view: seatbelt`, `auto` on macOS, probe through `sandbox-exec`, replacements hidden; verify: `TestResolve`, `TestBuildSeatbelt`

## 2. scrim run

- [x] 2.1 `internal/run/seatbelt.go`: generate, check and write the profile, start the agent under `sandbox-exec`, protections line, loud warning on the macOS fallback; admin socket and daemon info paths from `internal/cli`; verify: `TestSeatbeltPrintEnv`, `TestFSViewSeatbeltUnavailable` (macOS)
- [x] 2.2 macOS CI: `TestFSViewSeatbelt` runs an agent under the profile: absolute path, `cat`, grandchild, upper case, data volume, `**`, `!`, own file under `/var`, admin socket, daemon info, rename, link, clone, symbolic link, `/.vol`, agent API; logs nesting

## 3. Report

- [x] 3.1 `scrim run --print-env`, `scrim status`, `scrim doctor` name the Seatbelt view; verify: `TestStatusRunFSViewOnThisHost` (macOS)

## 4. Docs

- [x] 4.1 docs/run.md ("Seatbelt view (macOS)", view table), docs/limitations.md, docs/install.md, generated configuration and CLI reference
