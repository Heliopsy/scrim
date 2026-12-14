## Why

scrim's fallback detectors are compiled into the data plane (`detect.rs`, about 66 rules). Teams
that already keep a gitleaks configuration, their own `.gitleaks.toml` rules or the betterleaks
catalog, cannot reuse those rules for the request bodies scrim redacts: a token format scrim does
not know reaches the provider unless a store holds the value. gitleaks and betterleaks both publish
their rules as TOML that is close to what the data plane runs, so scrim can load the user's own
files at run time without vendoring any of them.

## What Changes

- New settings `redaction.rules.import.enabled` (off by default) and `redaction.rules.import.files`
  (paths of gitleaks-format TOML files, betterleaks files accepted), and
  `redaction.rules.import.disable` (rule ids to leave out). Off leaves redaction byte for byte as
  before. They can be locked with `enforce:` like every other setting.
- The control plane reads and checks the files on every snapshot build: `id`, `regex`,
  `secretGroup` (betterleaks `valueGroup`), `entropy`, `keywords`, rule and global allowlists
  (`regexes` with `regexTarget` secret, match or line, `stopwords`, `condition`), and the
  betterleaks `filter` disjuncts that have a request-body meaning (`entropy(...)`, `matchesAny`
  and `containsAny` over the secret, match or line). Path-scoped rules, path-only rules,
  `skipReport` rules and regular expressions the data plane's engine cannot run (lookaround,
  backreferences, `\Q`, `\C`, octal escapes) are skipped with a reason per rule; rules whose extra
  filters cannot be expressed load as partial, with what was dropped. Pattern length, compiled
  program size (10000 instructions), rule count and file size are capped, so a pathological
  expression is rejected at load and never compiled.
- The snapshot carries the checked rules (`RedactionSettings.imported_rules`,
  `imported_allowlists`). The data plane compiles them once per snapshot with size limits into
  one shared set every redaction core of the snapshot uses (LLM proxy, tool proxy, `Redact`,
  redaction scopes). A rule the data plane still cannot compile is skipped and logged, never
  rejecting the snapshot. Imported rules run after the built-in detectors, over the text the
  built-ins left, so built-ins keep priority. A match is replaced by a placeholder with the slug
  `det-<rule id>`, like a built-in detector's.
- `scrim status` (`fallback detectors` protection and data plane info) and `scrim doctor`
  (`redaction: imported rules`) report how many rules were imported, skipped and partial, and why.
- Rule files are read again on every snapshot push; the daemon watches them, so an edit applies
  without a restart, as a config change does.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `redaction`: imported detection rules.

## Impact

- `internal/detectrules` (new): parser and checks. `internal/daemon/detectors.go`: settings,
  snapshot, status and doctor. `proto/scrim/dataplane/v1/dataplane.proto`: new fields (compatible).
- `dataplane/crates/scrim-redact/src/imported.rs` (new) and `detect.rs`: the compiled set and its
  scan. `scrim-dataplane/src/snapshot.rs`: compile once, report in `RedactionStatus`.
- New Go dependency `github.com/BurntSushi/toml` (MIT).
- No third-party rule file is vendored. Tests that use the upstream gitleaks configuration
  download it at run time and skip when offline.
