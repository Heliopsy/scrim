# Tasks

## 1. Loader

- [x] 1.1 `internal/detectrules`: gitleaks and betterleaks TOML, per-rule skip and partial reasons, caps; verify: `go test ./internal/detectrules/`
- [x] 1.2 Settings `redaction.rules.import.enabled`, `.files` and `.disable`, snapshot fields, enforce lock; verify: `go test ./internal/daemon/ -run Import`

## 2. Data plane

- [x] 2.1 `scrim-redact` imported rule set: keywords, secret group, entropy, allowlists, size limits, built-in priority; verify: `cargo test -p scrim-redact --test imported`
- [x] 2.2 Snapshot compiles the set once, status reports loaded and skipped; verify: `cargo test -p scrim-dataplane imported_rules_apply`

## 3. Reporting and reload

- [x] 3.1 `scrim status` and `scrim doctor` counts and reasons; verify: `TestImportedRulesFinding`, `TestImportedRulesEnforced`
- [x] 3.2 Rule file edits push a new snapshot; verify: `TestRuleFileWatcher`, `TestImportedRulesEndToEnd`

## 4. End to end and docs

- [x] 4.1 Real data plane: flag on redacts synthetic values, flag off forwards them, unsupported and pathological rules reported; verify: `TestImportedRulesEndToEnd`
- [x] 4.2 Upstream gitleaks configuration load count (downloaded, skipped offline); verify: `TestUpstreamGitleaksConfigRealDataPlane`
- [x] 4.3 docs/configuration.md, docs/detection.md, `just config-docs`
