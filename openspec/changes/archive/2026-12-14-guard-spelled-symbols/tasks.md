# Tasks

## 1. Guard

- [x] 1.1 `spelled-out`: count spelled words against single letters and digits, symbols neutral; verify: `spelled_values_heavy_in_symbols` and `spelled_leak_suite_passwords` in `scrim-redact/tests/transforms.rs`, both watched failing before the change (248 of 4,000 passwords missed)
- [x] 1.2 Keep single-letter runs with the separated view; verify: `spelled_needs_mostly_words`, `transforms_stay_quiet_on_ordinary_text`
- [x] 1.3 docs/leak-assurance.md: the run rule in "What the guard decodes"

## 2. Leak suite

- [x] 2.1 Run the `*/tool-result/nato-spelling` rows of every API through the real data plane with 1,000 password seeds: zero gated leaks
