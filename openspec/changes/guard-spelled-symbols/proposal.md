## Why

The leak suite's `nato-spelling` row leaked intermittently in CI
(`openai-responses/tool-result/nato-spelling`, `json>spelled>skeleton`). The suite draws a fresh
password seed per run from letters, digits and 22 symbols, and spells it with NATO and digit words
and six symbol words, writing the other symbols as they are. The guard keeps a spelled-out run only
when at least half its units are NATO or rare digit words; a password with many symbols and the
digits `1`, `2` or `4` falls below that and the whole run is dropped. Sweeping generated passwords
through the guard, about 0.4% of the suite's passwords passed, and about a quarter of passwords
drawn mostly from symbols.

## What Changes

- The `spelled-out` transform keeps a run when its spelled words (any NATO, digit or symbol word)
  are at least as many as its single letters and digits. A symbol written as it is counts for
  neither side. A run of single letters with a word or two among them still stays with the
  separated view.
- Regression tests: the concrete passwords that leaked, and a sweep over 4,000 passwords of the
  leak suite's alphabet, checked with a reading of the forwarded body as the leak checker reads it.

## Impact

- `dataplane/crates/scrim-redact/src/guard_extra.rs` (the run rule), tests in
  `dataplane/crates/scrim-redact/tests/transforms.rs`.
- No configuration, API or latency change: the decoder does the same work per run.
