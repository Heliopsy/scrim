## Why

A `scrim run claude` session had every request refused with `422 scrim: redaction failed, the
request still contained a secret value` (audit reason `guard_refused`, `TooManyInterventions`). A
project `.env` registered `POSTGRES_PASSWORD=postgres`. The redactor matched only the exact bytes
of each value's forms, so `Postgres`, `POSTGRES` (in `POSTGRES_PASSWORD`) and `PostgreSQL` were
left to the guard, which reads values in any ASCII case and repairs them, but withholds the request
past `redaction.guard.max_repairs` (64). A Claude Code request carries the whole conversation, so
more than 64 case variants of a common word is normal, and the session could not continue.

Values shorter than the floor (4 bytes) were rejected at build and listed as unprotected, so a
short password under a secret key reached the provider as it was.

## What Changes

- The redactor matches every value in any ASCII case, in every form but base64 (raw, JSON-escaped,
  nested JSON, hex, percent-encoded): wherever the exact value would be replaced, a case variant
  is replaced too, inside longer words as before (`PostgreSQL` becomes the placeholder and `QL`).
  Base64 keeps exact matching: another case is other bytes. The guard is unchanged and stays
  independent; its repair limit now only meets forms the redactor does not compile.
- Values shorter than `redaction.short_floor` (default 4 bytes) are no longer rejected. They are
  matched as whole words, in any ASCII case, raw, JSON-escaped and percent-encoded: a form whose
  edge is a letter or digit needs a byte that is not one (or the start or end of the input, or the
  end of a JSON or percent escape) next to it. `abc` is replaced where it stands alone, not inside
  `fabric`. Values of 4 to 7 bytes keep substring matching: whole-word matching there would leave
  occurrences inside words to the guard, which matches substrings, and bring back the refusals.
  The guard does not look for whole-word values.
- Only empty values are rejected and listed as unprotected.
- Engines: the Aho-Corasick engine (Teddy has no case-insensitive mode) holds lowercased patterns
  and searches a lowercased copy of the input, checking matches of forms that keep their case; the
  hash-window engine keys its filters and prefix table on bytes with bit 5 cleared and compares
  candidates in ASCII case, at no cost per input byte.

## Impact

- `dataplane/crates/scrim-redact`: `matcher.rs` (pattern set with forms, both engines),
  `redactor.rs` (build, lowercased input, whole-word gaps), new `words.rs`, `variants.rs`, tests.
- `dataplane/crates/scrim-dataplane`: `unprotected_refs` now lists empty values only.
- Proto comment of `RedactionStatus.unprotected_refs` (no field change, no protocol bump).
- Docs: crate README, `docs/limitations.md`.
- Performance: the Aho-Corasick engine (sets of up to 256 patterns) lowercases each body once and
  zeroes the copy afterwards; the hash-window engine's per-byte work is unchanged. Numbers in the
  pull request.
- Restoring a placeholder that replaced a case variant gives the value as stored (`postgres`
  for `POSTGRES`), as the guard's repairs already did.
