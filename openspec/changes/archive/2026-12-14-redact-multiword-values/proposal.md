## Why

A `scrim run claude` session was refused with `422 scrim: redaction failed, the request still
contained a secret value: too many places needed repair (68, limit 64)`, naming four values of a
project `.env`: one person's name spelled `FIRSTNAME LASTNAME`, `Firstname Lastname` and the same
two with a comma after the first word. The conversation held text extracted from receipt PDFs, the
name in padded table columns and as `Firstname, ...`.

The redactor matched each value whole, in any case and in its encodings. The guard also finds any
run of at least half a value (at least the minimum length, "Guard fragments"). For a 13-byte name
that is 8 bytes: the first name and the space after it, which every padded column and every
`Firstname Otherword` holds, and `Firstname,` for the comma spellings. None of those reached the
redactor, so each was a guard repair, and a conversation repeating the name passed the limit.

The limit itself is `Config::guard_max_repairs` in the redaction core, named
`redaction.guard.max_repairs` in its documentation, but the control plane had no such setting.

## What Changes

- The redactor compiles, for every value of several words (printable, a space inside, at most 64
  bytes, at least the minimum length), its runs of the guard's fragment length: from every
  character boundary, the shortest run of at least half the value (at least the minimum length,
  at most 24 bytes) short of the whole value, raw and in each single-level JSON style, matched in
  any ASCII case. They are added after every value's own forms, so a value's own bytes win where
  a run of another value has them too. Matched leftmost and without overlap they leave no run of
  that length behind, so the guard's fragment rule finds nothing the redactor left. A run is
  replaced by the value's placeholder, as the guard's repair did, and reported as the new
  `fragment` variant.
- The fragment length is one function, `fragment_min`, read by the guard's fragment index and the
  redactor. Only the number is shared; the guard's matching is unchanged.
- New setting `redaction.guard.max-repairs` (int, default 64, 1 to 4096, hot): the guard's repair
  limit, sent to the data plane as `RedactionSettings.guard_max_repairs` (field 14, zero keeps the
  default; compatible, no protocol bump).
- docs/troubleshooting.md: the setting, that raising it is not a fix for what the redactor
  misses, and what the guard still finds on its own.

Not changed: single-word values, values with control characters (PEM blocks), and values longer
than 64 bytes get no runs compiled, as before. Pieces shorter than half a value that together
cover it from several places of one request (`split-fragments`), reversed and look-alike forms,
and values written with every character escaped stay the guard's.

## Impact

- `dataplane/crates/scrim-redact`: `variants.rs` (`worded`, `fragment_forms`,
  `Variant::Fragment`), `redactor.rs` (build), `guard_tx.rs` (`fragment_min`), tests
  `tests/multiword.rs`.
- `proto/scrim/dataplane/v1/dataplane.proto` and the generated Go and Rust code.
- `dataplane/crates/scrim-dataplane/src/snapshot.rs`: the setting reaches `rc::Config`.
- `internal/daemon/guardtransforms.go`: the setting; generated `docs/configuration.md` and
  `schema/config-v1.json`.
- Performance: a value set without multi-word values compiles the same patterns as before, so the
  benchmark workload (generated tokens, none with a space) is unchanged. A multi-word value of `n`
  bytes adds about `n / 2` patterns (at most 41).
