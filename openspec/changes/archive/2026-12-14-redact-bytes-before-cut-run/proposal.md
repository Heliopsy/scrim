## Why

The property test `guard_finds_nothing_the_redactor_left` failed in CI: the guard repaired a place
the redactor had left. With the values `Street, Smithers, Smithers` and `Smithers Marlowe`, the
text `Smithers, SMITHERS MARLOWE` holds a run of the first value from byte 0 that the second
value's own form starts inside. The redactor matches the own form whole and cuts the run where it
starts ("Own forms before runs"), and left the bytes before it, `Smithers, `, in the gap on the
assumption that they are shorter than any run. They are, for the first value. They are also a
whole run of `Smithers Marlowe`, so the guard found them as a fragment of it and repaired them.

The guard is right: `Smithers, ` is half of `Smithers Marlowe`, its first word and a separator,
which the redactor itself replaces anywhere else ("Runs of multi-word values are redacted"). Every
such place counts toward the guard's repair limit, the failure class behind `too many places
needed repair (68, limit 64)`.

## What Changes

- When a run is cut where another value's own form starts, the redactor searches the bytes the
  cut run left before the own form again, and replaces any value or run of a value lying whole in
  them, before it replaces the own form. Nested cuts inside those bytes work the same way.
- The guard and its oracle are unchanged.

## Impact

- Code: `dataplane/crates/scrim-redact/src/redactor.rs`.
- Specs: redaction.
- Tests: `bytes_before_a_cut_run_are_matched_again` in `tests/multiword.rs`, both engines, in one
  pass and in parallel.
