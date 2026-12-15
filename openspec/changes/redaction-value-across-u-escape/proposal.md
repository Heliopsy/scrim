## Why

The release fuzzing of scrim 3.2.1 (`variants` target) found a value left in the redacted output.
The value was made of hex digits and came right after `\u`, so its first four bytes were the
digits of a JSON escape (`c9d0e1f2` in `\uc9d0e1f2`). Since 2.3.0 the redactor and the guard
take any occurrence that starts or ends inside those digits for no text and skip it, so the value
went out unchanged with the guard on. The bytes are on the wire, and the escape is U+C9D0, the
value's first four digits, so a reader of the decoded string has the value too. The same happens
to the value's hex form.

## What Changes

- An occurrence that lies within one escape's digits is still no occurrence (`0441` in
  `\u0441`). One that starts or ends inside the digits and runs past the escape is replaced
  together with the whole escape, by the redactor and by the guard.
- A replacement that takes in one half of a surrogate pair takes the other half too, so no lone
  surrogate is left beside a placeholder.
- Found while running the property tests at 20000 cases, also on 3.2.1: a run of a multi-word
  value no longer yields to a short value that is not a whole word where it stands (`42 42` in
  `42 42n/a`), which the redactor does not replace; the run was left for the guard.

## Impact

- `dataplane/crates/scrim-redact` (`variants.rs`, `redactor.rs`, `guard.rs`, `guard_oracle.rs`). No setting or
  API change.
- Affected: 2.3.0 to 3.2.1.
