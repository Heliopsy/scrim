## Why

Two property tests failed in CI on scrim 3.2.0 with inputs the redactor got wrong.

- A multi-word value matched whole in another ASCII case (`MARLOWE MARLOWE marlowe` for
  `Marlowe Marlowe Marlowe`) ran into the start of another value's own form (the email
  `marlowe.marlowe.0000@corp.example`). Leftmost matching gave the bytes the two share to the
  name, and the rest of the email went out for the guard to repair. The same happened when the
  name was found by the guard around a nested value (`Marlowe Marlowe` inside it) and replaced
  whole as the enclosing value. Only a run of the name yielded to the email before.
- Around a value nested inside a longer one, the redactor asks the guard what it reads and
  replaces the longer value whole where the guard finds it. The guard also reads rot13, so for
  `ИВАН` inside `aИВАН` it found `nИВАН` in `\nИВАН`, taking the `n` of the JSON escape. The
  replacement left the backslash before the placeholder and the body was no longer valid JSON.

## What Changes

- A known value's own form takes precedence over a whole multi-word value in any case, over a
  value below the minimum length, and over the enclosing replacement of either, that starts
  before it and ends inside it, as it already did over a run. The bytes before the own form are
  matched again. Another occurrence of the same value does not take precedence.
- Raising the property tests' case counts found the short-value case (`42 42` before
  `42.marlowe.0000@corp.example`), also on 3.2.0.
- A replacement of an enclosing value takes in whole any JSON escape or UTF-8 character it starts
  or ends inside.

## Impact

- `dataplane/crates/scrim-redact` (`redactor.rs`). No setting or API change.
