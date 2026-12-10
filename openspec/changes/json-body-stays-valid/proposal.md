## Why

Sessions with Cyrillic text kept failing with `400 The request body is not valid JSON: invalid
unicode code point` after 2.3.0. Claude Code sends text outside ASCII as raw UTF-8, not as
`\uXXXX` escapes, so the 2.3.0 fix did not cover them. Two more ways to break a body were found by
a property test over JSON bodies:

- The guard's fragment rule counts a run of at least half a value's bytes. The run was extended
  byte by byte, so it could end on the lead byte of a character. For a value `иван€`, the run
  `иван` plus the first byte of `€` also matched `иван` followed by the `⟦` of a placeholder (both
  start with `0xE2`), and the repair cut the `⟦` in two: invalid UTF-8.
- A match or a repair could start inside a two-byte escape (`\\`, `\n`), leaving its backslash
  in front of the placeholder: invalid JSON.

## What Changes

- Guard fragments are trimmed to whole UTF-8 characters before they are counted.
- The guard's repairs take whole escapes and whole UTF-8 characters.
- The redactor widens a match that starts or ends inside a two-byte escape to the whole escape; a
  match inside the digits of `\uXXXX` is still skipped.
- A property test redacts random JSON bodies (raw UTF-8 and `\u` escaped) and requires valid
  UTF-8 and valid JSON out.

## Impact

- Code: `dataplane/crates/scrim-redact` (redactor, variants, guard, guard fragments).
- Specs: redaction.
- A value is still replaced wherever it was before; a replacement can grow by a backslash or by
  the rest of a character it cut.
- Not covered: a value that itself holds a `"` can still match across a string's delimiter.
