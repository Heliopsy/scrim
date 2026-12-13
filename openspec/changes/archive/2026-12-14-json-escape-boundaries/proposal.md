## Why

A request with text outside ASCII sends it as JSON `\uXXXX` escapes (`с` for the Cyrillic
letter `с`). A short secret made of hex digits, such as a PIN `0441` in a project's `.env`, matched
the four digits inside such an escape. The redactor and the guard's repair both replaced them,
leaving `\u⟦scrim:...⟧`, which is not valid JSON: the provider answered `400 The request body is
not valid JSON: invalid unicode code point` on every request of the session, because each one
resends the conversation.

## What Changes

- The redactor does not replace a match that starts or ends inside the hex digits of a `\uXXXX`
  escape, for values matched by substring and for short values matched as whole words.
- The guard does not count an occurrence that starts or ends inside those digits (its own check,
  not shared with the redactor), and its reference implementation does the same.
- docs/limitations.md states the case.

## Impact

- Code: `dataplane/crates/scrim-redact` (redactor, words, guard, guard oracle).
- Specs: redaction.
- A value is no longer replaced where its text exists only as the digits of an escape; such an
  escape is one character, and the value written out is still replaced.
