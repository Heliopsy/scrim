## ADDED Requirements

### Requirement: Case variants are redacted

The redactor SHALL match every known value in any ASCII case in its raw, JSON-escaped,
hexadecimal and percent-encoded forms, wherever the value's exact bytes would be matched, including
inside longer words, and SHALL replace each such occurrence with the value's placeholder. Base64
forms SHALL be matched byte for byte. A request SHALL NOT be refused for holding many case variants
of a known value; the guard's repair limit applies to what the redactor leaves.

#### Scenario: Many case variants in one request

- **WHEN** `postgres` is a known value and a request carries `Postgres` 70 times, and
  `POSTGRES_PASSWORD`, `PostgreSQL` and `eltpostgres` besides
- **THEN** the request is forwarded with every occurrence replaced (`<placeholder>_PASSWORD`,
  `<placeholder>QL`, `elt<placeholder>`), the guard finds nothing, and no ASCII case of the value
  is left in the forwarded bytes

#### Scenario: Two values equal but for case

- **WHEN** `Hunter2-pass` and `hunter2-pass` are both known
- **THEN** each exact occurrence is replaced with its own value's placeholder, and other cases with
  the placeholder of the value with the lower id

#### Scenario: Base64 in another case

- **WHEN** a request holds the base64 encoding of a known value with its letters' case changed
- **THEN** those bytes are not replaced, since they decode to other bytes

### Requirement: Values below the floor are matched as whole words

Values shorter than the floor (`redaction.short_floor`, default and minimum 4 bytes) SHALL be
matched in any ASCII case, raw, JSON-escaped and percent-encoded, only where they stand as a whole
word, and the guard SHALL NOT look for them.

#### Scenario: Three-byte password

- **WHEN** `abc` is a known value and a request holds `"pw":"abc"`, `ABC`, `(abc)` and
  `a\nabc` in a JSON string, and `fabric`, `abcd` and `xabc`
- **THEN** the standalone occurrences are replaced with the value's placeholder and `fabric`,
  `abcd` and `xabc` are forwarded unchanged

#### Scenario: Value next to another value

- **WHEN** a whole-word value directly follows a longer known value
- **THEN** whether it stands alone is judged by the longer value's bytes, not by its placeholder

### Requirement: Word boundaries

A whole-word form that starts with an ASCII letter or digit SHALL be preceded by a byte that is not
one, the start of the input, or the end of a JSON escape (`\n`, `\t`, `\r`, `\b`, `\f`,
`\uXXXX`) or percent escape (`%XX`). One that ends with an ASCII letter or digit SHALL be followed
by a byte that is not one or the end of the input. Bytes outside ASCII SHALL count as boundaries.

#### Scenario: Word after an escape

- **WHEN** a JSON string holds a short value right after `\n` or `\u00e9`, or a URL holds it
  right after `%20`
- **THEN** it is replaced

#### Scenario: Symbol at the edge

- **WHEN** a known value `x!` ends with a symbol and a request holds `x!y`
- **THEN** `x!` is replaced, since only its first byte needs a boundary

## MODIFIED Requirements

### Requirement: Value floor

Values shorter than the floor (`redaction.short_floor`, default and minimum 4 bytes) SHALL be
protected as whole words (see "Values below the floor are matched as whole words"); only empty
values SHALL be rejected when the value set is built and listed by reference in the status output
as not protected. Values of the floor and longer SHALL be matched inside longer words as well.

#### Scenario: Value below the floor

- **WHEN** a store holds a three-byte value
- **THEN** the value set builds with it, the status command lists no unprotected reference for it,
  and the value is replaced where it stands as a word

#### Scenario: Empty value

- **WHEN** a store holds an empty value
- **THEN** the value set builds without it and the status command names its reference as
  unprotected
