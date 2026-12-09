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

### Requirement: Case survives the round trip

A placeholder that replaces a value in another ASCII case than the one stored SHALL carry that case
as a suffix before its closing bracket, and resolving it SHALL give the value in that case wherever
a placeholder resolves (restore, injection, the database tool). A placeholder whose exact bytes
matched SHALL be unchanged.

#### Scenario: Shell command restored

- **WHEN** `postgres` is a display value, a request holds `echo $POSTGRES_PASSWORD`, `PostgreSQL` and `pOsTgReS`, and the model writes the placeholders it saw into a tool call that restores them
- **THEN** the tool receives `echo $POSTGRES_PASSWORD`, `PostgreSQL` and `pOsTgReS` byte for byte

#### Scenario: Altered suffix

- **WHEN** a placeholder's suffix is altered
- **THEN** it resolves to the value in some ASCII case, or, when it names a letter the value does not have or the value has no letters, it does not resolve and shields nothing it contains

#### Scenario: Long value

- **WHEN** a value has letters flipped past its 64th letter, and not all its letters are in one case
- **THEN** the placeholder carries no suffix and resolves to the value as stored

### Requirement: Case suffix

The suffix SHALL be `.u` (every letter upper case), `.l` (every letter lower case) or `.<hex>`, 1 to
16 lowercase hexadecimal digits, the last not `0`, naming the letters flipped from the stored
value: letter `i` of the value's ASCII letters is bit `i % 4` of digit `i / 4`. The case SHALL be
read through the form that matched, JSON and percent escapes decoded; hexadecimal and base64 forms
SHALL take no suffix.

#### Scenario: Escaped form

- **WHEN** `pa"ss/Word-x` is a value and a JSON body holds `PA\"SS/WORD-X`
- **THEN** the placeholder carries `.u` and resolves to `PA"SS/WORD-X`

#### Scenario: Hexadecimal form

- **WHEN** the value's hexadecimal form appears in upper-case digits
- **THEN** the placeholder has no suffix: the digits' case is not the value's

### Requirement: Case of a format-preserving value

A format-preserving placeholder has no room for a suffix. Another ASCII case of a value with a
format-preserving placeholder SHALL be replaced with the value's bracket placeholder and suffix;
the value's own bytes SHALL keep the format-preserving placeholder.

#### Scenario: Upper-cased token

- **WHEN** a GitHub token with a format-preserving placeholder appears upper-cased
- **THEN** it is replaced with `⟦scrim:<slug>:<vv><tag>.u⟧`, which resolves to the upper-cased token

### Requirement: Whole words in a stream

A stream redacted chunk by chunk SHALL give the same bytes as the whole stream redacted at once:
the bytes before and after a chunk edge decide whether a short value stands as a word.

#### Scenario: Chunk edge before a short value

- **WHEN** `abc` is a value below the floor and a streamed tool-proxy body holding `xabc` and `abcd` is cut just before or just after `abc`
- **THEN** neither is replaced

## MODIFIED Requirements

### Requirement: Placeholder format

Placeholders SHALL use a fixed, documented format with distinctive delimiters that compression and
tokenisation do not split or alter, and SHALL be valid inside JSON strings, shell words and source
code without escaping. The format SHALL be `⟦scrim:<slug>:<vv><tag>⟧` with `⟦` U+27E6 and `⟧`
U+27E7, or `⟦scrim:<slug>:<vv><tag>.<case>⟧` with a case suffix (see "Case survives the round
trip"), at most 96 bytes.

#### Scenario: Placeholder survives a compression proxy

- **WHEN** a placeholder passes through a chained context-compression proxy and back
- **THEN** the placeholder returned by the model is byte-identical and resolves

#### Scenario: Placeholder in a shell command

- **WHEN** a placeholder appears unquoted in a shell word, a JSON string or a YAML plain scalar
- **THEN** it needs no escaping and contains no whitespace or shell metacharacter

### Requirement: Percent-form placeholders

Where only ASCII may go (an HTTP request header value or request target), a placeholder SHALL be
written in its percent form `%E2%9F%A6scrim:<slug>:<vv><tag>%E2%9F%A7` (with its case suffix, if
any, before the closing bracket), at most 108 bytes: the two brackets percent-encoded, either hex
case accepted, nothing else changed. The percent form SHALL name the same entry: it SHALL resolve
wherever the placeholder resolves, the redactor and guard SHALL treat it as that placeholder, and a
value restored in its place SHALL be percent-encoded.

#### Scenario: Placeholder in a request header

- **WHEN** a known value in a request header value is replaced
- **THEN** the header carries the placeholder's percent form, holds only visible ASCII (an RFC 9110 field-value without obs-text), is accepted by a provider front end that rejects obs-text, and resolves to the same entry as the placeholder

#### Scenario: Percent-form placeholder restored

- **WHEN** a model's tool call carries a display value's placeholder in percent form and the tool policy restores it
- **THEN** the tool receives the value percent-encoded in its place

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
