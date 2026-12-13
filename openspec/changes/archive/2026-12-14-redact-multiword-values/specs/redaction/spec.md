## ADDED Requirements

### Requirement: Runs of multi-word values are redacted

For every known value of several words, the redactor SHALL match every run of the value that the
guard's fragment rule counts (half the value, at least the minimum length, at most 24 bytes), in
any ASCII case, raw and JSON-escaped, and SHALL replace it with the value's placeholder. A value of
several words is printable text with a space inside, of at least the minimum length and at most 64
bytes.

#### Scenario: A name repeated in receipt text

- **WHEN** `Marlowe Quinn`, `MARLOWE QUINN`, `Marlowe, Quinn` and `MARLOWE, QUINN` are known values
  and a request repeats, more than 64 times, `MARLOWE  QUINN` padded with spaces, `Marlowe` followed
  by a run of spaces, and `Marlowe, the account owner`
- **THEN** the request is forwarded with every such run replaced, the guard finds nothing, and no
  case of the first name is left next to a space or comma

#### Scenario: Words alone

- **WHEN** a request holds `Marlowe` or `Quinn` alone, or `Marlowe` and `Quinn` separated only by a
  line break
- **THEN** those bytes are forwarded unchanged, since no run of half the value is present

#### Scenario: Run next to another value

- **WHEN** a run of a multi-word value directly precedes or follows another known value
- **THEN** both are replaced and the guard finds nothing

### Requirement: Own forms before runs

A known value's own forms SHALL take precedence over a run of another value with the same bytes,
and over a run of another value that starts before the own form and ends inside it: the run is
cut where the own form starts.

#### Scenario: Run equal to another value

- **WHEN** a run of one multi-word value has the same bytes as another known value
- **THEN** an occurrence of those bytes is replaced with the other value's placeholder

#### Scenario: Run overlapping the start of another value

- **WHEN** `QUINLAN, MARLOWE` and `marlowe.quinlan.4f2a@corp.example` are known values and a table
  row pads the name with spaces up to the email, so that ` marlowe` (a run of the name, from its
  space) starts one byte before the email and overlaps it
- **THEN** the email is replaced whole with its own placeholder, what is left of the run before it
  is shorter than the guard's fragment length, and the guard finds nothing

### Requirement: Guard repair limit setting

The guard's repair limit SHALL be the setting `redaction.guard.max-repairs` (default 64, 1 to
4096, applied without restart). A request body that needs more repairs than the limit SHALL be
refused. The documentation SHALL say that raising the limit is not a fix for values the redactor
does not match.

#### Scenario: Limit raised

- **WHEN** `redaction.guard.max-repairs` is 200 and a request needs 100 guard repairs
- **THEN** the request is forwarded repaired and each repair is audited

#### Scenario: Limit out of range

- **WHEN** `redaction.guard.max-repairs` is 0 or 4097
- **THEN** the configuration is refused with an error naming the setting

## MODIFIED Requirements

### Requirement: Independent guard

After redaction, an independent guard SHALL scan the exact outgoing bytes for every known value and
its variants, repair any it finds, and refuse the request when it cannot repair. The guard SHALL
not share matching logic with the redactor. The one exception runs the other way: around a match
of a value that lies inside another one, the redactor asks the guard's decoders what they read in
its input (see "Values inside other values"); the guard's check of the outgoing bytes does not
depend on it.

#### Scenario: Redactor misses a value

- **WHEN** a known value remains in the bytes after redaction
- **THEN** the guard replaces it or refuses the request
- **AND** the audit log records a guard intervention

#### Scenario: Guard decodes what the redactor does not

- **WHEN** a known value of at least the minimum length reaches the guard upper-cased, JSON-escaped up to `redaction.json_depth` times, percent-encoded, base64-encoded at any alignment (wrapped or not), hex-encoded in any case, or in one of the tool transforms the guard decodes
- **THEN** the guard finds it in the decoded view, replaces the covering bytes with the value's placeholder, and checks the repaired bytes again

#### Scenario: Value bytes inside a genuine placeholder

- **WHEN** the slug or tag of a genuine placeholder (one that resolves with the current keyring) contains the bytes of a known value by coincidence, for example a short value of hex digits inside a tag
- **THEN** the redactor and the guard keep the placeholder byte for byte, and the occurrence is not a surviving value, because every byte of a genuine placeholder is fixed by the keyring, the slug and its own value
- **AND** the same bytes outside a genuine placeholder are replaced or refused like any other occurrence

#### Scenario: Repair cannot complete

- **WHEN** a known value is still present after repair, or more values reach the guard than `redaction.guard.max-repairs` allows (default 64)
- **THEN** the request is refused and nothing is forwarded
