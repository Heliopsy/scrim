## MODIFIED Requirements

### Requirement: Independent guard

After redaction, an independent guard SHALL scan the exact outgoing bytes for every known value and
its variants and repair any it finds (see "Guard repair rounds"). The guard SHALL not share
matching logic with the redactor. The one
exception runs the other way: around a match of a value that lies inside another one, the redactor
asks the guard's decoders what they read in its input (see "Values inside other values"); the
guard's check of the outgoing bytes does not depend on it.

#### Scenario: Redactor misses a value

- **WHEN** a known value remains in the bytes after redaction
- **THEN** the guard replaces it
- **AND** the audit log records a guard intervention

#### Scenario: Guard decodes what the redactor does not

- **WHEN** a known value of at least the minimum length reaches the guard upper-cased, JSON-escaped up to `redaction.json_depth` times, percent-encoded, base64-encoded at any alignment (wrapped or not), hex-encoded in any case, or in one of the tool transforms the guard decodes
- **THEN** the guard finds it in the decoded view, replaces the covering bytes with the value's placeholder, and checks the repaired bytes again

#### Scenario: Value bytes inside a genuine placeholder

- **WHEN** the slug or tag of a genuine placeholder (one that resolves with the current keyring) contains the bytes of a known value by coincidence, for example a short value of hex digits inside a tag
- **THEN** the redactor and the guard keep the placeholder byte for byte, and the occurrence is not a surviving value, because every byte of a genuine placeholder is fixed by the keyring, the slug and its own value
- **AND** the same bytes outside a genuine placeholder are replaced or refused like any other occurrence

#### Scenario: A repair leaves another value

- **WHEN** a replacement that is not a genuine placeholder carries another known value
- **THEN** the next round replaces that value too, and the request is forwarded with neither

#### Scenario: Repair cannot complete

- **WHEN** a known value is still present after the last repair round
- **THEN** the guard reports its byte range, and the request is forwarded only once the value's enclosing JSON string is withheld and the guard finds the result clean (see llm-proxy "Values left after repair are withheld"); otherwise it is refused and nothing is forwarded

### Requirement: Guard repair limit setting

The guard's repair limit SHALL be the setting `redaction.guard.max-repairs` (default 64, 1 to
4096, applied without restart), and what happens past it SHALL be the setting
`redaction.guard.on-limit`: `repair` (default) or `refuse`. Under `repair`, a request body that
needs more repairs than the limit SHALL be repaired whole, checked again, forwarded and reported as
degraded; under `refuse` it SHALL be refused. Only repairs in parts of the body that no earlier
request under the same snapshot repaired SHALL count against the limit. The documentation SHALL
say that raising the limit is not a fix for values the redactor does not match.

#### Scenario: Past the default limit

- **WHEN** `redaction.guard.on-limit` is `repair`, the limit is 64 and a request needs 69 guard repairs
- **THEN** the request is forwarded with all 69 places repaired, the guard finds the forwarded bytes clean, and a degraded event records 69 repairs and the limit 64

#### Scenario: Refuse on limit

- **WHEN** `redaction.guard.on-limit` is `refuse` and a request needs more repairs than the limit
- **THEN** the request is refused with `too_many_repairs`, naming the count and the limit, and nothing is forwarded

#### Scenario: A conversation resends its history

- **WHEN** an agent resends a conversation whose earlier turns needed guard repairs, and appends a turn
- **THEN** only the repairs in the appended turn count against the limit, the earlier turns are forwarded as the same bytes as before, and no number of turns reaches a refusal under `refuse` unless one turn alone passes the limit

#### Scenario: Limit raised

- **WHEN** `redaction.guard.max-repairs` is 200 and a request needs 100 guard repairs
- **THEN** the request is forwarded repaired, each repair is audited and no degraded event is recorded

#### Scenario: Limit out of range

- **WHEN** `redaction.guard.max-repairs` is 0 or 4097
- **THEN** the configuration is refused with an error naming the setting

## ADDED Requirements

### Requirement: Guard repair rounds

The guard SHALL check repaired bytes again and repair what it still finds, up to four rounds in
all, and SHALL report the byte range of any value still present after the last round.

#### Scenario: Value left after every round

- **WHEN** each round's replacements carry another known value, through all four rounds
- **THEN** the guard reports the range of the value still present and does not report the body clean

### Requirement: Guard repairs are deterministic

The guard's repair SHALL be a function of the outgoing bytes and the snapshot only: the same bytes
under the same snapshot SHALL be repaired to the same bytes, whatever earlier requests were seen,
so a resent conversation keeps hitting the provider's prompt cache.

#### Scenario: Thirty turns of one conversation

- **WHEN** a multi-word value is repeated 500 times in a tool result, at the default limit, and the conversation grows for 30 turns, each resent
- **THEN** no turn is withheld, no form of the value is forwarded, each resend is forwarded as the same bytes, and each turn's history is forwarded as the bytes it was forwarded as in the turn before
