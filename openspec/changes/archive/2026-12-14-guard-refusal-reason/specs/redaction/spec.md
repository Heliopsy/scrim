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

- **WHEN** a known value is still present after repair, or more values reach the guard than `redaction.guard.max_repairs` allows
- **THEN** the request is refused and nothing is forwarded
- **AND** the refusal message states the reason in plain words, `a value was still present after repair` or `too many places needed repair (N, limit M)` with the count and the limit, names the references of the values involved (at most three, the rest counted), and gives one next step
- **AND** the audit entry and the data plane's log line for the refusal carry the same reason and every reference involved
- **AND** none of them contains a value or any byte of the request
