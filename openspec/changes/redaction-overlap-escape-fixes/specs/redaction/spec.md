## MODIFIED Requirements

### Requirement: A redacted JSON body stays valid

Redaction and the guard's repairs SHALL leave a valid JSON body valid: no replacement SHALL start
or end inside a UTF-8 character or a JSON string escape. A guard fragment SHALL count only whole
characters of a value. A longer value replaced whole around a value nested in it SHALL take in
whole any escape or character its bytes start or end inside.

#### Scenario: Fragment that would end inside a placeholder bracket

- **WHEN** a session value is `иван€` and a request carries the text `иваниван€`
- **THEN** the value is replaced, `иван` is left as it is, and the body is valid UTF-8 and valid
  JSON

#### Scenario: Match after an escaped backslash

- **WHEN** a session value is `с` and a request carries `\\` followed by `с`
- **THEN** the escaped backslash is kept whole and the body is valid JSON

#### Scenario: Nested value after an escape

- **WHEN** `ИВАН` and `aИВАН` are known values and a request carries `\n` followed by `ИВАН`
- **THEN** `ИВАН` is replaced, the escape is not cut, and the body is valid JSON

### Requirement: Own forms before runs

A known value's own forms SHALL take precedence over a run of another value with the same bytes,
and over a run of another value that starts before the own form and ends inside it: the run is
cut where the own form starts. The same SHALL hold for a whole value of several words, or one
below the minimum length, in any ASCII case, that starts before another value's own form and ends
inside it, whether the redactor matched it or the guard found it around a value nested in it. It
SHALL NOT hold for another occurrence of the same value, nor for an own form that yields in turn
to a further own form that starts inside it.

#### Scenario: Run equal to another value

- **WHEN** a run of one multi-word value has the same bytes as another known value
- **THEN** an occurrence of those bytes is replaced with the other value's placeholder

#### Scenario: Run overlapping the start of another value

- **WHEN** `QUINLAN, MARLOWE` and `marlowe.quinlan.4f2a@corp.example` are known values and a table
  row pads the name with spaces up to the email, so that ` marlowe` (a run of the name, from its
  space) starts one byte before the email and overlaps it
- **THEN** the email is replaced whole with its own placeholder, what is left of the run before it
  is shorter than the guard's fragment length, and the guard finds nothing

#### Scenario: Whole value overlapping the start of another value

- **WHEN** `Marlowe Marlowe`, `Marlowe Marlowe Marlowe` and `marlowe.marlowe.0000@corp.example`
  are known values and a request holds `MARLOWE MARLOWE marlowe.marlowe.0000@corp.example`
- **THEN** the email is replaced whole with its own placeholder, `MARLOWE MARLOWE` before it is
  replaced as `Marlowe Marlowe`, and the guard finds nothing

#### Scenario: Short value overlapping the start of another value

- **WHEN** `42 42` and `42.marlowe.0000@corp.example` are known values and a request holds
  `42 42.marlowe.0000@corp.example`
- **THEN** the email is replaced whole with its own placeholder, `42 ` before it is left, and the
  guard finds nothing

#### Scenario: The same value again

- **WHEN** `Suite Suite` and `suite.suite.0000@corp.example` are known values and a request holds
  `SUITE SUITE suite.suite.0000@corp.example`, where `SUITE suite` spells the first value again
- **THEN** `SUITE SUITE` and the email are each replaced with their own placeholder and the guard
  finds nothing

#### Scenario: Own form that yields in turn

- **WHEN** `Street Street`, `Elm Street` and `street.elm.0000@corp.example` are known values and a
  request holds `ELM STREET street.elm.0000@corp.example`, where `STREET street` (the first value)
  starts inside `ELM STREET` and the email starts inside it
- **THEN** `ELM STREET` and the email are each replaced with their own placeholder and the guard
  finds nothing
