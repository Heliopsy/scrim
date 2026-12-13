## ADDED Requirements

### Requirement: Bytes before a cut run

When the redactor cuts a run of a value of several words where another value's own form starts, it
SHALL match the bytes the run left before the own form again, and SHALL replace every known value
or run of a value lying whole in them, so that the guard finds nothing the redactor left there.

#### Scenario: Run of another value before the own form

- **WHEN** `Street, Smithers, Smithers` and `Smithers Marlowe` are known values and a request holds
  `Smithers, SMITHERS MARLOWE`, where a run of the first value starts at `Smithers, ` and the
  second value's own form starts inside it
- **THEN** `SMITHERS MARLOWE` is replaced whole, `Smithers, ` is replaced as a run of
  `Smithers Marlowe`, and the guard finds nothing
