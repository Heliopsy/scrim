## ADDED Requirements

### Requirement: A redacted JSON body stays valid

Redaction and the guard's repairs SHALL leave a valid JSON body valid: no replacement SHALL start
or end inside a UTF-8 character or a JSON string escape. A guard fragment SHALL count only whole
characters of a value.

#### Scenario: Fragment that would end inside a placeholder bracket

- **WHEN** a session value is `иван€` and a request carries the text `иваниван€`
- **THEN** the value is replaced, `иван` is left as it is, and the body is valid UTF-8 and valid
  JSON

#### Scenario: Match after an escaped backslash

- **WHEN** a session value is `с` and a request carries `\\` followed by `с`
- **THEN** the escaped backslash is kept whole and the body is valid JSON
