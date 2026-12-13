## ADDED Requirements

### Requirement: JSON escapes stay whole

Redaction and the guard's repairs SHALL NOT replace bytes that start or end inside the four hex
digits of a JSON `\uXXXX` escape, so that a redacted JSON body is still valid JSON. Such digits
encode one character and SHALL NOT count as an occurrence of a value.

#### Scenario: PIN made of hex digits and Cyrillic text

- **WHEN** a session value is `0441` and a request carries `с` (the letter `с`) and the
  standalone text `PIN 0441`
- **THEN** the escape is sent unchanged, `PIN 0441` is sent with a placeholder, and the body is
  valid JSON
