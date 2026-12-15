## MODIFIED Requirements

### Requirement: JSON escapes stay whole

Redaction and the guard's repairs SHALL NOT replace bytes that start or end inside the four hex
digits of a JSON `\uXXXX` escape, so that a redacted JSON body is still valid JSON. An occurrence
of a value that lies within one escape's digits encodes part of one character and SHALL NOT count
as an occurrence of the value. An occurrence that starts or ends inside the digits and runs past
the escape SHALL count, in every form the redactor compiles and in the guard's view of the raw
bytes, and its replacement SHALL take the escape in whole, with the other half of a surrogate pair
when the escape is one half of it.

#### Scenario: PIN made of hex digits and Cyrillic text

- **WHEN** a session value is `0441` and a request carries `\u0441` (the letter `с`) and the
  standalone text `PIN 0441`
- **THEN** the escape is sent unchanged, `PIN 0441` is sent with a placeholder, and the body is
  valid JSON

#### Scenario: Value of hex digits right after a backslash and u

- **WHEN** a session value is `c9d0e1f2` and a request carries `\uc9d0e1f2`
- **THEN** the escape and the rest of the value are sent as one placeholder, with the redactor
  alone and with the guard alone

#### Scenario: Hex form right after a backslash and u

- **WHEN** a session value is `b89d0e12` and a request carries `\u` followed by its hex form
  `6238396430653132`
- **THEN** the escape and the rest of the hex form are sent as one placeholder

#### Scenario: Value starting inside the second half of a surrogate pair

- **WHEN** a session value is `de00c9d0e1f2` and a JSON string carries `\ud83d\ude00c9d0e1f2`
- **THEN** both escapes of the pair and the rest of the value are sent as one placeholder, and the
  body is valid JSON
