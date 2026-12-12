## ADDED Requirements

### Requirement: Short values are whole words

Values shorter than `redaction.min_length` (8 bytes by default) SHALL be matched only as whole
words by the redactor, the guard and the guard's oracle: a letter or digit at an edge of the match
needs a byte that is not one next to it (a genuine placeholder next to such an edge is not one).
They SHALL be matched in textual forms and in the text a binary part carries, not in base64 or
hex, a binary part's bytes, thinking text or protocol headers.

#### Scenario: Short value inside a longer word

- **WHEN** `main` and `3000` are registered and a request carries `domain`, `130005` and `toolu_01mainX`
- **THEN** those words leave unchanged and the guard reports nothing

#### Scenario: Short value standing alone

- **WHEN** `main` and `3000` are registered and a request carries `git checkout main` and `port 3000.`
- **THEN** both are replaced by placeholders

#### Scenario: Short value glued to another value

- **WHEN** a short value runs straight into a longer registered value (`42 42` before
  `42.42.0000@corp.example`)
- **THEN** the redactor judges the edge by the longer value's bytes and leaves the short value, and
  the guard does not count the placeholder next to it as a word boundary

#### Scenario: Short value in a PDF's text

- **WHEN** a seven-byte registered surname is in the text of an attached PDF
- **THEN** the PDF gives way to its text with the surname replaced by a placeholder

#### Scenario: Short value in base64

- **WHEN** a short value occurs by chance in the base64 of an image
- **THEN** the image leaves unchanged
