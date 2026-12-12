## ADDED Requirements

### Requirement: Short values are whole words

Values shorter than `redaction.min_length` (8 bytes by default) SHALL be matched only as whole
words by the redactor, the guard and the guard's oracle: a letter or digit at an edge of the match
needs a byte that is not one next to it. They SHALL be matched in textual forms only, not in base64
or hex, binary parts, thinking text or protocol headers.

#### Scenario: Short value inside a longer word

- **WHEN** `main` and `3000` are registered and a request carries `domain`, `130005` and `toolu_01mainX`
- **THEN** those words leave unchanged and the guard reports nothing

#### Scenario: Short value standing alone

- **WHEN** `main` and `3000` are registered and a request carries `git checkout main` and `port 3000.`
- **THEN** both are replaced by placeholders

#### Scenario: Short value in base64

- **WHEN** a short value occurs by chance in the base64 of an image
- **THEN** the image leaves unchanged
