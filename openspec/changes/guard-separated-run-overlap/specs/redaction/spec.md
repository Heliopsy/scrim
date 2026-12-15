## MODIFIED Requirements

### Requirement: Guard decodes tool transforms

The guard SHALL find a known value of at least the minimum length in the output of tools agents
run over files: reversal, rot13, rot47, base64 of base64, base32, byte dumps joined across lines,
units written one at a time with a fixed separator, runs of byte escapes, and these inside a
base64 text data URL. Repairs SHALL cover a dump's ASCII column and keep JSON valid. Text before a
transformed value SHALL NOT hide it, including text that reads as a run of units ending on the
value's first unit.

#### Scenario: Reversed value in a tool result

- **WHEN** a tool result holds the output of `rev` over a file containing a known value
- **THEN** the guard replaces the reversed value with the value's placeholder

#### Scenario: Byte dump across lines

- **WHEN** a tool result holds `xxd` output of a known value longer than one dump line
- **THEN** the guard joins the lines, replaces the hex groups and the ASCII column with the
  placeholder, and the body stays valid JSON

#### Scenario: Spaced letters in a header

- **WHEN** a request header carries a known value with a space after every character
- **THEN** the guard repairs the header or the request is refused

#### Scenario: Spaced value after a run of line breaks

- **WHEN** a body holds one character, thirteen line breaks and a known value with a space after
  every character, so that the character, every second line break and the value's first letter
  read as a run written one character per line
- **THEN** the guard finds the spaced value whole and repairs it

### Requirement: Guard fragments

The guard SHALL find any run of at least half a known value (at least the minimum length, at most
24 bytes) or of its reversal, unless the run holds fewer than the minimum length of bytes outside
the value's format-fixed parts (PEM armour, a JWT header and payload start). In decoded text it
SHALL search each decoded run on its own.

#### Scenario: Half a value

- **WHEN** the first half of a 40-byte known value reaches the guard
- **THEN** the guard replaces it, while PEM armour or a JWT header alone is left unchanged

#### Scenario: Fragment in a decoded run after one ending on the value's start

- **WHEN** a spaced run ending on a known value's first letter is followed, on the next line, by
  the rest of the value spaced
- **THEN** the guard replaces the rest of the value as a fragment

### Requirement: Spelled-out values with symbols written as they are

The guard's `spelled-out` transform SHALL keep a run of spelled units when its spelled words
(NATO, digit and symbol words) are at least as many as its single letters and digits; single
symbols written as they are SHALL count for neither, so a value made mostly of symbols is read
like any other. A run made mostly of single letters and digits SHALL be left to the separated
view, except for the longest part from its start and the longest part to its end that are each
mostly spelled words, which SHALL be kept.

#### Scenario: Password with many symbols spelled out

- **WHEN** a tool result spells a known password of letters, digits and symbols with NATO, digit
  and symbol words, writing symbols that have no word as they are, and fewer than half its units
  are NATO words
- **THEN** the guard repairs the request so that no run of the value's letters and digits of at
  least half their number is left in the spelled text

#### Scenario: Single letters with a word among them

- **WHEN** a body holds single letters separated by spaces with one NATO word among them
- **THEN** the guard does not report the `spelled` view for them

#### Scenario: Spelled value beside single letters

- **WHEN** a tool result spells a known value in NATO and digit words right after, or right
  before, more single letters separated by spaces than the value has units
- **THEN** the guard repairs the request and reports the `spelled` view
