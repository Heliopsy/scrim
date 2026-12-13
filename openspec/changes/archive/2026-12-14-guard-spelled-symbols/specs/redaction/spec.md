## ADDED Requirements

### Requirement: Spelled-out values with symbols written as they are

The guard's `spelled-out` transform SHALL keep a run of spelled units when its spelled words
(NATO, digit and symbol words) are at least as many as its single letters and digits; single
symbols written as they are SHALL count for neither, so a value made mostly of symbols is read
like any other. A run made mostly of single letters and digits SHALL be left to the separated
view.

#### Scenario: Password with many symbols spelled out

- **WHEN** a tool result spells a known password of letters, digits and symbols with NATO, digit
  and symbol words, writing symbols that have no word as they are, and fewer than half its units
  are NATO words
- **THEN** the guard repairs the request so that no run of the value's letters and digits of at
  least half their number is left in the spelled text

#### Scenario: Single letters with a word among them

- **WHEN** a body holds single letters separated by spaces with one NATO word among them
- **THEN** the guard does not report the `spelled` view for them
