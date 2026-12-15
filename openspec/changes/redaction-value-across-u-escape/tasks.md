## 1. Redactor and guard

- [x] 1.1 A match that starts inside the digits of a `\u` escape and runs past it takes the escape
- [x] 1.2 The guard drops only occurrences within one escape's digits; its repair takes the escape
- [x] 1.3 Replacements take both halves of a surrogate pair

## 2. Tests

- [x] 2.1 Regression test for the fuzz input and its hex sibling, watched failing on main, the
  redactor's and the guard's halves each on their own
- [x] 2.2 Both inputs added to `fuzz/regressions/variants`
- [x] 2.3 `variants`, `engines`, `guard` and `shaped` fuzzed for 10 minutes each, proptests at
  20000 cases
