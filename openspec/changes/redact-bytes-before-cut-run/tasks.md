## 1. Spec

- [x] 1.1 Delta for redaction: bytes before a cut run are matched again

## 2. Redactor

- [x] 2.1 `redact_pass_in` keeps the own forms that cut a run on a stack and searches the bytes
  before each with its own cursor before replacing it; an own form found there must end before it

## 3. Tests

- [x] 3.1 `bytes_before_a_cut_run_are_matched_again`: the minimal CI input, both engines, in one
  pass and in parallel; watched failing (the guard repaired a `Fragment`) before the fix
- [x] 3.2 `guard_finds_nothing_the_redactor_left` run with 20000 cases
