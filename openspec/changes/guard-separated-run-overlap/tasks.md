## 1. Guard

- [x] 1.1 Separated runs: skip only the rest of a run decoded with the same family and separator,
  in the decoder and its byte-by-byte reference
- [x] 1.2 Fragments in decoded text searched run by run; an occurrence across two runs hides none
- [x] 1.3 Spelled-out runs that are mostly single letters keep their mostly-word ends

## 2. Tests

- [x] 2.1 Regression tests for the fuzz input, a run ending on a unit inside the value, the
  fragment across a join and the spelled value beside single letters, each watched failing on
  main
- [x] 2.2 The input added to `fuzz/regressions/guard`
- [x] 2.3 `guard`, `variants`, `engines` and `shaped` fuzzed for 16 minutes each, proptests at
  20000 cases
