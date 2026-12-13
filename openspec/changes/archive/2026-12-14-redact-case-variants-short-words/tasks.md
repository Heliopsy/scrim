## 1. Spec

- [x] 1.1 Delta for redaction: case variants, whole-word values below the floor, value floor

## 2. Redactor

- [x] 2.1 Pattern set of lowercased patterns, each with its forms; forms other than base64 take any case
- [x] 2.2 Aho-Corasick engine over the lowercased input, with matches of exact forms checked and shorter candidates tried at the same start
- [x] 2.3 Hash-window engine keyed on bytes with bit 5 cleared, candidates compared in ASCII case
- [x] 2.4 Whole-word tier for values below the floor, in the gaps before the detectors; kept off the guard, the nested-value check and the segment cache's first-sight keys
- [x] 2.5 Only empty values rejected; `BuildReport::words`

## 3. Tests

- [x] 3.1 `many_case_variants_are_redacted_not_refused`: 70 `Postgres` and other variants, both engines, clean guard, no case variant left; watched failing (`TooManyInterventions`) with folding switched off
- [x] 3.2 `three_byte_value_is_redacted_as_a_word`, `tiny_values_and_symbols`, `floor_moves_the_word_limit`; watched failing with the word tier off
- [x] 3.3 Matcher unit tests against a brute-force reference with mixed exact and folding forms; engine equivalence and stitching property tests with upper-case letters
- [x] 3.4 Data plane: values below the floor are protected, `unprotected_refs` empty

## 4. Round trip and streaming

- [x] 4.1 Case suffix in the placeholder format (raw and percent form), parsed and checked against the value's letters
- [x] 4.2 Redactor writes the suffix for another case, read through the matched form; shaped values use the bracket form
- [x] 4.3 Resolver, restore, injection and the database tool apply it
- [x] 4.4 Tests: round trip of `POSTGRES_PASSWORD`, `PostgreSQL`, `pOsTgReS` through redact and resolve; altered suffixes; watched failing with the suffix off
- [x] 4.5 Tool-proxy stream: search after the preceding bytes, hold back the byte after a word; test over every split, watched failing first

## 5. Docs and measurement

- [x] 5.1 Crate README, docs/limitations.md, proto comment
- [x] 5.2 Redact and protect throughput before and after on the bench sets
