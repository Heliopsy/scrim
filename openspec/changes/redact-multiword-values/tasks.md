## 1. Spec

- [x] 1.1 Delta for redaction: runs of multi-word values, the repair limit setting

## 2. Redactor

- [x] 2.1 `worded` and `fragment_forms` in `variants.rs`, `Variant::Fragment`
- [x] 2.2 Runs compiled after every value's own forms, folding case
- [x] 2.3 `fragment_min` shared by the guard's fragment index and the redactor
- [x] 2.4 A run cut where another value's own form starts inside it and runs past it (`own_form_inside` in `redactor.rs`)

## 3. Setting

- [x] 3.1 `redaction.guard.max-repairs` in the registry, validated 1 to 4096
- [x] 3.2 `RedactionSettings.guard_max_repairs` (field 14), `just proto`
- [x] 3.3 The data plane applies it to `rc::Config::guard_max_repairs`
- [x] 3.4 `just config-docs`, docs/troubleshooting.md

## 4. Tests

- [x] 4.1 `receipt_text_is_redacted_not_refused`: padded receipt lines repeated, both engines; watched failing (`TooManyInterventions`) before the change
- [x] 4.2 `each_form_is_redacted_by_the_redactor`, `words_alone_are_left_alone`, `runs_next_to_other_values`, `non_ascii_names`
- [x] 4.3 Property test: text made of a value's words and separators leaves the guard nothing (split fragments off)
- [x] 4.4 Unit tests for `worded` and `fragment_forms`
- [x] 4.5 Go: the setting reaches the snapshot, out-of-range values refused; watched failing without the plumbing
- [x] 4.6 Data plane: `guard_max_repairs_setting_applies`
- [x] 4.7 `own_form_wins_over_an_earlier_overlapping_run`: a padded name column next to an email that spells the name, both engines, matched in one pass and in parallel; watched failing (one guard repair per row) before the fix
- [x] 4.8 Property test: values with emails that spell them, in padded table rows
