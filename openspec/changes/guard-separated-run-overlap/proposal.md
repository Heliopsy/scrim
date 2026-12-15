## Why

The release fuzzing of scrim 3.2.2 (`guard` target) found a value the guard passed: the value
with a space after every character, right after one character and thirteen line breaks. The
separated decoder read that character, six line breaks and the value's first letter as one run,
one unit per line, and then started no run before that run's end, so it decoded the spaced value
from its second letter on. What it decoded was still a fragment of the value, but the fragment
search ran over all decoded runs joined together, found the fragment across the join (which
counts for nothing) and skipped the one inside the run. The redactor does not read spaced forms,
so the value went to the provider. The same three steps exist since 0.1.0; 3.2.0, 3.2.1 and 3.2.2
all pass the input.

Looking for the same pattern in the other decoders found one in `spelled-out` (since 1.4.0): a
value spelled in words with a sentence of single letters right before or after it became one run
with the letters, held more single letters than words, and was dropped whole.

## What Changes

- The separated decoder skips a run only where it is the rest of a run already decoded with the
  same unit family and separator. A run with another separator can start on any unit of an
  earlier run, its last one included.
- Fragments in decoded text are searched run by run, and an occurrence across two runs no longer
  hides the fragments inside them.
- A spelled-out run that is mostly single letters keeps the longest part from its start and the
  longest part to its end that are mostly words.

## Impact

- `dataplane/crates/scrim-redact` (`guard_tx.rs`, `guard_tx_ref.rs`, `guard_extra.rs`). No setting
  or API change.
- Affected: separated forms and their fragments 0.1.0 to 3.2.2, spelled-out values 1.4.0 to 3.2.2.
