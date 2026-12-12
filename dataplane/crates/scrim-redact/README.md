# scrim-redact

The redaction core of scrim: every known secret value in a request bound for a model provider is
replaced by a deterministic placeholder, an independent guard re-checks the exact outgoing bytes,
and placeholders in streamed responses are restored where the tool policy allows. No HTTP, no
provider codecs, no policy files: the LLM proxy and the HTTPS tool proxy build on this crate.

Specs: `openspec/specs/redaction/spec.md` (the contract), design D2, D3, D4 and
D13.

## Public API

```text
Snapshot::build(Vec<Entry>, Arc<Keyring>, &Config) -> Result<Snapshot, BuildError>
  .protect(&[u8], &mut Workspace) -> Result<Protected, Error>   redact + guard, the outbound check
  .redactor() -> &Redactor    redact / redact_with / find_matches / max_match_len / engine
                              redact_turn_with (request bodies, with the segment cache)
                              / caches / clear_cache
  .guard()    -> &Guard       check(&[u8], &mut GuardScratch) -> Verdict   (with the verdict cache)
                              check_whole (no cache) / caches / clear_cache
  .resolver() -> &Resolver    resolve / meta / covering / substitute_into
  .report()   -> &BuildReport values, duplicates, short, rejected ids, patterns, engine,
                              shape_fallback ids
SnapshotHandle  new / store(Arc<Snapshot>) / load() -> Result<Arc<Snapshot>, Error::NotReady>
                / is_ready
Workspace, GuardScratch   per-request buffers: new / wipe
BlockRestorer   new / push(&Resolver, &dyn RestorePolicy, &str, &mut String) / finish / held_len
RestorePolicy   trait: allow(&EntryMeta) -> bool   (KeepAll, RestoreDisplay, any Fn(&EntryMeta) -> bool)
restore_text, placeholder_for, shaped_placeholder_for, percent_form, find_placeholders,
next_placeholder, json_escape_into
Entry (with_shape), EntryMeta, EntryId, RefSlug, ValueClass, SecretValue, PlaceholderKey, Keyring
Config, DetectorConfig, EntropyConfig, TransformConfig, EngineChoice, EngineKind
builtin_rule_names, default_off_rule_names, TRANSFORM_NAMES
Stats, Hit, Variant, B64Alphabet, Protected, GuardOutcome, GuardFinding, GuardView, Verdict,
Resolved, RestoreStats, ParsedPlaceholder, PlaceholderAt
Error { NotReady, InputTooLarge, Withheld(WithholdReason) }, WithholdReason, BuildError
```

Feature `oracle` keeps the pre-optimisation guard next to the real one and adds
`Guard::agrees_with_oracle`, for the fuzz targets; never enable it in production.

Thread safety: `Snapshot`, `Redactor`, `Guard`, `Resolver` and `SnapshotHandle` are `Send + Sync`
and used through `&self`. `Workspace`, `GuardScratch` and `BlockRestorer` belong to one request or
one content block. Build snapshots off the request path; a request loads one snapshot and keeps the
`Arc` to the end.

```rust
let handle = SnapshotHandle::new();
handle.store(Arc::new(Snapshot::build(entries, keyring, &Config::default())?));

let snap = handle.load()?;                 // Err(NotReady) until the first store: refuse
let sent = snap.protect(body, &mut ws)?;   // Err(_) means refuse; there is no fallback
forward(sent.bytes);
for f in sent.findings { audit_guard_intervention(f.entry, f.view) }
```

## How it works

**Variants (`variants.rs`).** Each value is compiled with the forms agents and their tools produce:
raw; JSON-escaped (minimal, `\/`, `\uXXXX` lower and upper case, PHP, Go and Gson HTML-safe, and
nested, see below); the stable inner base64 substring at byte offsets 0, 1 and 2, standard and
URL-safe; hex lower and upper; percent-encoding (`%2F`, `%2f`, form encoding, Python `quote`,
JavaScript `encodeURIComponent`). Duplicates are removed. Values below `min_len` (default 8) are
short: matched verbatim and in whole encodings only (the full base64 of the value alone, padded and
unpadded, instead of inner fragments). Values below `short_floor` (4) are matched as whole words
(below). Only empty values are rejected and reported.

**Case.** Every form but base64 is matched in any ASCII case, wherever its exact bytes would be,
inside longer words too: for `postgres`, `POSTGRES_PASSWORD` becomes the placeholder and
`_PASSWORD`, `PostgreSQL` the placeholder and `QL`. The guard reads values in any case, so before
this a request quoting a common value in other cases (a Claude Code request carries the whole
conversation) went to its repairs and was withheld past `guard_max_repairs`. Base64 keeps its case:
another case is other bytes. Patterns are kept lowercased, one per distinct lowercased string, each
with the forms it stands for; a match is reported for the form with exactly the matched bytes, else
the first form that takes any case, so two values equal but for case keep their own placeholders.

**Whole words (`words.rs`).** A value of one to three bytes is matched, in any ASCII case, raw,
JSON-escaped and percent-encoded, only where it stands alone: a form whose first byte is a letter
or digit needs one before it that is not (or the start, or the end of a `\n`, `\uXXXX` or `%XX`
escape), a form whose last byte is one needs one after it that is not (or the end). `abc` is
replaced in `"abc"` and `(abc)`, not in `fabric`. Bytes outside ASCII are boundaries. The words are
matched in the gaps between the other values' matches, before the detectors, and boundaries are
read from the input, so a word next to a replaced value is judged by that value's bytes. The guard
does not look for them (it would find them inside words), so they are the redactor's alone. Values
of 4 to 7 bytes keep substring matching: matched as words, their occurrences inside words would go
to the guard, which matches substrings, and bring back the refusals.

**Runs of multi-word values (`variants::fragment_forms`).** The guard finds any run of at least
half a value (at least `min_len`, at most 24 bytes) as a fragment. For a name that is the first
name and the space after it, which ordinary text repeats (a padded table column, `Firstname
Otherword`, `Firstname,` for `Firstname, Lastname`), and a conversation repeating a name went to
the guard's repairs and was withheld past `guard_max_repairs`. So for every value of several words
(printable, a space inside, `min_len` to 64 bytes) the redactor compiles, from every character
boundary, the shortest run of the guard's length short of the whole value, raw and in each
single-level JSON style, in any case (`Variant::Fragment`). They are pushed after every value's own
forms, so a value's own bytes win over a run with the same bytes. Matched leftmost and without
overlap they leave no run of that length behind. Both read the length from
`guard_tx::fragment_min`; the guard's matching is unchanged. Split fragments (shorter pieces that
together cover a value) stay the guard's.

JSON text inside a JSON string (tool-call `arguments`, a tool result holding `JSON.stringify`
output, an MCP text block wrapping JSON) escapes a value once per level. Each value is compiled
escaped two to `json_depth` (default 3, at most 4) times: `inner^k outer^(d-k)`, the inner levels
in any single-level style above, the outer levels in minimal, Go or Python escaping (one program,
the agent, writes the outer levels). A value with nothing JSON escapes adds no pattern; one with
only `"` and `\` adds one per level; the leak suite's password (all the symbols, ASCII) adds 15 at
depth 3, and with a non-ASCII letter 43. Other mixes, and every character as `\uXXXX`, are the
guard's: it unescapes to the same depth. Depth 3 covers `arguments` holding JSON that itself holds
a JSON string (Codex code mode `text(JSON.stringify(result))` of a tool result); 4 is allowed for
deeper tool chains at about 5 % more patterns. Measured on the bench sets (10, 1,000 and 10,000
secrets): 73, 6,641 and 65,832 patterns before, 87, 7,044 and 69,963 at depth 3 (+19 %, +6 %,
+6 %; the 10-value set was already split into two Teddy automata and still is). Redact throughput
on the 1 MB bench bodies, best of 40, moved within 0 to 13 % (machine noise is about as large);
on a body made only of nested tool turns, the third JSON view costs the guard about 15 %.

**Matching (`matcher.rs`).** Non-overlapping leftmost-longest over the raw bytes; the request is
never decoded or re-serialised. Two engines, byte-identical output, chosen by pattern count
(`engine_threshold`, default 256). Both report a candidate only where one of its forms matches:
a form that keeps its case (base64) is compared with the input, and when it does not match, the
longest shorter candidate at the same start is looked for with the input cut before the rejected
end, then the search goes on one byte later.

* Aho-Corasick. Teddy has no case-insensitive mode, so the automata hold the lowercased patterns
  and search a lowercased copy of the input (one pass per request, zeroed afterwards). Its SIMD
  (Teddy) prefilter only applies up to 64 patterns, and throughput falls about tenfold past that.
  Sets of up to 128 patterns use the crate's packed Teddy searcher directly, with its heuristic
  64-pattern limit lifted (one pass); larger sets of up to 256
  patterns, or CPUs without SSSE3, are split into automata of 64 whose matches are merged.
* Hash-window (D13). Every pattern of eight bytes or more is keyed by its first eight bytes. A
  first filter holds the five-byte grams at offsets 0 to 3 of every such pattern and is probed at
  every fourth input position only; a hit there checks the (up to four) eight-byte windows that
  can start a pattern containing that gram, each hashed and tested against a blocked Bloom filter
  (one word, two bits). A window hit is looked up in a prefix table pointing at the
  lexicographically sorted patterns with that prefix; the longest pattern that is a prefix of the
  input is the predecessor found by binary search, or one of its precomputed longest-proper-prefix
  ancestors. Grams, windows and the prefix table use the bytes with bit 5 cleared, which both
  cases of a letter share (free in the gram load's mask), and the order and prefix links are taken
  over those bytes; a candidate is then compared in ASCII case. Patterns shorter than eight bytes go
  to a small case-insensitive Aho-Corasick tier merged by the same rule.

A genuine placeholder already in the input (one that resolves) is copied byte for byte, so an
unchanged conversation prefix redacts to identical bytes and prompt caching keeps working.

**Values inside other values.** A value can lie inside a longer one: LocalStack's `test`
credentials inside an API key `sk-test-...`. In the forms the redactor compiles the longer value
wins (leftmost-longest), but in a form only the guard decodes (hex wrapped at 60 columns, `xxd`,
`hexdump -C`, a truncation) the redactor finds just the shorter one, and replacing it cuts the
longer value apart: no whole value, and no half of one, is left for the guard, and the rest of the
key goes out. At build, `enclosures` finds every value that lies inside another (raw with ASCII
case ignored, raw inside another's hex form, or in hex form inside another) and the bytes that can
border it there: the longer value's neighbouring bytes, in both cases, rot13 and rot47, and line
breaks and escape ends or starts. Around a match of such a value, unless both bytes next to a raw
or JSON-form match are outside those sets (prose, identifiers), the redactor runs the guard's
decoders (`Guard::spans`) over its input, 24 bytes per byte of the longer value plus 256 to each
side, windows joined where they meet. A value found there that overlaps the match and reaches past
it is replaced whole with its own placeholder (`Variant::Enclosing`, the whole pass is redone with
those spans). Sets without nested values never take this path. With `test` nested in a key,
single-threaded `protect` on the 1 MB reference bodies (805 matches of `test`) takes 13 % (1,000
values) and 19 % (10,000) longer than with `test` alone, and 1.8 and 2.1 times as long when every
match borders bytes of a possible encoding.

In `protect`, bodies of at least `parallel_min_bytes` (512 KiB) are matched on up to
`parallel_threads` (4) scoped threads: each region runs its own cursor, the region lists are
stitched (a cursor from the last match's end runs until it meets a match the next region also
found), and seeks past genuine placeholders resync the same way. The output is byte for byte what
one thread produces; `redact` and `redact_with` stay on the calling thread.

**Placeholders (`placeholder.rs`).** `⟦scrim:<slug>:<vv><tag>⟧`, slug `[a-z0-9-]{1,48}`, `vv` the
key version in two hex digits, `tag` the first 8 bytes of
`HMAC-SHA256(key, "scrim-placeholder-v1\0" || value)` in hex. A placeholder that replaced
another ASCII case of the value carries the case before its closing bracket: `.u` (every letter
upper case), `.l` (every letter lower case) or `.<hex>`, up to 16 lowercase hex digits, the last
not `0`, naming the letters flipped from the stored value (letter `i` is bit `i % 4` of digit
`i / 4`); `POSTGRES` for `postgres` becomes `⟦scrim:db:01...⟧` with `.u` before the `⟧`, and
resolves to `POSTGRES`. The case is read through the matched form (JSON and percent escapes
decoded; hex and base64 forms take none), a flip past the 64th letter is not written (that
placeholder resolves to the stored case), and a suffix naming letters the value does not have
does not resolve. A value with a format-preserving placeholder gets its bracket placeholder with
the suffix for another case. At most 96 bytes. Inert in JSON, shell words, YAML and Markdown. The
percent form `%E2%9F%A6scrim:<slug>:<vv><tag>%E2%9F%A7` (at most 108 bytes) is the ASCII
spelling for header values and URLs; parsing, resolution, the
restorer and `next_placeholder` accept both, and a value restored for a percent-form placeholder
is percent-encoded. The resolver indexes the tags of every retained key, so
placeholders from before a rotation keep resolving; acceptance compares tag and slug in constant
time.

**Format-preserving placeholders (`shape.rs`).** An entry built `with_shape(true)` (a credential
whose client checks the token's shape) gets a placeholder that keeps the value's known prefix
(`ghp_`, `AKIA`, `xoxb-`, ... from `PREFIXES`), its length and its alphabet, or a JWT with an
`alg: none` header. It is still a keyed HMAC of the value, never passes a GitHub token checksum,
and is resolved like the bracket form. A value with no usable shape (under 16 or over 1,024 bytes,
fewer than 64 drawn bits, not visible ASCII), or a display value, keeps the bracket form and is
listed in `BuildReport::shape_fallback`. The Go control plane computes the same function
(`internal/placeholder`, vectors in `internal/placeholder/testdata/shaped.json`).

**Guard (`guard.rs`).** Shares no matching code with the redactor and works the other way round:
it decodes the bytes into views and searches the raw values there, ASCII case-insensitively. Views:
raw, JSON-unescaped once, twice and up to `json_depth` times, percent-decoded, every base64 run
(both alphabets, joined across line breaks) at all four alignments, every hex run (any case) at
both alignments, plus the transform views below (`GuardView` names each). Values are indexed by
five-byte grams at offsets 0 to 3, so only every fourth position of a view is probed; a probe folds
bit 5 of every byte and tests a blocked Bloom filter (one word, two bits, about 16 bits per gram)
before the exact, case-insensitive check. Exact necessary conditions keep the cost down: one pass
builds bitmaps of base64 and hex characters, from which runs of eleven base64 characters and sixteen
hex digits are found by shift-and, so other text is never walked byte by byte; runs whose character
classes cannot hold any value's encoding are not decoded; each run is decoded once into its bit
stream and the other alignments are read from it at a bit offset; values containing a backslash
(which only the raw bytes show) are found from the backslash positions the JSON pass records; and
the second JSON view and the URL view are only scanned near decoded units, within the longest value
containing a byte those units produced. A further round of JSON unescaping is skipped only when no
escape of the previous view decodes to a byte a value contains and, before the last round, none
decodes to a backslash or is a `\u` whose hex digits are cut short by one: those spell the next
round's escapes (`\u005c\u0075\u0030\u0030\u0030\u0030` is `\u0000`, though no value holds `\`, `u`
or `0`). Bodies of at least `parallel_min_bytes` (512 KiB) are split into up to `parallel_threads`
(4) regions checked on scoped threads, with region ends where no base64 run can cross; the verdict is the same as on one
thread. Findings are mapped back to the outgoing bytes and replaced with the value's placeholder;
the repaired body is checked again and repaired again, up to four rounds. A value still present
after the last round is reported with its byte range (`GuardScratch::incomplete`): the LLM proxy
withholds the JSON string that holds it, every other caller withholds the request. More findings
than `guard_max_repairs`, counting only segments no earlier body repaired (`GuardScratch::repairs`),
are a warning under `OnLimit::Repair` (the default) and withhold the request under
`OnLimit::Refuse`. The guard as it was before these optimisations is kept
as a test oracle (`guard_oracle.rs`, feature `oracle`), except that it unescapes every JSON round up
to the depth while escapes remain: property tests and the `guard` fuzz target check that both reach
the same verdict, repaired bytes and findings.

**Transforms (`guard_tx.rs`, `guard_extra.rs`).** The guard also reads what an agent's own tools
make of a value (`rev`, `tr`, `base32`, `xxd`, `od`, `fold`, one-line scripts). Two kinds:

* Forms indexed next to each value, found by the ordinary scan of every view at no cost per
  request: the value reversed, rot13 and rot47, its inner base64 forms at offsets 0 to 2 (base64
  of base64), with `base85` its inner Ascii85, Z85 and RFC 1924 forms at the four alignments, and
  with `confusables` its ASCII skeleton when it holds `0`, `1`, `I` or `|`.
* Decoded views of the once-unescaped bytes, scanned with the guard's own matcher: separated
  units (spaced or separated characters, character and byte lists, decimal and `0x` bytes, runs of
  `\x41`, `\101`, `&#65;`, `&#x41;`, `%2541`), byte dumps (`xxd`, `xxd -p`, `hexdump -C`, `od`),
  base32 and base32hex, fragments (a run of at least half a value or of its reversal, at least
  `min_len`, at most 24 bytes), and the same views over a text document sent as a base64 data URL.
  `guard_extra.rs` adds look-alike Unicode (`confusables`: NFKC, Unicode confusables for Cyrillic,
  Greek, Armenian and Latin, tag characters, invisible characters dropped, read as the ASCII
  skeleton), values spelled out as NATO, digit and symbol words (`spelled-out`), pieces of at
  least `min_len` that together cover all of a value but its last 7 bytes, from two or more
  places of one request (`split-fragments`), and gzip, zlib, zstd, brotli or raw deflate streams
  in base64 runs (`compressed`), inflated within 64 MiB per request, whose text gets every view;
  a value found there replaces the whole run.

`TransformConfig` switches the optional ones by the names in `TRANSFORM_NAMES`
(`redaction.guard.enable` and `redaction.guard.disable`): `confusables`, `spelled-out` and
`split-fragments` are on by default, `base85` and `compressed` off. The reversal, rot, base32,
dump, unit and fragment decoders are always on.

The decoders only look at positions their class bitmaps allow: a `Char` run cannot start within
thirteen bytes of three word bytes in a row, a quoted, decimal or `0x` run within nine of seven, a
dump only at a hex digit or space after a line break, quote, `=`, `:` or tab, a base32 run only on a
run of thirteen or more letters, digits and joined line breaks without a lower-case letter. `guard_tx_ref.rs` keeps the
byte-by-byte decoders and property tests check that both produce the same runs. On bodies split
over threads the decoders and the fragment search run on threads of their own. The confusables
decoder only decodes runs around a non-ASCII look-alike (text without one costs one test per eight
bytes), the spelled-out decoder only starts from a NATO word or a rare digit word found by one
automaton, and the compressed decoder only from a base64 run whose bytes start a known stream.

**Verdict cache (`guard_cache.rs`).** `Guard::check` cuts bodies of 32 KiB and more into segments at
`X},{Y` (`X` one of `"`, `]`, `}`; `Y` one of `"`, `}`; no `|`, colon and space, or `\u` escape on the line
before), where no occurrence in any view can cross, keeps the BLAKE3 hash of each segment of a body
it found clean (at most `guard_cache_entries`, 65,536 by default, least recently used out), and
checks only runs of segments it has not seen. Segments are hashed in runs of about eight (a segment
ends a run by its length and last bytes, so runs regroup the same way after a change), and only the
segments of a run not known whole are hashed one by one; a body with no run known holds its runs
and only its last run's segments, so first sight hashes each byte about once. Any finding runs the
whole check, which decides. The module documentation gives the argument per view;
`guard_cache_tests.rs` checks that cached and whole checks agree on next turns. A set with a value
(or indexed form) containing `,{` does not cache. With `split-fragments` on, new segments holding a
piece of a value too short to count alone send the body to the whole check, and a segment holding
one is never cached, since a piece in an old segment could complete it. The cache belongs to the
`Guard`, so a new snapshot starts empty, and it holds hashes only, never values or request bytes.
`guard_cache_entries` 0 turns it off; the data plane only switches it on or off
(`redaction.guard-cache`). `check_whole` skips the cache and `clear_cache` empties it (benchmarks of
a first request).

**Redactor segment cache (`redact_cache.rs`).** `Redactor::redact_turn_with`, the entry point for
request bodies (the other entry points neither read nor fill the cache), cuts bodies of 32 KiB and
more at `X},{Y`, copies segments it replaced nothing in before (found by a 64-bit probe, confirmed by
BLAKE3) and redacts runs of the others as one piece each: matches first, then the detectors per
segment, skipped where the hash of the matched output and its placeholder positions says they found
nothing before. A body none of whose segments is known is redacted whole in one pass, and its
keys are made from the hits. A cut is not used within a rule's longest match after an anchor of a
rule whose pattern can match `,` or `{` (found by parsing the patterns), near an AWS key id or
within 16 KiB after a private key header. Off for sets with a pattern containing `,{`, entropy or encoded forms,
format-preserving placeholders or nested values, and with `redact_cache_entries` 0.
`redact_cache_tests.rs` checks segments, cold and warm cache against the whole body.

**Detectors (`detect.rs`).** Fallback pattern rules for secrets no store knows, run only over the
bytes between exact matches: over 60 named rules (`builtin_rule_names`), among them AWS access
keys, GitHub (classic and fine-grained), GitLab, Anthropic, OpenAI and other model providers,
Slack, Stripe, Google, Azure, npm and PyPI tokens, database URL passwords, JWTs and private key
blocks (including JSON-escaped and truncated). Each is found by literal anchors and validated by
an anchored regex with token boundaries. `generic-secret-assignment` is off by default
(`default_off_rule_names`). `DetectorConfig::encoded` also runs the rules over decoded base64,
hex and percent-encoded runs, and an entropy detector is available; both are off by default.
Detector placeholders use the slug `det-<rule>` and never resolve.

**Restorer (`restore.rs`).** One `BlockRestorer` per content block. It emits everything that can no
longer be part of a placeholder at once and holds back at most `MAX_PLACEHOLDER_LEN - 1` bytes.
Credentials are never offered to the policy and never restored; `Resolver::substitute_into` is the
explicit primitive for injection at the network edge.

## Limitations

* Values shorter than 4 bytes are matched only as whole words, only raw, JSON-escaped and
  percent-encoded, and only by the redactor: the guard does not check them. Values shorter than
  `min_len` are not found inside longer base64 streams.
* Runs of a value are compiled only for values of several words of at most 64 bytes; runs of
  other values, reversed runs and split fragments are left to the guard.
* Case variants are matched by the redactor in every form but base64; the base64 or hex of a
  case variant is left to the guard, and the guard's repairs restore to the stored case.
* Base64 or hex of a JSON-escaped form (a base64-encoded JSON file holding the value with a
  quote) is not compiled, and the guard does not JSON-unescape decoded base64.
* JSON nested more deeply than `json_depth` is not unescaped further, and backslashes written just
  before an escaped value pair with its own and count as a level. Set `json_depth` 4 for deeper
  tool chains.
* The guard folds ASCII case, and look-alike Unicode only with `confusables` on. It does not
  decode lower-case base32, spelling in other languages, ciphers beyond rot13 and rot47, or
  fragments shorter than `min_len`; compressed data and the base85 family only with `compressed`
  and `base85` switched on. A value split across requests is not found (each request is checked
  on its own). [docs/limitations.md](../../../docs/limitations.md#redaction) lists what this
  means for users.
* `aho-corasick` keeps its own copy of patterns that this crate cannot wipe. Pattern bytes owned by
  this crate and all values are zeroed on drop.

## Benchmarks

`cargo bench -p scrim-redact` (criterion). Conditions mirror `bench/redact-bench`: sets of 10,
1,000 and 10,000 secrets with all variants, bodies of 100 KB, 1 MB and 4 MB with one hit per 4 KiB
or none. `SCRIM_REDACT_GOFIX=<dir>` runs on the Go generator's fixtures instead. The bench also
prints p50/p99 of redact, guard and `protect` per request (1 MB bodies;
`SCRIM_REDACT_LATENCY_SIZES=100k,1m,4m` for all sizes) and of restoration per chunk.
`SCRIM_REDACT_THREADS` overrides `parallel_threads` and `SCRIM_REDACT_LATENCY_RUNS` the 300 runs
per cell.

The bench does not clear the guard's verdict cache, and its bodies have segment cuts, so since the
cache was added its guard and `protect` times after the first run of a body measure the cached
path. The reference run below predates the cache. For first-sight times, the scrim-llm latency
report (`cargo bench -p scrim-llm --bench latency_report`) clears the cache before every sample and
also measures an agent's next turn; [docs/performance.md](../../../docs/performance.md) has its
numbers.

Reference run: Intel Xeon W-2295 (18 cores, 3.0 GHz), rustc 1.100.0, `json_depth` 3 (87, 7,044 and
69,963 patterns), on a shared machine with other load (load average about 5 during the runs), so
numbers carry noise, p99 most of all. Single-thread runs are pinned to one core whose hyperthread
sibling was the least busy; four-thread runs to four such cores. Redact throughput (criterion
median, auto engine, hits / clean):

| set | 100 KB | 1 MB | 4 MB |
| --- | --- | --- | --- |
| 10 (packed Teddy) | 1.91 / 2.05 GiB/s | 1.79 / 1.80 GiB/s | 1.77 / 1.71 GiB/s |
| 1,000 (hash-window) | 1.07 / 1.05 GiB/s | 1,016 / 1,015 MiB/s | 1,011 / 1,020 MiB/s |
| 10,000 (hash-window) | 1,024 / 1,042 MiB/s | 932 / 955 MiB/s | 923 / 884 MiB/s |

`protect` per 1 MB request, p50 / p99 in ms, 300 requests per cell (hits / clean):

| set | one thread | four threads (default) |
| --- | --- | --- |
| 10 | 3.11 / 3.56, 3.16 / 3.62 | 1.87 / 3.71, 1.63 / 2.43 |
| 1,000 | 4.20 / 4.85, 4.03 / 4.60 | 2.38 / 4.43, 2.19 / 3.75 |
| 10,000 | 4.43 / 5.06, 4.53 / 5.20 | 2.37 / 4.85, 2.26 / 4.20 |

Of a single-thread `protect` on 1 MB, the redactor takes about 1 ms and the guard 3.1 to 3.5 ms.
Restore per chunk p99: 0.25 to 0.36 µs.

Against the performance spec: restore per chunk is far inside its 50 µs budget. With the default
four threads, the redact + guard budget is met: at 1,000 secrets p99 3.8 to 4.4 ms against 5 ms,
at 10,000 secrets 4.2 to 4.9 ms against 10 ms. On one thread it is met at 10,000 and just met at
1,000 (4.6 to 4.9 ms). Under heavier machine load (15 and more) p99 at 1,000 secrets can go past
5 ms, mostly from thread wake-up latency. Task 2.0's 500 MB/s at 10,000 secrets is met on every
body size (880 MiB/s and up).

## Fuzzing

```sh
cd dataplane/crates/scrim-redact/fuzz
cargo +nightly fuzz run engines  -- -max_total_time=300   # AC and hash-window agree
cargo +nightly fuzz run variants -- -max_total_time=300   # encoded values never leave protect()
cargo +nightly fuzz run guard    -- -max_total_time=300   # repairs leave nothing, no panics
cargo +nightly fuzz run restore  -- -max_total_time=300   # chunked restore equals whole, no credential
cargo +nightly fuzz run shaped   -- -max_total_time=300   # shaped placeholders keep their shape
```

`fuzz/seeds/<target>` holds seed inputs built from the recorded provider fixtures and the leak
suite's scenarios (`tests/fuzz_seeds.rs`; rewrite them with `SCRIM_FUZZ_SEEDS=update cargo test -p
scrim-redact --test fuzz_seeds` after changing a fixture or a target's input format).
`fuzz/regressions/<target>` holds earlier findings, each also a unit test. CI reads both after the
persistent corpus; locally, `scripts/fuzz.sh run rust scrim-redact guard 300` from the repository
root does the same, or `cargo +nightly fuzz run guard corpus/guard seeds/guard regressions/guard`.
A finding goes under `regressions` with a name saying what it found
([leak-assurance.md](../../../docs/leak-assurance.md#fuzzing)).
