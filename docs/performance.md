# Performance gate

How a pull request is held to scrim's request-path performance, how each release measures and
publishes its latency against the targets of the [performance spec](../openspec/specs/performance/spec.md),
and how to read and reproduce the numbers.

There is no dedicated quiet machine, so nothing here compares a time with a fixed number. A pull
request is compared with its base, both built and measured in the same job: first by work
(instructions, allocations), which does not depend on the machine, then by time, base and head
alternating so that the machine's noise lands on both. Absolute latencies are measured at release
and reported against the targets; they do not gate.

## Summary

The shipping matcher hashes each 8-byte window, so throughput stays near constant as the secret set
grows (design D13). The performance spec targets p99 added
latency under 5 ms for a 1 MB body with 1,000 secrets and under 10 ms with 10,000, and under 50 µs
per streamed chunk. A pull request that changes the data plane is compared with its base in the
same job: it fails when a hot path executes more instructions or allocates more than the base, or
runs slower than the base with high confidence in interleaved timing rounds. Each release measures
the absolute latencies against the targets and publishes them; they do not gate. An agent's
next request resends the whole conversation, so the guard, the redactor and the codec plan keep
hashes of what they already went through (never bytes or values) and only the new parts are
parsed, redacted and checked: the request targets apply to that next-turn measurement. On a loaded
reference runner it takes about 7 ms at p99 with 1,000 secrets, so the 5 ms target is not met
reliably there. A 1 MB body seen for the first time takes 10 to 27 ms
([limitations.md](limitations.md#implementation)).

Each release attaches the numbers measured for it: `scrim_<version>_results_latency-report.md` and
`.json` (every measurement against its target, with the machine it ran on),
`scrim_<version>_results_latency-trend.md` and `_work-trend.md` (the change against the previous
release in latency and in instructions and allocations per operation) and
`scrim_<version>_results_redact-bench.txt` (redaction throughput for 10, 1,000 and 10,000 secrets
at 100 KB, 1 MB and 4 MB). The multi-replica load test at 1,000 concurrent streams
is described in [state-and-observability.md](state-and-observability.md#load-test).

The data plane language was picked by [`bench/redact-bench`](../bench/redact-bench/), which ran the
same prototype redactor and stream restorer in Go and Rust; its tables are in
[results/summary.md](../bench/redact-bench/results/summary.md). Those are numbers for the prototype, a
plain Aho-Corasick matcher, not for the shipping engine.

## Pull request gate

The workflow `.github/workflows/perf.yaml` runs one job, "Performance against the base", on a
GitHub-hosted runner when a pull request changes `dataplane/`, `scripts/perfgate/` or the
workflow, and on every such push to main. It runs `scripts/perfgate/compare.sh`:

1. The head is the commit the pull request merges as (GitHub's merge ref); the base is its first
   parent, the branch it merges into. A change that landed on main after the branch was cut is in
   both and cancels out.
2. The base's `dataplane/` is exported, and the head's workload is put into it:
   `crates/scrim-llm/benches/hot_paths.rs`, `benches/workload/` and
   `crates/scrim-redact/testdata/fixtures.rs`. Both builds run the same operations on the same
   bytes; only the code under test differs.
3. Both are built with the bench profile, which is the release profile (fat LTO, one codegen
   unit): the code that ships.
4. Every row is counted under Cachegrind, once per side, as below.
5. Both builds are timed in rounds (10 by default), base and head alternating, the order swapped
   every round.
6. `go run ./scripts/perfgate compare` writes the report, which is the job summary and an
   artifact (`perf`) with the raw counts and samples, and fails the job on a regression.

When the base does not resolve (a first commit, a checkout without it) or does not build with the
head's workload (the workload uses an API the base does not have yet), the report says so and the
job passes: there is nothing to compare with.

### The rows

`benches/hot_paths.rs`, each row one operation with the production engine (the `scrim-redact`
redactor and guard behind the LLM proxy, default configuration):

| Row | Operation |
| --- | --- |
| `request/<secrets>/1MB/<clean\|hits>` | `outgoing::prepare` on a 1 MB body seen for the first time (every cache emptied first: guard verdicts, redactor segments, codec plans), 10, 1,000 and 10,000 secrets |
| `turn/<secrets>/1MB` | `outgoing::prepare` on an agent's next turn right after the turn before it, which was sent with every cache empty (the caches hold that turn, `cache_control` moved, one exchange added) |
| `protect/<secrets>/1MB/<clean\|hits>` | `Snapshot::protect` on a first-sight 1 MB body (redaction and guard, split over threads, their caches emptied first) |
| `redact/<secrets>/1MB` | Single-thread `Redactor::redact` over a first-sight 1 MB body with hits |
| `overhead/passthrough/1MB` | The proxy's own work (codec plan, segmenting, copying) with a pass-through engine |
| `stream/1000/2000-events` | Restoring a 2,000-event Anthropic stream chunk by chunk |
| `websocket/1000/4KB` | One 4 KB Realtime client message through `websocket::prepare_message` |

The secret sets and bodies come from `scrim-redact/testdata/fixtures.rs`, the Rust port of the
`bench/redact-bench` generator, with fixed seeds.

### Work: instructions, allocations, bytes

For each row, `hot_paths count ROW` builds the row's state, runs the operation once to warm up,
then once more between two Valgrind client requests that start and stop Cachegrind's
instrumentation (`valgrind --tool=cachegrind --cache-sim=no --instr-at-start=no`), so the count is
the operation's instructions and nothing of the setup. The bench's global allocator (the system
allocator, which the data plane uses, with two counters) counts the heap allocations and the bytes
requested during the same run.

These counts depend on the code and the bytes, not on the machine's load or clock. Repeated runs of
the same build agree within 0.08% on a hosted runner and within 0.22% on a shared workstation (the
streamed chunk row, whose restorer uses hash maps with random seeds; every other row within
0.03%), and
allocations and bytes do not change at all. The thresholds in
`dataplane/crates/scrim-llm/benches/compare.json` sit just above that:

- instructions: a row fails when the head executes more than 1% more than the base;
- allocations and bytes: more than 2% and more than 4 allocations or 64 KiB, so a row with a
  handful of allocations does not fail on one more.

The design of the change that introduced the gate
(`openspec/changes/archive/2026-12-14-perf-gate-merge-base/design.md`) records the measurements behind these numbers.

### Time, interleaved

`hot_paths time` runs every row for a fixed number of samples (11 for the 1 MB first-sight rows, up
to 501 for the WebSocket message) after two warm-up runs, and prints every sample. The job runs it
for base and head alternately: AB, BA, AB and so on. For each row and round, each side's median is
taken; the ratio head/base is the median of the head's round medians over the median of the
base's. Its 95% interval comes from a paired bootstrap over the rounds (10,000 resamples with a
fixed seed, so the report is reproducible): a round of the base stays paired with the round of the
head run next to it, so a slow spell of the machine moves both.

A row fails on time only when the whole interval is above 1.10: slower by more than 10% with high
confidence. The p99 ratio, over every round's samples pooled, is reported with its interval and
never fails a row: on a shared virtual machine the tail is the hypervisor's, and telling a 10%
change in it apart needs far more samples than a pull request job has time for.

Time catches what instruction counts cannot see: cache misses (a 10,000-secret automaton costs
more per byte than its instruction count says), memory layout, contention between the guard's
worker threads, system calls.

### Reading the report

The report has two tables. Work per operation: instructions at the base and the head with the
change, allocations and bytes at both, and the verdict (`same`, `improved`, `REGRESSED` with the
counts that grew, `new` or `gone` for rows only one side has). Time: each side's median, the ratio
and its interval, the p99 ratio and its interval, and the verdict.

### Accepting a regression

Some changes have to do more work: a new detector, a decoder the guard did not have. Explain the
cost in the pull request and add the `perf:accepted` label; the comparison runs again, reports
every regression, and passes. Removing the label runs it again and fails it again.

### What the gate does not catch

- Changes below the thresholds. Several of them in a row add up; the release's work trend (below)
  shows the drift against the previous release.
- A time regression under 10%, or one that needs more samples than the job takes to show.
- Anything outside the rows: proxy plumbing (hyper, TLS, sockets), the tool proxy's HTTP path,
  the control plane. The WebSocket socket round trip is measured only by the release's latency
  report.
- Parallel scaling: Valgrind runs threads one at a time, so the counts add the guard's worker
  threads' work and say nothing about how well it spreads over cores. The timing comparison does.
- Differences between CPUs: both sides run on the same runner, so a change that is faster on the
  runner's CPU and slower on another is measured on the runner's.

## Latency report

The release measures absolute latencies with `dataplane/crates/scrim-llm/benches/latency_report.rs`
on ho-z10, the reference runner, and publishes them. A value with a target in
`dataplane/crates/scrim-llm/benches/targets.json` is shown as met or missed. Nothing here fails a
release: one run on a shared machine cannot tell a slower build from a busy machine, which is what
the pull request gate is for.

| Section | Measurement ids | What it is |
| --- | --- | --- |
| Proxy overhead, pass-through engine | `proxy_overhead/passthrough/<size>` | What the LLM proxy adds on its own for Anthropic Messages bodies of about 100 KB, 1 MB and 4 MB |
| Proxy overhead, production engine | `proxy_overhead/engine/<size>` | The same with the production engine wired in (1,000 secrets, hits), less the time spent inside its redactor and guard |
| Added request latency, first sight | `request/<secrets>/<size>/<hits\|clean>` | `outgoing::prepare` with the production engine on the redaction benchmark's bodies, the caches (guard verdicts, redactor segments, codec plans) cleared before every sample |
| Added request latency, next turn | `turn/<secrets>/1MB` | `outgoing::prepare` on an agent's next request right after the previous one |
| Redaction core | `core/protect/<secrets>/1MB/<hits\|clean>`, `core/redact_throughput/<secrets>/1MB`, `core/restore_chunk` | `scrim-redact` on its own: `Snapshot::protect`, single-thread redaction throughput, `BlockRestorer` per chunk |
| Streamed chunks | `chunk/engine` | Time added per chunk while the proxy restores a 20,000-event stream |
| Metrics overhead | `request/1000/1MB/hits/metrics`, `chunk/engine/metrics` | The request and chunk paths with metrics on |
| WebSocket messages | (report table) | A 4 KB Realtime event through the proxy to a fake provider, against the same round trip direct |

Every measurement runs in rounds (5 by default); each round computes the nearest-rank p50 and p99
of a fixed number of samples, and the reported value is the median over the rounds. On Linux, a
sample during which the measuring thread waited more than 50 µs for a CPU (its run-queue delay in
`/proc/thread-self/schedstat`) is dropped and counted; a round with more than half its samples
dropped keeps them all and is reported as busy, so a saturated machine shows as busy rounds and
high numbers.

The spec's added latency targets (5 ms for 1 MB with 1,000 secrets, 10 ms with 10,000) apply to
the next-turn measurement, which is what an agent sends: every request of a conversation repeats
the ones before it. Three caches keep that request from doing the previous one's work again: the
guard's verdict cache, the redactor's segment cache and the codec plan cache (below). In #183's
runs on ho-z10, with the guard's cache only, it took 3.9, 4.6 and 5.5 ms at the median and 4.7,
6.8 and 7.8 ms at p99 for 10, 1,000 and 10,000 secrets. On a Xeon W-2295 workstation, pinned to
one core and measured against the same code without the redactor and plan caches, the next turn
went from 3.3, 3.8 and 4.2 ms to 2.0, 2.2 and 2.6 ms at the median (p99 3.7, 4.2 and 4.8 ms to
2.1, 2.5 and 3.0 ms). On ho-z10 the first run with the caches measured p99 6.9, 7.0 and 8.4 ms
while the runner ran 1.45 times slower than its reference, about 4.8 ms at 1,000 secrets once that
is taken out, so the 5 ms target holds on a quiet runner and not yet with margin on a loaded one.
A body seen for the first time goes through every guard decoder: 7.6 to 21 ms at the median on
ho-z10 before #188 (24 to 29 ms before the [decoder prefilters](#guard-decoder-prefilters)),
against the 40 ms request and 30 ms protect targets; with 10,000 secrets the targets are 60 and
45 ms, because the guard transforms #188 turned on by default cost the most there. Filling the
caches is paid by the first request: one BLAKE3 pass over the body for the redactor's keys and
the search for its cuts, and the codec plan's hashes, against a guard that hashes a first-sight
body about once instead of segment by segment. On the gate's Cachegrind counts that is 2.4 to 5.1%
more instructions on the `request` rows than without these caches (about 6 M per MB on a clean
body, 8 M with hits; the plan cache and the guard about cancel out); in time the same rows run 0.97
to 1.03 times as long on the workstation and 1.03 to 1.08 on the gate's runner, inside its 1.10.
The next turn takes 0.56 to 0.69 times as long and 32% fewer instructions. Without the redactor's
cache the `request` rows would be within 0.5%, and the next turn would take 0.72 to 0.75 times as
long on the workstation: a byte skipped on the next turn has to be hashed when it is first seen,
and only the guard's pass was there before.
[limitations.md](limitations.md#implementation) lists this.

### Trend against the previous release

The release job `results-trend` compares the release with the newest published release before it,
as two reports:

- `latency-trend.md`: every latency report value against the previous release's JSON, with the
  change. Both are single runs on a shared runner, so read it as a trend.
- `work-trend.md`: `scripts/perfgate/compare.sh` against the previous release's tag, counts only:
  the instructions, allocations and bytes of every row, which drift slowly when many small
  changes each pass the pull request gate.

The previous release's JSON is used only after cosign verifies its `checksums.txt` against the
release workflow's identity and the file matches its line there, the same steps as
[install.md](install.md#check-the-published-results). Releases up to 1.4 published it as
`latency-gate.json`, which the lookup still reads.

## Guard verdict cache

LLM APIs are stateless, so an agent's next request resends the whole conversation, and most of a
1 MB body is bytes the guard checked one request earlier. The guard splits the outgoing bytes into
segments where no occurrence of a value can cross (between two JSON objects, `X},{Y` with `X`
closing a value and `Y` opening an object's body, and no dump line's ASCII column reaching over
the boundary), keeps the BLAKE3 hash of every segment of a body it found clean, and on the next
body checks only the segments it has not seen, each run of new segments as one piece. A finding
anywhere falls back to checking the whole body, so verdicts, repairs and findings are the same as
with the cache off; property tests check that on generated conversations with values hidden in the
new turn, split across the boundary to the old one, and in every encoding the guard decodes
(`guard_cache_tests.rs`).

The split-fragments transform joins short pieces of a value from anywhere in one request, so a
piece in an old segment can complete pieces in new ones. When the new segments hold any piece too
short to count alone, the guard checks the whole body instead and caches none of that body's
segments. A conversation that carries such a piece is therefore checked whole on every turn, with or
without the cache.

The cache holds hashes only, never bytes or values: at most 65,536 per redaction set (about 3 MB),
least recently used first out. It belongs to the snapshot, so any change to the values (and any
new snapshot push) starts an empty one. A set with a value containing `,{` cannot have its
occurrences confined to a segment, and its guard does not cache. Bodies under 32 KiB are checked
whole. `redaction.guard-cache: false` turns it off ([configuration.md](configuration.md#redactionguard-cache)).

Hashing a few kilobytes at a time runs BLAKE3 at a fraction of its speed on tens of kilobytes, so
the cache hashes runs of about eight segments first. A segment ends a run when its length and last
16 bytes say so (or the run reaches 64 KiB), so the same segments group the same way wherever the
body changed before them, and a run's ends are cuts like any other. Only the segments of a run not
found whole are hashed and looked up one by one, so a new turn still has only its new segments
checked. A body with no run known (first sight) is held as its runs, and only the segments of its
last run, which ends where the body does and which the next turn extends, are hashed and held one
by one: first sight hashes each byte about once, a little less than hashing every segment did. A
next turn that edits a run other than the last has all of that run's segments checked again. On
the next-turn measurement the guard takes about 0.55 ms on the workstation (finding the cuts,
BLAKE3 over the runs, the new segments).

## Redactor segment cache

The LLM proxy redacts request bodies through `Redactor::redact_turn_with`, the only entry point that
reads or fills this cache; `Redactor::redact`, `redact_with` and `Snapshot::protect` redact whole
and pay nothing for it. The redactor cuts a body at the same kind of boundary (`X},{Y`, without the guard's dump-column
rule) and keeps the hash of every segment in which it replaced nothing; a later body copies those
segments as they are and redacts the rest. A segment with a replacement is never remembered by its
bytes. Redacting the segments one by one gives the bytes redacting the body whole gives, provided
no compiled pattern contains `,{` (otherwise the set does not cache) and no detector match can
cross the cut: a rule whose pattern can match a `,` or a `{` (today the database URL password, found
by parsing each rule's regular expression at build) rules out cuts within its longest match after
one of its anchors, and so do an AWS access key id within the window its secret is searched in and
a private key header within 16 KiB. The entropy detector and the encoded forms read runs without an
anchor and turn the cache off, as do format-preserving placeholders and values that lie inside
other values. `redact_cache.rs` gives the argument per rule; property tests check that segments,
the cold cache, the warm cache and the whole body produce the same bytes and report the same hits
in the same order (`redact_cache_tests.rs`), including values, tokens, URLs, key blocks and
placeholders on both sides of a cut.

A segment's 64-bit probe (its length and its first and last 32 bytes, mixed) is looked up before
it is hashed, so a segment the cache never held (a new one, or one with a replacement) costs no
BLAKE3 hash. Segments with replacements still save the detectors, which take more than half of the
redactor's time: their matches are replaced first, and the hash of that output together with where
its placeholders sit says whether the detectors found nothing over it before. That output holds
placeholders, not values, like the bytes the guard hashes. The redaction benchmark's bodies hide a
value in every tool result, so about three quarters of a next turn's bytes are in segments with a
replacement; there the redactor takes about 1.5 ms per MB instead of 2.

A body none of whose segments the cache knows (the first request of a conversation, or the first
after a snapshot change) is redacted whole in one pass, with no first-phase buffer. The keys the
next turn looks up are made afterwards from the hits: the hash of each segment without one, and for
each segment with only values replaced, the detector key of its first-phase output, which is the
input with those placeholders. First sight therefore adds finding the cuts and one BLAKE3 pass
over the body, and the tables are flat, so remembering a segment allocates nothing.

Both sets hold hashes and probes only, at most 65,536 entries each per redaction set, dropped with
the snapshot. Bodies under 32 KiB are redacted whole. `redaction.redactor-cache: false` turns this
cache and the plan cache off ([configuration.md](configuration.md#redactionredactor-cache)).

## Codec plan cache

The codec's plan (which spans of a request stay verbatim: signed thinking, redacted thinking, binary
parts) needs a strict parse of the whole body, about 1 ms per MB. A message's plan depends on its
bytes only, so the LLM proxy remembers runs of elements of the request's `messages`, `system` and
`tools` arrays (Anthropic Messages): the BLAKE3 hash of a run's bytes, its length and its verbatim
spans as offsets into it. A run ends at an element its last bytes pick, at 64 KiB, at an element
with binary parts or attachment references (never remembered) and at the end of the array. On a
later body the parser steps over a run it finds at an element start without reading it, and the plan
adds the remembered spans; the bytes around skipped runs are still checked for valid UTF-8 before
any JSON error is reported, as a full parse does. Plans and errors are the same with the cache on or
off (`plan_cache_tests.rs`, with turns edited, reordered and duplicated). The cache holds at most a
quarter of `redaction.redactor-cache`'s entries, belongs to the snapshot and follows that setting.
Its tables are flat and start with room for 256 runs, and the per-body buffers are reused, so
remembering a body allocates nothing per element.
On the next-turn measurement planning takes about 0.3 ms instead of 1.

## Guard decoder prefilters

The guard's transform decoders for separated units, byte dumps and base32 (`guard_tx.rs`) only
look at positions where a run of their kind can start. They first build class bitmaps of the input,
then skip ahead: a separated-character run cannot start within thirteen bytes of three word bytes
in a row, a quoted, decimal or `0x` run within nine of seven, a dump starts only at a hex digit or
space after a line break, quote, `=`, `:` or tab, and a base32 run needs thirteen or more letters,
digits and joined line breaks with no lower-case letter. The byte-by-byte decoders are kept in
`guard_tx_ref.rs`, and property tests check that both find the same runs. On bodies split over
threads, the decoders and the fragment search run on threads of their own. The prefilters change
how fast the guard is, not what it finds.

## Reading the published results

Each release attaches, under its signed checksums:

- `scrim_<version>_results_latency-report.md`: the latency report. The header names the machine,
  the runner class and the method; each table row gives p50, p99, the target where there is one,
  and `dropped` as dropped/total samples, with the number of busy rounds after it. Missed targets
  are listed at the end.
- `scrim_<version>_results_latency-report.json`: the same for machines. Top level: `schema` (2),
  `version`, `runner`, `machine` (`cpu`, `logical_cpus`, `os`, `arch`), `method` (`rounds`,
  `run_queue_filter`, `quick`), `misses`, and `measurements`. Each measurement has `id`, `unit`
  (`ms`, `us` or `MB/s`), `better` (`lower` or `higher`), `target`, `met`, the headline values
  (`p50` and `p99`, or `mbps`), `rounds` with the per-round values, `samples`, `dropped`,
  `busy_rounds` and `conditions` (body size, secret count, hits, engine).
- `scrim_<version>_results_latency-trend.md` and `scrim_<version>_results_work-trend.md`: the
  trend against the previous release.
- `scrim_<version>_results_redact-bench.txt`: the criterion benchmarks of `scrim-redact`
  (throughput per secret set and body size), for reference.

For example, every value with a target and whether it was met:

<!-- docs-test: skip: needs the downloaded result files -->

```sh
jq -r '.measurements[] | select(.target) | "\(.id) \(.p99 // .mbps) \(.unit) met=\(.met)"' \
  "scrim_${VERSION}_results_latency-report.json"
```

## Reproducing the numbers

### The pull request comparison

Needs cargo, Go, jq and Valgrind 3.22 or later. From a checkout with your change committed or in
the working tree, against any commit:

<!-- docs-test: skip: builds the data plane twice and runs it under Valgrind -->

```sh
scripts/perfgate/compare.sh origin/main /tmp/perf
cat /tmp/perf/report.md
```

- `PERFGATE_TIME_ROUNDS=0`: counts only, a few minutes. `PERFGATE_TIME_ROUNDS=N`: N timing rounds.
- `PERFGATE_JOBS=N`: Cachegrind runs at once (default: every CPU).
- `PERFGATE_VALGRIND=cmd`: another valgrind command, for example a script that runs it in a
  podman container from an image with Valgrind installed, with the output directory mounted at
  the same path.
- `PERFGATE_ACCEPT=1`: report regressions without failing.

One row at a time, on its own:

<!-- docs-test: skip: needs Valgrind -->

```sh
cd dataplane
cargo bench --locked -p scrim-llm --bench hot_paths -- list
exe=$(cargo bench --locked -p scrim-llm --bench hot_paths --no-run --message-format=json \
  | jq -r 'select(.target.name == "hot_paths" and .executable != null) | .executable')
valgrind --tool=cachegrind --cache-sim=no --instr-at-start=no "$exe" count turn/1000/1MB
```

### The latency report

The numbers are only comparable on the same kind of machine; on yours, compare runs with each
other. From a checkout of the tag:

<!-- docs-test: skip: runs the benchmarks for several minutes -->

```sh
cd dataplane
SCRIM_PERF_JSON=/tmp/report-a.json cargo bench --locked -p scrim-llm --bench latency_report
```

- `SCRIM_LLM_BENCH_QUICK=1`: two rounds, fewer samples, no 4 MB bodies.
- `SCRIM_PERF_ONLY=passthrough,overhead,request,turn,core,chunk,metrics`: run only some sections.
- `SCRIM_PERF_ROUNDS=N`: rounds per measurement.
- `SCRIM_PERF_NO_FILTER=1`: keep every sample, to see what the filter drops.
- `SCRIM_PERF_RUNNER=name`: the runner class recorded in the JSON (the release sets `ho-z10`).
- `SCRIM_LLM_TARGETS=file`: another targets file.

To compare two reports:

<!-- docs-test: skip: needs two result files -->

```sh
go run ./scripts/perfgate trend -current /tmp/report-b.json -baseline /tmp/report-a.json
```

To fetch and check the results a release published and compare a report with them (needs `curl`,
`jq`, `cosign` and, for the work trend, Valgrind):

<!-- docs-test: skip: downloads the results of a published release from GitHub -->

```sh
scripts/release/results.sh baseline latest /tmp/baseline
scripts/release/results.sh trend /tmp/report-a.json /tmp/baseline /tmp/trend
```

`scripts/release/results.sh bench OUT_DIR` produces the release's `latency-report.md`,
`latency-report.json` and `redact-bench.txt` the way the release workflow does.
