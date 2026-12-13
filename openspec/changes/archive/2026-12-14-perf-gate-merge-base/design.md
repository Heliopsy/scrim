## Context

The latency gate measured wall-clock p99 milliseconds on the ho-z10 runner set (pods on shared
hosts, two CPU models, 15 W laptop parts whose clock follows heat and load) and compared them with
absolute budgets. Every attempt to make that hold added a correction: a run-queue filter, rounds and
medians, a calibration workload and per-CPU `reference_calibration_us`, a `budget_factor` per CPU,
a `max_slowdown` stretch of up to 3x, a confirm run, and a regression check that had to be switched
to report only because 14 runs of the same code spread 2.5 to 4 times. It still failed about one
run in three on the 10,000-secret 1 MB rows after #188, on pull requests that changed only docs,
and rejected #194, which made the next turn faster, because its absolute numbers on that run were
over budget. The owner ruled out a dedicated quiet runner.

The root problem: a single absolute time measured on a machine you do not control mixes the code
with the machine, and no correction factor separates them reliably. What can be separated is (a)
work that does not depend on the machine, and (b) the difference between two builds measured on the
same machine at the same time.

## Goals / Non-Goals

Goals:

- A pull request gate that does not fail on machine noise and does fail on a real regression of
  the request path's hot paths, with every row reported.
- No stored baseline that can drift or that was measured on other hardware.
- Few jobs (the organisation has 20 concurrent hosted jobs) and a time comparable to the old gate.
- Absolute numbers against the spec's targets still measured and published per release.

Non-goals:

- Gating absolute latency. Without a controlled machine that number is a report.
- Covering every path of the data plane. The rows are the hot paths the spec budgets.

## Decisions

### D1. Primary gate: deterministic work, head against base in one job

Each row is one operation (first-sight 1 MB request at 10, 1,000 and 10,000 secrets, clean and
with hits; next turn; protect; single-thread redact; pass-through overhead; a 2,000-event stream;
a WebSocket message). Its cost is measured as the instructions Valgrind's Cachegrind counts for one
run of it, plus heap allocations and bytes requested. The head (GitHub's merge ref) and the base
(its first parent) are both built and counted in the same job; the comparison is head/base per
row. Nothing is stored between runs.

Why instructions: on the same binary and input they are deterministic up to hash seeds and thread
scheduling, so the threshold can sit just above the measured spread (below) instead of tens of
percent above it. They track what a code change does to the work per byte, which is what the
budgets were trying to hold.

Why the merge ref and its first parent: that is exactly the change the pull request makes to the
branch it merges into. A change that landed on main after the branch was cut is on both sides. The
merge base proper would include main's changes in the head's diff only if the head were the branch
tip, which is the reason to prefer the merge ref.

### D2. Same workload on both sides

The base is exported (`git archive`) and the head's `benches/hot_paths.rs`, `benches/workload/` and
`scrim-redact/testdata/fixtures.rs` are copied into it, plus the `[[bench]]` entry when the base has
none. Both builds then run the same operations on the same bytes; only the code under test differs.
A change to the workload itself (a new row, a different fixture) does not show up as a regression
of the code. When the head's workload uses an API the base does not have, the base does not build:
the job reports that and passes (as when the base commit does not resolve). This change's own
run is an example: its base has no `hot_paths` and builds with the head's copy.

Both builds use the base's and the head's own `Cargo.lock` and toolchain file, so a dependency or
compiler bump is measured as what it is.

The base is built in its own target directory. In one target directory cargo names a workspace
crate's artifacts without its path and judges them fresh by the mtimes of the files its dep-info
lists, which were the head's: the base build silently reused the head's binary. This was caught by
the injected-slowdown test below (identical binaries, identical counts) and is why the script
builds the base in `CARGO_TARGET_DIR/perfgate-base`.

### D3. Counting with hand-written client requests, not iai-callgrind or gungraun

The bench calls Valgrind's client requests directly (16 lines of inline assembly from valgrind.h,
`CG_START_INSTRUMENTATION` and `CG_STOP_INSTRUMENTATION`), and the script runs `valgrind
--tool=cachegrind --cache-sim=no --instr-at-start=no` on one row per process. iai-callgrind (now
gungraun) does the same thing with a library and a runner binary, but:

- D2 needs the head's harness to build against the base's lockfile. A new dev-dependency is not in
  the base's `Cargo.lock`, so the base would not build with `--locked` until the dependency had
  landed, and a later version bump of it would break every comparison across the bump.
- Its runner binary must match the library version exactly and be installed in CI (`cargo install`
  or a download to pin and checksum).
- It writes its own baselines and comparisons, which this design does not want.

Cachegrind without cache simulation is faster than Callgrind (no call graph), and with
instrumentation off until the client request, the setup (building a 10,000-secret snapshot,
generating 1 MB bodies) runs at Valgrind's uninstrumented speed and is not counted. Natively the
client request is a no-op sequence, so the same binary is also the timing harness.

Hardware performance counters (`perf stat -e instructions`) were ruled out: GitHub-hosted runners
are virtual machines without access to the PMU.

### D4. Allocations from a counting global allocator, not dhat

The bench's global allocator wraps the system allocator (the data plane's) with two atomic
counters, active only around the measured run. It is free at run time, works natively and under
Valgrind, and is exactly deterministic for these rows (below). dhat would need another Valgrind run
per row or a dependency (see D3).

### D5. Secondary gate: interleaved timing with a paired bootstrap

Instruction counts miss what costs time without costing instructions: cache and TLB misses (the
10,000-secret rows take 1.5 to 1.7 times as long as the 10-secret rows for 1.2 times the
instructions), memory layout, thread contention, system calls. The job therefore also times both
builds on the same machine: 10 rounds, each running every row of one build then the other, the
order alternating (AB, BA, ...). Per row and round, each side's median is taken. The estimate is
the ratio of the median of the head's round medians to the base's; its interval is a paired
bootstrap over rounds (round i of the base stays with round i of the head, which ran next to it),
10,000 resamples, fixed seed. A row fails only when the whole 95% interval is above 1.10.

The pairing is what makes this survive a noisy machine: the simulated drift test in
`scripts/perfgate/main_test.go` slows the machine by up to 2.5 times between rounds and still
gets the right verdict for 1.0, 1.05, 1.4 and 0.7 times, for every seed tried.

p99 is reported with its interval and not gated. On a shared virtual machine the tail belongs to
the hypervisor; the no-op runs below show p99 intervals reaching 2.0 to 2.4 on rows whose medians
agree within 3%.

### D6. Accepting a regression

Some pull requests have to do more work: #188 added detection to the guard on purpose. The
`perf:accepted` label turns the job's failure into a report (the report says the regression was
accepted). Label events run the workflow again; the concurrency group cancels the runs a burst of
label events would otherwise stack up.

### D7. Absolute numbers become a release report

`latency_gate` becomes `latency_report` with `targets.json`: the same measurements (rounds,
run-queue filter, busy rounds), the spec's targets shown as met or missed, never failing. The
next-turn targets go back to the spec's 5 and 10 ms: they are no longer stretched to make a gate
pass. `budget_factor`, `reference_calibration_us`, `max_slowdown`, the SHA-256 calibration
workload, the confirm run and the `regression` object are removed; nothing uses them. The release
publishes the report, its JSON, and a trend against the previous release: the latency report's
change (`perfgate trend`, a report on two noisy runs) and, deterministically, the hot paths'
instructions, allocations and bytes against the previous release's tag (`compare.sh` counts only).
The second is what shows several sub-threshold changes adding up.

### D8. One job, on hosted runners

Counting needs Valgrind, which the ho-z10 pods do not have and cannot install. Timing could run
anywhere, but splitting it out would double the builds or need artifact passing. One hosted job
does both. It only runs when `dataplane/`, `scripts/perfgate/` or the workflow change, so docs
pull requests no longer run any performance job (the old gate ran on every pull request).

## Measurements

All counts below are from the bench profile (the release profile: fat LTO, one codegen unit).

### Run-to-run spread of the counts

Same build, repeated Cachegrind runs:

- Laptop-class workstation (Xeon W-2295, shared with other jobs), 3 runs per row: the
  `stream/1000/2000-events` row spread 0.22% (its restorer's hash maps have random seeds), the
  WebSocket row 0.025%, every other row 0.006% or less. Allocations and bytes identical in every
  run.
- Two independent builds of the same code (the no-op comparison, base exported and rebuilt in its
  own directory): every row within 0.06%, allocations and bytes identical.
- GitHub-hosted ubuntu-24.04 (AMD EPYC 9V74, 4 CPUs), 5 runs per row of the head build: the
  stream row 0.079%, the WebSocket row 0.022%, every other row 0.012% or less (most under 0.005%,
  three rows exactly equal). Allocations and bytes identical in every run.
- Same runner, base and head built separately from the same code (this change's own first run, in
  which the library code is unchanged): every row within 0.11% (the stream row), every other row
  within 0.002%.

The instruction threshold is 1%: more than four times the worst spread measured, and small enough
that an extra pass over a 1 MB body (an extra JSON parse adds 3 to 6% to a first-sight request, 26
to 31% to a next turn) fails clearly. Allocations and bytes are exactly reproducible, so their 2%
thresholds with an absolute floor (4 allocations, 64 KiB) are about relevance, not noise.

### Spread of the timing ratio

The no-op comparison (identical code on both sides), 10 rounds:

- Workstation, shared with other agents' builds: every median ratio between 0.986 and 1.135, every
  95% interval's lower end at or below 1.000 (largest 1.000), so nothing came near failing; p99
  ratios up to 2.16 with intervals up to 2.5.
- GitHub-hosted runner, same no-op: median ratios between 0.979 and 1.013, intervals no wider
  than 0.935 to 1.047; p99 ratios 0.84 to 1.15 with intervals up to 0.61 to 1.55. The hosted
  runner is quieter than the shared workstation; the 1.10 margin is about twice the widest
  no-op interval seen there.

### What the gate catches

- Injected slowdown, an extra `Doc::parse` of the body in `outgoing::prepare_planned` (scratch,
  not kept): instructions +2.9 to 6.2% on every first-sight request row, +26 to 31% on every next
  turn, +93% on the pass-through overhead, +6.9% on the WebSocket message, bytes +0.9 MB on each
  request row; all REGRESSED. Timing additionally failed the three next-turn rows (ratio 1.20 to
  1.27, intervals from 1.12) and the overhead row (1.87), and correctly did not fail the
  first-sight rows, which were 5 to 11% slower with intervals reaching below 1.0.
- #188 against its parent (counts only): the 1,000 and 10,000-secret rows with hits executed
  119 to 133% more instructions (request and protect) and the other first-sight rows 23 to 28%
  more, with 34 to 38 more allocations on the rows with hits; the WebSocket message +31%. This is
  the cost the old gate then failed on at random. Under this gate #188 fails on every first-sight
  row and needs `perf:accepted` with its cost stated, which its description already gave (2.3 to
  3.3 ms per MB on one thread).
- #194 against its merge base `c02b146` (it conflicts with current main, so it was measured
  against the main it branched from): next turn -33 to -34% instructions and 0.58 to 0.60 of the
  base's time (intervals up to 0.78), first-sight requests -4 to -11% instructions and 0.82 to
  0.92 of the time, redact -8 to -16%. It fails on allocations and bytes of the request and turn
  rows (+7 allocations and about +320 KB per request: the segment and plan caches it adds) and on
  `protect/10/1MB/hits` (+1.97% instructions). That is the trade it makes on purpose, which is
  what `perf:accepted` is for; the old gate rejected it on absolute numbers for no reason it
  could name.

## Risks / Trade-offs

- A 1% threshold catches a real 1% change; several 0.9% changes pass one by one. The work trend
  against the previous release shows the drift, and a reviewer reads every row of every report.
- Rows cover the hot paths, not the proxy plumbing (hyper, TLS, sockets) or the tool proxy.
- Valgrind serialises threads: counts add the guard's worker threads' work but say nothing about
  parallel speedup. Timing covers it, within its 10% margin.
- Cachegrind reports the CPU features Valgrind emulates (no AVX-512), so a code path that only runs
  with AVX-512 is not counted. Both sides see the same features.
- The label can be abused to wave a regression through. It is visible on the pull request and in
  the report; AGENTS.md says it is for a cost the pull request explains, never for a flake.
- The job builds the data plane twice with fat LTO. On its first hosted run, with a cold cache,
  the comparison step took 5 min 46 s (builds, 42 Cachegrind runs on 4 CPUs, 10 timing rounds),
  about 6.5 min for the job: comparable to the old gate's 4 min 45 s plus its regression job, and
  it runs only for data plane changes.

## Migration

- Unarchived changes this supersedes: `latency-gate-confirm-run` (no confirm run any more),
  `regression-check-report-only` (no `regression` settings), and the calibration scenario of
  `performance-regression-gate`. Archive this change after them.
- Release assets are renamed (`latency-report.*`, `latency-trend.md`, `work-trend.md`); the
  baseline lookup still reads `latency-gate.json` from releases up to 1.4.
- The first pull request with this change has no `hot_paths` in its base; D2 makes the base build
  with the head's copy.
- Open pull requests that edited `budget.json` (#194 tightened the next-turn budgets) need to drop
  that edit; the targets in `targets.json` are the spec's.
