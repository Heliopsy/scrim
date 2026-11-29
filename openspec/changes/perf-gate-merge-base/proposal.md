## Why

The CI latency gate compared wall-clock p99 milliseconds on shared, noisy runners with fixed
absolute budgets. To survive the noise `budget.json` grew per-CPU `budget_factor` and
`reference_calibration_us` values, a 3x `max_slowdown` stretch and a confirm run, and the
regression check against the previous release had to be switched to report only. It still failed
at random: since #188 the 10,000-secret 1 MB rows failed unrelated docs pull requests and main
about one run in three (job 141439120267: p99 51.5 ms against 40 ms and 48.5 ms against 30 ms, at
slowdown 1.2), and it rejected #194, a latency improvement, on absolute numbers. There will be no
dedicated quiet runner, so the gate has to stop depending on how fast the machine is.

## What Changes

- New pull request gate (`.github/workflows/perf.yaml`, `scripts/perfgate/compare.sh`): the head
  and its base (the first parent of the merge commit) are built and measured in the same job on a
  GitHub-hosted runner. No stored baseline.
  - Primary: instructions per hot-path operation counted under Cachegrind (deterministic), and heap
    allocations and bytes counted by the bench's allocator. A row fails above
    `benches/compare.json` (instructions +1%, allocations and bytes +2% with an absolute floor).
  - Secondary: base and head timed in alternating rounds on the same machine; a row fails only when
    the 95% paired bootstrap interval of head/base of the medians lies wholly above 1.10. p99 is
    reported, not gated.
  - Both sides run the head's workload (`benches/hot_paths.rs`, `benches/workload/`, the fixtures):
    only the code under test differs. A base that does not resolve or build with it is reported
    and skipped.
  - The `perf:accepted` label reports a regression the pull request explains without failing.
- The latency gate becomes the latency report (`benches/latency_report.rs`, `benches/targets.json`):
  absolute numbers against the spec's targets, measured at release on ho-z10 and published,
  never failing. `budget_factor`, `reference_calibration_us`, `max_slowdown`, the calibration
  workload, the confirm run and the `regression` settings are removed.
- The release's regression job becomes `results-trend`: the latency report against the previous
  release's published one (`scripts/perfgate trend`) and the hot paths' instructions, allocations
  and bytes against the previous release's tag, both published as reports.
- CI jobs `LLM proxy latency gate` (ho-z10) and `Latency regression against the last release` are
  removed; the new workflow runs one job, only when the data plane or the gate changes.
- docs/performance.md, docs/limitations.md, README, CONTRIBUTING and the crate README describe the
  new gate.

## Impact

- Affected specs: performance (Added request latency budget, Streamed chunk budget, Throughput per
  core, Regression gate, Results published per release).
- Supersedes the unarchived changes `latency-gate-confirm-run` (the confirm run is gone) and
  `regression-check-report-only` (the setting is gone); `performance-regression-gate`'s
  calibration scenario no longer applies. Archive this change after them.
- Affected code: dataplane/crates/scrim-llm/benches, scripts/perfgate, scripts/release/results.sh,
  .github/workflows/{ci,perf,release,fuzz}.yaml.
- Release assets: `latency-gate.{md,json}` and `latency-regression.md` become
  `latency-report.{md,json}`, `latency-trend.md` and `work-trend.md`. The baseline lookup still
  reads a previous release's `latency-gate.json`.
