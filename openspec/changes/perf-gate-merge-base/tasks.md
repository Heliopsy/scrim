## 1. Workload and harness

- [x] 1.1 Move the shared workload (secret sets, bodies, next turn, stream) into `benches/workload/`
- [x] 1.2 `benches/hot_paths.rs`: one row per hot-path operation; `count ROW` between Cachegrind
      client requests with a counting allocator, `time [ROWS]` with fixed samples per row
- [x] 1.3 Check the client requests count only the operation: repeated counts of one build agree,
      setup is excluded (a row's count does not change with the secret set's build cost)

## 2. Comparison

- [x] 2.1 `scripts/perfgate/compare.sh`: export the base, overlay the head's workload, build both
      (base in its own target directory), count under Cachegrind, time in alternating rounds,
      skip when the base does not resolve or build
- [x] 2.2 `scripts/perfgate compare`: count thresholds, paired bootstrap of the median ratio, p99
      reported, `-accept`; `scripts/perfgate trend` for releases; tests for each verdict
- [x] 2.3 `benches/compare.json` with thresholds from the measured spread
- [x] 2.4 `.github/workflows/perf.yaml`: one hosted job, merge ref against its first parent,
      `perf:accepted` label

## 3. Latency report and release

- [x] 3.1 `latency_gate` becomes `latency_report` with `targets.json`: met or missed, never failing;
      remove the speed factors, calibration, confirm run and regression settings
- [x] 3.2 Release: `results-bench` runs the report, `results-trend` replaces `results-regression`
      (latency trend and work against the previous tag), `assemble` publishes the new files
- [x] 3.3 Remove the CI latency gate and regression jobs

## 4. Evidence and docs

- [x] 4.1 Run-to-run spread of the counts (laptop and hosted runner) and of the timing ratio
- [x] 4.2 No-op change passes, an injected extra parse of the body fails, #188 and #194 scored
- [x] 4.3 docs/performance.md, docs/limitations.md, README, CONTRIBUTING, AGENTS.md, crate README
