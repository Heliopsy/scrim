## MODIFIED Requirements

### Requirement: Added request latency budget

The latency scrim adds to a request (redaction and guard, excluding the upstream) SHALL be measured
at every release on the reference machine and reported against a configured p99 target, initially
5 ms for an agent's next turn of 1 MB with 1,000 secrets and 10 ms with 10,000 secrets. The target
never loosens without a recorded reason. A missed target SHALL be reported and SHALL NOT fail a
pull request or a release; changes in the code are held by the regression gate.

#### Scenario: Budget met

- **WHEN** the release measures a 1 MB body with 1,000 secrets
- **THEN** its latency report states the p99 added latency, the target, and whether it was met

#### Scenario: Budget met with metrics on

- **WHEN** the latency report measures the same request and chunk paths with metrics enabled
- **THEN** it reports their p99 against the same targets and the difference to metrics off

#### Scenario: Budget met with a large set

- **WHEN** the latency report measures a 1 MB body with 10,000 secrets
- **THEN** it reports the p99 added latency against the configured large-set target

#### Scenario: First sight

- **WHEN** the latency report measures a 1 MB body the guard has not seen, with the cache cleared
- **THEN** it reports the p99 added latency against the configured first-sight target

#### Scenario: Production engine measured

- **WHEN** the latency report measures added request latency
- **THEN** the redactor and guard measured are those the data plane ships, built with its default configuration

### Requirement: Streamed chunk budget

The time scrim adds per streamed response chunk SHALL be measured at every release and reported
against a configured p99 target, initially 50 µs per chunk.

#### Scenario: Chunk budget met

- **WHEN** the latency report replays a recorded stream of 20,000 events
- **THEN** it reports the p99 time added per chunk, the target, and whether it was met

### Requirement: Throughput per core

scrim SHALL publish its sustained redaction throughput per core for each reference body size with
every release, against a configured minimum.

#### Scenario: Throughput reported

- **WHEN** the latency report runs
- **THEN** it reports MB/s per core for each body size and whether it met the configured minimum

### Requirement: Regression gate

A pull request that changes the data plane SHALL be compared with its base, both built and
measured in one job with the pull request's workload and no stored baseline, and SHALL fail on a
regression beyond a configured threshold. Every operation SHALL be reported. When the base cannot
be resolved or built, the comparison SHALL report why and pass.

#### Scenario: More work blocks the pull request

- **WHEN** a pull request makes the first-sight 1 MB request execute 3% more instructions than its base
- **THEN** the comparison fails and names the operation and the count that grew

#### Scenario: Machine noise does not fail

- **WHEN** a pull request that does not change the data plane's code is compared on a busy runner
- **THEN** every instruction, allocation and byte count matches its base within the threshold and no timing interval lies wholly beyond the margin, and the comparison passes

#### Scenario: Slower with high confidence

- **WHEN** the head's median time for an operation is above the base's by more than the margin across the interleaved rounds, with the configured confidence
- **THEN** the comparison fails and reports the ratio and its interval

#### Scenario: Accepted regression

- **WHEN** a regressed pull request carries the acceptance label
- **THEN** the comparison passes and its report names the accepted regression

#### Scenario: No base to compare with

- **WHEN** the base commit is missing or does not build with the pull request's workload
- **THEN** the comparison reports that nothing was compared and why, and passes

#### Scenario: Regression blocks release

- **WHEN** a release is built after changes that each passed the comparison but together execute more instructions than the previous release
- **THEN** the release's published trend names the operations and their change, so the drift is visible, and the release itself is not failed by a measurement

#### Scenario: Release trend

- **WHEN** a release is built
- **THEN** its results include the latency report's change and the operations' instruction, allocation and byte changes against the previous release, and neither fails the release

### Requirement: Results published per release

Each release SHALL publish, alongside its artifacts and under its signed checksums, its latency
report (every measurement with its rounds, the machine and the targets, as Markdown and as
machine-readable JSON) and its trend against the previous release.

#### Scenario: Compare releases

- **WHEN** a user opens a release's assets
- **THEN** the latency report, its JSON and the trend reports for that release are attached

#### Scenario: Machine-readable results

- **WHEN** a later release builds its trend
- **THEN** it reads the previous release's latency JSON after verifying it against that release's signed checksums

## ADDED Requirements

### Requirement: Work per operation compared

For every hot-path operation (first-sight 1 MB request with 10, 1,000 and 10,000 secrets with and
without hits, an agent's next turn, protect, streamed chunks, a WebSocket message) the regression
gate SHALL count the instructions executed, the heap allocations and the bytes allocated by one run
at the base and at the head, and SHALL fail when any grows by more than its threshold.

#### Scenario: Extra pass over the body

- **WHEN** a pull request adds a parse of the whole body to the request path
- **THEN** the first-sight and next-turn rows report more instructions and bytes and the comparison fails

### Requirement: Interleaved timing compared

The regression gate SHALL time the base and the head in alternating rounds on the same machine and
SHALL fail an operation only when its median is slower than the base's by more than a configured
margin with a configured confidence. Tail latency SHALL be reported, not gated.

#### Scenario: Busy machine

- **WHEN** the machine slows down between rounds while identical code is compared
- **THEN** each round's base and head share the slowdown and no operation fails

### Requirement: Accepted performance regression

A pull request that needs more work, and says why, SHALL be able to pass the regression gate by a
maintainer-applied label; the report SHALL still name every regressed operation.

#### Scenario: Labelled pull request

- **WHEN** a pull request whose comparison regressed carries the acceptance label
- **THEN** the comparison passes and its report names the accepted regression
