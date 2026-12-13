# performance Specification

## Purpose
Defines the latency, throughput and memory budget scrim must meet on the request path, the
conditions under which it is measured, and how regressions are stopped before a release.

## Requirements

### Requirement: Benchmark conditions

Performance SHALL be measured on published reference conditions: request bodies of about 100 KB, 1 MB
and 4 MB, with and without hits; secret sets of 10, 1,000 and 10,000 values with all encoded variants;
recorded streaming responses chunked at realistic boundaries; and a documented machine.

#### Scenario: Conditions recorded with results

- **WHEN** the benchmark suite runs
- **THEN** its report states body sizes, secret counts, hardware and versions for every number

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

### Requirement: First byte not delayed beyond holdback

scrim SHALL forward streamed bytes as soon as they cannot be part of a placeholder, holding back no
more than one placeholder length minus one byte per content block.

#### Scenario: Plain text streams through

- **WHEN** an upstream streams text that contains no placeholder prefix
- **THEN** each chunk is forwarded without waiting for following chunks

### Requirement: Bounded memory per stream

Memory held per concurrent stream SHALL be bounded by a documented formula of holdback size and
buffer limits, independent of total stream length.

#### Scenario: Long stream

- **WHEN** a single stream runs for 1 GB of output
- **THEN** scrim's memory for that stream stays within the documented bound

### Requirement: Matcher rebuild off the request path

Changes to the set of known secrets SHALL be applied by building a new matcher in the background and
swapping it in atomically. No request SHALL wait for a rebuild, and each request SHALL use one
consistent matcher from start to end.

#### Scenario: Rebuild under load

- **WHEN** 10,000 secrets change while requests are in flight
- **THEN** in-flight requests complete with the matcher they started with
- **AND** request latency during the rebuild stays within budget

### Requirement: Throughput per core

scrim SHALL publish its sustained redaction throughput per core for each reference body size with
every release, against a configured minimum.

#### Scenario: Throughput reported

- **WHEN** the latency report runs
- **THEN** it reports MB/s per core for each body size and whether it met the configured minimum

### Requirement: Proxy-level load test

scrim SHALL be load tested at proxy level with at least three replicas sharing PostgreSQL state and
Valkey or NATS events, driven by at least 1,000 concurrent agent streams against a fake provider and
a fake tool API. The traffic SHALL carry seeded secrets to redact, placeholders to restore,
placeholders to inject through the forward proxy, and approvals held on one replica, decided on
another and their grants revoked on a third.

#### Scenario: Full run

- **WHEN** the full profile runs
- **THEN** 1,000 concurrent streams pass through three replicas sharing PostgreSQL and Valkey or NATS events

### Requirement: Load test correctness

The load test SHALL fail when any seeded value reaches the provider, the tool API, the agent or a
replica's log; when a placeholder is not restored where policy allows it or is restored where it
does not; when an injection fails; when a held request is not released by a decision made on
another replica, or a revoked grant is honoured; and when the replicas disagree on the event outbox.

#### Scenario: Redaction broken under load

- **WHEN** the load test runs with part of the seeded values left out of the redaction set
- **THEN** the run fails and reports the leaks seen at the provider

#### Scenario: Replicas without shared events

- **WHEN** the load test runs with replicas that do not share events
- **THEN** requests held on one replica are not released by decisions made on another and the run fails

### Requirement: Load test thresholds and results

The load test SHALL fail when a configured threshold is missed: scrim's own p99 added latency per
request and per streamed chunk (never looser than the budgets above), client-observed added latency,
approval release lag, error rate, throughput, mean concurrent streams, and memory per replica and per
stream. Run sizes and thresholds SHALL be configuration. Each run SHALL write a machine-readable
result and a report that state the conditions, the machine and every measurement.

#### Scenario: Result of a run

- **WHEN** a load test run ends
- **THEN** its result file and report record throughput, p50, p95 and p99 added latency, error rate, approval release lag and CPU and memory per replica, each threshold and whether it held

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

### Requirement: WebSocket message budget

The latency scrim adds to one WebSocket message (redaction and guard of a client message, restore
of a provider message, and the relay between the two sockets) SHALL stay below a configured p99
target in the latency gate, initially 1 ms for a 4 KB client event, measured as the round trip
through the proxy minus the round trip to the same fake provider directly.

#### Scenario: Message budget met

- **WHEN** the latency gate sends 4 KB Realtime events through the proxy to a fake WebSocket provider that answers each with one event
- **THEN** the p99 latency added per message is below the configured target

### Requirement: Measurement robust to machine load

Each budgeted measurement SHALL run in repeated rounds, and the value compared with its budget SHALL
be the median of the rounds. Where the platform reports it, a sample during which the measuring
thread waited for a CPU beyond a small bound SHALL be dropped and counted in the report. Each round
SHALL record the time of a fixed calibration workload run just before it.

#### Scenario: Load from other processes

- **WHEN** another process takes the measuring thread's CPU during some samples
- **THEN** those samples are dropped and counted, and the gate's result does not depend on them

#### Scenario: Saturated machine

- **WHEN** most samples of a round would be dropped
- **THEN** the round keeps all its samples and the report marks it busy

### Requirement: Verified regression baseline

The regression check SHALL use the previous release's results only after the release's signed
checksums verify and the results file matches them. It SHALL NOT compare runs measured on different
reference conditions (runner class, CPU model, CPU count, architecture).

#### Scenario: Unverified baseline

- **WHEN** the previous release's results do not match its signed checksums
- **THEN** the check fails instead of comparing

#### Scenario: Different reference machine

- **WHEN** the baseline was measured on another runner class or CPU
- **THEN** nothing is compared and the report names the difference

### Requirement: Latency gate confirm run

When the latency gate misses a budget it SHALL measure everything once more in a fresh process and
fail only when that confirm run misses a budget too, naming the measurement. Both runs' reports
SHALL be kept, and the confirm run's results SHALL list the first run's misses.

#### Scenario: Busy runner

- **WHEN** a first run misses a budget and the confirm run meets every budget
- **THEN** the gate passes and its report shows the first run's misses

#### Scenario: Slower build

- **WHEN** both runs miss a budget
- **THEN** the gate fails and names the measurement the confirm run missed

### Requirement: Redactor segment cache

The redactor SHALL remember, per redaction set, the hashes of body segments in which it replaced
nothing, and SHALL copy such segments unchanged on later bodies. Segments SHALL be cut only where
no value pattern and no detector match can cross. Hashes of a segment's input SHALL never be kept
when it holds a replacement. Output SHALL be byte for byte the same with the cache on or off.
`redaction.redactor-cache` SHALL turn it off.

#### Scenario: Next turn of a conversation

- **WHEN** an agent's next request repeats the previous body and adds one exchange
- **THEN** only segments not known clean are redacted, and the output equals redacting the whole body

#### Scenario: Detector match near a cut

- **WHEN** a detector anchor whose match could reach across a boundary sits next to it
- **THEN** the boundary is not used as a cut and the detection is the one the whole body gives

#### Scenario: Set changes

- **WHEN** a new snapshot changes the redaction set
- **THEN** no segment and no plan is reused from before the change, and a value the new set adds
  is redacted in bytes the old caches held

### Requirement: Redactor segment cache cost on first sight

Only the LLM proxy's request path SHALL read or fill the redactor's segment cache. A body none of
whose segments the cache knows SHALL be redacted in one pass, with the keys the next turn looks up
made from its hits, and remembering a segment SHALL not allocate memory of its own.

#### Scenario: First sight

- **WHEN** a body arrives none of whose segments the cache knows
- **THEN** it is redacted whole in one pass, and the next turn finds the segments it held

#### Scenario: Other callers

- **WHEN** `Redactor::redact` or `Snapshot::protect` redacts a body
- **THEN** the cache is neither read nor filled

### Requirement: Codec plan cache

The LLM proxy SHALL remember, per redaction set, plans of conversation elements already planned, as
hashes, lengths and offsets only, and SHALL step over a remembered element when the same bytes
start an element of the same array. Plans and errors SHALL be the same with the cache on or off.
`redaction.redactor-cache` SHALL turn it off.

#### Scenario: Known messages skipped

- **WHEN** a request repeats the messages of an earlier one
- **THEN** those messages are not parsed again and the plan equals the plan of a full parse

#### Scenario: Malformed body

- **WHEN** a body holds remembered messages and invalid JSON or invalid UTF-8 elsewhere
- **THEN** it is refused with the error a full parse reports

#### Scenario: Referenced attachments

- **WHEN** a repeated message holds an attachment referenced by URL or file ID
- **THEN** that message is planned again on every turn and the plan lists the reference

### Requirement: Guard verdict cache

The guard SHALL remember, per redaction set, which segments of bodies it found clean, as hashes
only, and SHALL check only the segments of a body it has not found clean before. Segments SHALL be
cut where no occurrence of a value can cross. A finding SHALL fall back to checking the whole body,
so verdicts are the same with the cache on or off. `redaction.guard-cache` SHALL turn it off.

#### Scenario: Next turn of a conversation

- **WHEN** an agent's next request repeats the previous body and adds one exchange
- **THEN** the guard checks only the new segments and reaches the verdict a whole check reaches

#### Scenario: Value across a cached and a new segment

- **WHEN** part of a value ends a segment found clean before and the rest starts a new one
- **THEN** the guard finds the value wherever a whole check of the body finds it

#### Scenario: Set changes

- **WHEN** a new snapshot changes the redaction set
- **THEN** no segment is reused from before the change

#### Scenario: Nothing kept but hashes

- **WHEN** the cache holds segments
- **THEN** it holds their BLAKE3 hashes and nothing of the bytes or values, at most the configured number per set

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
