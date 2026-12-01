## MODIFIED Requirements

### Requirement: Fuzzing schedule

Every fuzz target, data plane and control plane, SHALL be fuzzed for at least one hour each night,
for five minutes on each pull request that changes code the target builds, and for 45 minutes in
each release on the commit released, every target in its own job, all in parallel, so the release's
fuzzing takes the time of one target.

#### Scenario: Pull request touches the guard

- **WHEN** a pull request changes the redaction crate
- **THEN** every fuzz target that builds the redaction crate runs for five minutes on it

#### Scenario: Release fuzzes in parallel

- **WHEN** a release runs
- **THEN** every fuzz target fuzzes for 45 minutes in its own job, at the same time as the others

### Requirement: Fuzzing results report the corpus

A release's fuzzing results SHALL give, per target, the seconds and runs of the release's own
fuzzing, the corpus size it started and ended with, and the fuzzing hours behind that corpus, and
SHALL name the corpus version used or say that none could be fetched. They SHALL give when a
nightly run last updated each target's corpus and name the targets whose corpus is 48 hours old or
older; a stale corpus SHALL NOT fail the release.

#### Scenario: Release results

- **WHEN** a user opens a release's fuzzing results
- **THEN** they see each target's corpus size and the hours of fuzzing behind it

#### Scenario: Nightly fuzzing stopped

- **WHEN** no nightly run has updated a target's corpus for three days and a release runs
- **THEN** the release fuzzes the target from that corpus, its results name the target and the corpus age, and the release is not failed for it
