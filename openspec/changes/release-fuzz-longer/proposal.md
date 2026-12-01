## Why

A release fuzzed each target for 10 minutes (docs/limitations.md), a sixth of one nightly run, so
the release's own fuzzing added little to the corpus it started from. The targets already run as
parallel jobs that need only the plan, so a longer run costs wall-clock time once, not per target.
The release also did not say when the corpus it started from was stale: a nightly run that failed
or did not run for days left the release reporting the same hours as if it had.

## What Changes

- Release: every target for 45 minutes (was 10), still one GitHub-hosted job each and all at once,
  beside the builds. The fuzzing jobs now end about 25 minutes after the rest of the release's
  results, so a release takes about an hour instead of about 30 minutes. A pull request that runs
  the release pipeline checks the pipeline, not the code, so it fuzzes each target for 5 minutes
  instead of 10.
- `scripts/fuzz.sh run` records, per target, when a nightly run last updated its corpus
  (`corpus.updated`, from `stats.json`, else the corpus commit), its age in hours and whether it is
  stale (48 hours or older), and warns; `corpus-fetch` warns when the corpus commit is that old.
- The release summary names the stale targets and the corpus age. A stale corpus does not fail the
  release.

## Impact

- Affected specs: leak-assurance (Fuzzing schedule, Fuzzing results report the corpus; modified).
- Affected code: .github/workflows/release.yaml, .github/workflows/fuzz.yaml (comment),
  scripts/fuzz.sh, scripts/release/results.sh.
- Docs: docs/leak-assurance.md (Fuzzing), docs/limitations.md, CONTRIBUTING.md.
- Cost: 12 targets times about 47 runner minutes, about 9.5 hours of GitHub-hosted runner time per
  release (was about 2.3), free on a public repository. The 12 jobs hold 12 of the concurrent job
  slots for 47 minutes.
