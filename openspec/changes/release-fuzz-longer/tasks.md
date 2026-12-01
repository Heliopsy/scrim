## 1. Release fuzzing

- [x] 1.1 `release.yaml`: 45 minutes per target on a release, 5 on a pull request, from the plan; job timeout 70 minutes
- [x] 1.2 `scripts/fuzz.sh`: corpus age and staleness per target in the result, warnings on a stale corpus
- [x] 1.3 `scripts/release/results.sh`: the summary names stale targets and the corpus age

## 2. Docs

- [x] 2.1 docs/leak-assurance.md (Fuzzing), docs/limitations.md, CONTRIBUTING.md, the `fuzz.yaml` header
