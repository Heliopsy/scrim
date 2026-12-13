## 1. Guard

- [x] 1.1 `GuardScratch::withheld` reports the findings and the repair count of a withheld body; `Guard::max_repairs`
- [x] 1.2 Tests: case variants over the limit report every finding and the count; a repair that leaves a value reports the value still present

## 2. LLM proxy

- [x] 2.1 `GuardVerdict::Refused { refs, why }` from the core guard, with references mapped from entry ids
- [x] 2.2 The refusal message states the reason, up to three references and a next step, in every error shape
- [x] 2.3 Audit event and `request refused` log line carry the reason and the references
- [x] 2.4 Tests (`fail_closed.rs`): the production guard behind a redactor that misses case variants answers 422 naming reason, count, limit and reference, with no case variant of the value in any body; references are capped in the message only

## 3. Control plane and docs

- [x] 3.1 Audit attributes `why`, `detail`, `repairs`, `repair_limit`, `refs` survive ingestion (test in `internal/daemon`)
- [x] 3.2 `docs/troubleshooting.md`, linked from the README and the docs index
