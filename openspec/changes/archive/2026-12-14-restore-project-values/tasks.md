## 1. Boundary and control plane

- [x] 1.1 `ValueEntry.restore_sessions` (field 17), regenerated Go and Rust code
- [x] 1.2 `run.restore-project-values` (default on) in `internal/daemon`; `restore_sessions` set on unbound project values of the live sessions whose files hold the value, cleared when another source holds it; `TestProjectValuesRestoreSessions`

## 2. Data plane

- [x] 2.1 scrim-llm: `Resolved.restore_sessions`, `RestorePolicy::session`, effective class per request in streamed and complete restores; tests for a streamed `tool_use` input and for a credential that stays kept
- [x] 2.2 scrim-policy: `Caller.session`, `ValueIndex::restore_for`, gate accepts a project credential only for its session; tests
- [x] 2.3 scrim-dataplane: `Sessions::proven`, caller session in the LLM gate, restore sessions only on `scrim-project` credentials

## 3. Docs

- [x] 3.1 docs/run.md, AGENTS.md invariant, settings reference
