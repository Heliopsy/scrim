# Tasks

## 1. Daemon side

- [x] 1.1 `internal/identity`: `Manager.SessionOf` walks a PID's ancestry against the live sessions' roots (PID and start time), fails closed with `ErrSessionUnchecked` while sessions are active; `sessionOfTree` shares the walk; verify: `TestSessionOf`
- [x] 1.2 `internal/daemon`: the admin socket's `peerOperator` refuses session processes and unreadable trees, audits and logs the refusal; verify: `TestPeerOperatorRefusesSessionProcesses`, `TestRunSessionCannotUseAdminAPI` (view off), watched failing with the check removed
- [x] 1.3 `internal/identity`, `internal/localapi`: mint, own paths and revoking another session refuse session processes without a token; verify: `TestSessionOf`, `TestRunSessionCannotUseAdminAPI`, watched failing with the checks removed
- [x] 1.4 `scrim run` keeps working: own paths asked before the mint, shared daemon readiness through the agent API; verify: `TestLeaseOwnedAndShared`, `TestRunSessionCannotUseAdminAPI`

## 2. Session side

- [x] 2.1 Lease endpoints carry the admin socket and info file; the namespace view hides them, the home mirror lists the gap; verify: `TestControlPaths`, `TestRunSessionCannotUseAdminAPI` (namespace view, layer alone)
- [x] 2.2 `run.network: proxy-only` masks the admin socket; verify: `TestRunNetworkPrintEnv`, `TestRunSessionCannotUseAdminAPI` (proxy-only, layer alone), watched failing without the mask

## 3. Warning

- [x] 3.1 `scrim run` warns and `scrim doctor` reports `approvals-reach` when the policy can ask, scrim runs as the agent's user and the session has the home mirror, no view or an open network; verify: `TestApprovalReach`, `TestRunWarnsApprovalReach`, `internal/cli` `TestDoctorWarnsApprovalReach`, watched failing with the warning removed

## 4. Docs

- [x] 4.1 docs/approvals.md, docs/run.md (scrim's own files, masks), docs/limitations.md, docs/agent-tools.md, docs/identity.md
