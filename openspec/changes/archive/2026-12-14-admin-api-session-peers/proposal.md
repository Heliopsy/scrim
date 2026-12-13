## Why

Approving an agent's request, granting, deny-all and listing scrim's own files are operator actions,
taken from a terminal outside the agent's session. With a user-level install (`scrim install
--user`, or the daemon `scrim run` starts itself) the agent runs as the daemon's user, and the admin
socket names its operator by peer user only, so it does not tell a process of a `scrim run` session
from a terminal of the same user. The agent API's operator routes (`GET /v1/own-paths`, minting a
session, revoking another session) do the same for a caller without a token. The admin socket and
`daemon.json` are also visible in the session.

## What Changes

- The admin socket's operator check refuses a peer that belongs to a live `scrim run` session: the
  session's root or one of its descendants, matched by PID and start time, of any user. While any
  session is active, a peer whose process tree cannot be read is refused too (fail closed). Each
  refusal is audited (`tool.admin`, outcome refused) with the peer's UID, PID and session, and
  logged.
- The agent API refuses the same peers on `GET /v1/own-paths`, `POST /v1/sessions` and `DELETE
  /v1/sessions/{id}` for another session; ending one's own session stays allowed.
- `scrim run` asks for scrim's own files before it mints its session, and checks a shared daemon's
  readiness through the agent API (`GET /v1/endpoints`) instead of the admin API.
- The namespace view hides the admin socket and the daemon info file like scrim's own files;
  `run.network: proxy-only` masks the admin socket although scrim's runtime directory is kept. The
  home mirror cannot hide them and lists that among its gaps.
- `scrim run` warns, and `scrim doctor` reports `approvals-reach`, when the policy can ask, scrim
  runs as the agent's user and the session has the home mirror, no view or `run.network: open`:
  the agent can then reach processes outside its session and get approvals decided there. The
  warning names the fixes: the namespace view with proxy-only, or `scrim install --system
  --agent-user`.
- No new setting.

## Impact

- Affected specs: deployment (operator authentication on the admin API), agent-identity (operator
  routes of the agent API), credential-injection (session view and masks).
- Affected code: `internal/identity` (`Manager.SessionOf`, mint check), `internal/daemon`
  (`peerOperator`, lease readiness and endpoints), `internal/localapi`, `internal/run`,
  `internal/fsview`, `internal/config`, `internal/policy`, `internal/status`, `internal/cli`.
- Docs: approvals.md, run.md, limitations.md.
- Behaviour users notice: `scrim approve`, `scrim approvals`, `scrim grants`, `scrim deny-all` and
  `scrim status`'s daemon details no longer work from inside a `scrim run` session, including the
  session's own shell; they work from any other terminal. `scrim install --system --agent-user` is
  unchanged.
