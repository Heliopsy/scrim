## Why

In the `scrim` session network, the first raw connection of a session could miss its `egress.raw`
decision. `scrim run` minted the session and started the agent at once, while the session's token
reached the data plane only with the next debounced snapshot push (200 ms by default). A session
with project values or a repository configuration waited for that push; one with neither did not.
A redirected `CONNECT` whose session the data plane did not list yet was then served as an
ordinary `CONNECT`: scrim answered with `200`, tried to intercept TLS, and sent a TLS alert. An ssh
client read the alert as its server's banner and failed with "banner exchange: ... invalid
format", and no approval was asked.

On a developer machine the namespace view's walk of a large home directory took longer than the
push, so the window stayed closed. On GitHub's `ubuntu-24.04` runners the session started within
the window and the acceptance suite's `TestSSHGit` failed every time.

## What Changes

- The daemon answers a session mint only once the data plane has applied a snapshot that lists the
  session. If the push fails, the session is ended and the mint fails.
- The data plane refuses a `CONNECT` marked `X-Scrim-Egress: redirected` that proves no session it
  knows (403 `egress_denied`), with a warning in its log and an audit entry. It never serves such
  a connection as an ordinary `CONNECT`.

## Impact

- `internal/localapi` (mint waits on `Server.SessionApplied`), `internal/agentapi`,
  `internal/daemon` (wires it to a synchronous push).
- `scrim-toolproxy`: redirected `CONNECT` handling.
- Specs: interception.
