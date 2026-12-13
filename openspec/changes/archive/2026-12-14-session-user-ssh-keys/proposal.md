## Why

Under `scrim run` with the namespace view, `git push` over SSH fails with
`Load key "~/.ssh/id_ed25519": Permission denied`. The default `run.fs-view-hide` hides `.ssh/id_*`
(not the `.pub`), which is right: the agent must not read private keys. But nothing replaces them:
`SSH_AUTH_SOCK` points at scrim's ssh-agent, which offers only catalog `ssh_key` entries, and the
user's own agent is replaced (and masked with `run.network: proxy-only`). Committing works, pushing
does not, and SSH commit signing fails too.

## What Changes

- New: `scrim run` serves the user's own ssh keys through scrim's session ssh-agent: each private
  key file the filesystem view hides under `~/.ssh`, and every key in the ssh-agent the user's
  `SSH_AUTH_SOCK` named when the session started. The launcher signs outside the session (a key file
  is read, parsed and wiped per signature; a key the user's agent holds is signed by that agent,
  with the session binding passed on). An encrypted key file is served only when the user's agent
  holds it; `scrim run` names the others at start. No key bytes enter the session or reach the
  control plane.
- New: `POST /v1/ssh/user/keys` and `POST /v1/ssh/user/check` on the local agent API, for sessions
  only: the control plane decides which user keys to offer and each signature through the policy
  gate (asks, grants, audit), and returns a decision, never a key or a signature.
- New: rules see `ssh.source` (`catalog` or `user`); user keys have `secret.name` `~/.ssh/<file>` or
  `agent:<comment>` and `secret.ref` `user-ssh://<sha256 of the public key>`; audit entries carry
  `ssh_source`.
- New: built-in rule `builtin.user-ssh-keys` (setting `policy.builtin.user-ssh-keys`: allow
  (default), ask, off) lets a session sign with the user's own keys for any host, as plain ssh
  would. Deny and ask rules still win; no separate per-host option, since rules already express it.
- Changed: the notice about the replaced `SSH_AUTH_SOCK`, the `run.ssh-agent` description and the
  proxy-only gap now say the user's ssh keys work through scrim's agent; gpg signing still does not.

## Impact

- Specs: credential-injection (new requirements "Session ssh-agent serves the user's own keys" and
  "The user's own ssh keys work out of the box").
- Code: new `internal/sshuser` (key file discovery, the launcher's backend), `internal/sshkeys`
  (`user.go`: decisions for user keys; `ParseKey`, `SignWith` exported), `internal/localapi` (routes
  and client), `internal/policy` (`ssh.source`, built-in rule), `internal/gate` (no label lookup for
  user keys), `internal/run` (wiring, messages), `internal/daemon` (assertion, e2e test).
- Behaviour: with default settings a `scrim run` session can sign with the user's own ssh keys and
  their agent's keys, each signature audited. `policy.builtin.user-ssh-keys: off` restores the
  previous behaviour.
- Upgrades: a newer `scrim run` against an older daemon offers only catalog keys and logs why.
