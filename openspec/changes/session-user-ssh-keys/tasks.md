# Tasks

## 1. Control plane

- [x] 1.1 `internal/policy`: `ssh.source` (`catalog`, `user`), built-in rule `builtin.user-ssh-keys` with `policy.builtin.user-ssh-keys`; verify: `TestBuiltinUserSSHRule`, `TestBuiltinInjectRule`
- [x] 1.2 `internal/sshkeys`: `UserKeys` and `CheckUser` for sessions only, same parsing and binding checks as catalog keys, `user-ssh://` reference, `ssh_source` in audit; `ParseKey` and `SignWith` exported; verify: `TestUserKeysOfferedAndChecked`, `TestUserKeyGrantWindow`
- [x] 1.3 `internal/gate`: no store label lookup for user keys; verify: `TestUserKeysOfferedAndChecked`
- [x] 1.4 `internal/localapi`: `POST /v1/ssh/user/keys`, `POST /v1/ssh/user/check`, client methods

## 2. Launcher

- [x] 2.1 `internal/sshuser`: hidden key files from the view's entries, encrypted keys through the user's agent only, signing by file or by the user's agent after an allow, session bindings passed to the user's agent, older daemon tolerated; verify: `TestDiscover`, `TestBackend`, `TestBackendWithoutUserAgent`
- [x] 2.2 `internal/run`: the session agent's backend, keys set after the view is built, warnings for unusable keys, messages; verify: `TestPrepareServesSSHAgentAsTheSession`, `TestBuildSSHAgent`

## 3. End to end

- [x] 3.1 `TestSSHUserKeysInSession` (`internal/daemon`, Linux, podman sshd): under `scrim run` with the namespace view `cat ~/.ssh/id_test` fails, `ssh -o IdentitiesOnly=yes -i ~/.ssh/id_test` logs in, `git push` over SSH succeeds, commits signed with the key file and with `key::` verify, every signature audited, no key material anywhere; watched failing without the change (`Load key ... Permission denied`)

## 4. Docs

- [x] 4.1 docs/ssh-agent.md ("Your own keys"), docs/run.md (what replaces hidden keys), docs/limitations.md, docs/policy.md, docs/agent-tools.md, generated configuration and CLI reference
