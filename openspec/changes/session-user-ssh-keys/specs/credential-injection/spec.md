## ADDED Requirements

### Requirement: Session ssh-agent serves the user's own keys

`scrim run` SHALL serve the user's own ssh keys through the session's ssh-agent: each private key
file the session filesystem view hides under a home's `.ssh`, and each key in the ssh-agent that
`SSH_AUTH_SOCK` named when the session started. The launcher SHALL sign outside the session, only
after the control plane allowed the signature as `ssh.sign` with `ssh.source == "user"`, and no key
material SHALL enter the session or reach the control plane.

#### Scenario: Push with a hidden key

- **WHEN** the namespace view hides `~/.ssh/id_ed25519`, its `.pub` is visible, and the agent runs
  `git push` over SSH with `IdentityFile ~/.ssh/id_ed25519` and `IdentitiesOnly yes`
- **THEN** `cat ~/.ssh/id_ed25519` fails in the session, the push succeeds, and the audit log has
  an allowed `ssh.sign` for that key's fingerprint and the session

#### Scenario: SSH commit signing

- **WHEN** the agent runs `git commit -S` with `gpg.format ssh` and `user.signingkey` naming the
  hidden key file or `key::<public key>`
- **THEN** the commit is signed through scrim's agent and `git verify-commit` accepts it

### Requirement: Encrypted user keys go through the user's agent

An encrypted key file SHALL be used only through the user's own agent, and `scrim run` SHALL name
each encrypted key that agent does not hold.

#### Scenario: Encrypted key not in the user's agent

- **WHEN** a hidden key file is encrypted and the user's own agent does not hold it
- **THEN** `scrim run` names the key at start and the session's agent does not offer it

### Requirement: User key signatures are decided and audited

Only a `scrim run` session SHALL get decisions about user keys. Each decision SHALL go through the
policy gate and be audited with the key's fingerprint and the session, never the data signed.

#### Scenario: Denied by a rule

- **WHEN** a deny rule matches a signature with the user's key
- **THEN** nothing is signed and ssh fails with `Permission denied (publickey)`

#### Scenario: Asked by another caller

- **WHEN** a caller that is not a `scrim run` session asks about user keys
- **THEN** the request is refused

### Requirement: The user's own ssh keys work out of the box

The system SHALL ship a built-in rule, `builtin.user-ssh-keys`, allowing
`op == "ssh.sign" && ssh.source == "user"` for a `scrim run` session, after the configured rules,
so deny and ask rules still win. `policy.builtin.user-ssh-keys` SHALL select allow (default), ask
or off.

#### Scenario: Default configuration

- **WHEN** no rule names `ssh.sign` and a session signs a login with the user's own key
- **THEN** the signature is allowed by `builtin.user-ssh-keys`, for any host

#### Scenario: Switched off

- **WHEN** `policy.builtin.user-ssh-keys` is `off` and `policy.default` is `deny`
- **THEN** the session's agent offers none of the user's keys
