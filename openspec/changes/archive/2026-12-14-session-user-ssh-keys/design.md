# Design: the user's own ssh keys in a session

## Context

scrim's session ssh-agent (`internal/run/sshagent.go`) holds no key: it forwards list and sign
requests to the control plane as the session, and the control plane signs with catalog `ssh_key`
entries read from stores. The filesystem view hides `~/.ssh/id_*`, `SSH_AUTH_SOCK` is replaced, and
with `run.network: proxy-only` the user's agent socket is masked. A user whose keys live in
`~/.ssh` (the common case) has no key in the session at all.

Two processes can reach the keys: the `scrim run` launcher, which runs as the user outside the
session's namespace or sandbox, and the daemon, which may run as another user (system install), on
another host (central scrim behind the edge forwarder) or started earlier with another environment.

## Decisions

### D1. The launcher signs; the control plane decides

The launcher holds the session's agent socket already, runs outside the view, and inherits the
user's `SSH_AUTH_SOCK`. It reads the hidden key files and talks to the user's agent. The daemon is
the wrong place: a system daemon cannot read `~/.ssh`, a central one is on another machine, and
neither has the user's agent. Sending private keys to the daemon would also move them across a
process boundary for no gain.

Policy, approvals, grants and audit stay in the control plane. For each list and signature the
launcher calls the local API as the session (`/v1/ssh/user/keys`, `/v1/ssh/user/check`) with the
public key, a name and, for a signature, the data and the connection's session bindings. The
control plane parses the data with the same code as for catalog keys (login or SSHSIG only, session
identifier and host key checked against the binding), decides through the gate, audits, and answers
allow or deny. The launcher signs only after an allow.

These routes return a decision, never a key or a signature, so a session that calls them directly
gains nothing it could not get by asking the agent. They are refused to every caller that is not a
`scrim run` session (a pod behind the edge forwarder has no launcher holding user keys).

### D2. Which keys

- Hidden key files: the view's hidden entries under a home's `.ssh/` that parse as an OpenSSH or
  PEM private key. Taking them from the view's entries rather than re-matching patterns means any
  `run.fs-view-hide` entry under `~/.ssh` counts, and the namespace view, the Seatbelt view and the
  home mirror all work the same way. Files are found once at start (their public keys); each
  signature reads, parses, signs and wipes again, and refuses if the public key changed.
- The user's own agent: every key in the agent `SSH_AUTH_SOCK` named at start, listed per request
  (so `ssh-add` during the session works). Plain ssh outside the session would use them, and the
  session used to reach them before scrim replaced the variable.

A key both in a file and in the user's agent is signed by the agent, so its confirmations
(`ssh-add -c`) and destination constraints (`ssh-add -h`) apply; the launcher sends the session's
`session-bind@openssh.com` bindings to the user's agent first.

### D3. Encrypted keys: the user's agent, or skip with a message

The agent protocol cannot prompt, and a prompt from the launcher would share the session's
terminal, where the agent (and so the model) may see what is typed. A pinentry would work only on a
desktop and adds a dependency. So an encrypted key file is offered only when the user's agent holds
it; otherwise `scrim run` says at start which key and that `ssh-add` makes it usable (also during
the session). The public key of an encrypted OpenSSH file is read from the file itself (it is in
clear); a legacy encrypted PEM file needs its `.pub`.

### D4. Policy: `ssh.source`, a built-in allow, no per-host setting

User keys are `ssh.sign` requests with `ssh.source == "user"`, `secret.name` the file
(`~/.ssh/id_ed25519`) or `agent:<comment>`, and `secret.ref` `user-ssh://<base64url sha256 of the
public key>`. The reference gives grants a key to attach to (a grant needs a reference), and the gate
skips the store label lookup for it. Catalog keys get `ssh.source == "catalog"`.

The shipped default is `policy.default: deny`; without a rule the session would get no keys, which
is the bug. A built-in rule like `builtin.inject-bound` fixes it: `builtin.user-ssh-keys` allows a
session's user-key signatures for any host. `policy.builtin.user-ssh-keys` makes it ask or turns it
off. A per-host option is not added: a deny or ask rule on `dest.host` (with
`ssh-agent.known-hosts`) or `ssh.host_key` already says it, and it wins over the built-in allow.

### D5. `IdentityFile`, `IdentitiesOnly` and `ssh -i`

OpenSSH loads the public half of an identity file from the file itself, then `<file>.pub`, then the
private file's public section, and picks the agent key with that public key, also under
`IdentitiesOnly yes`. `ssh-keygen -Y sign -f <key file>` (git's `user.signingkey` as a path) does
the same. With the private file hidden and no `.pub` beside it, ssh cannot select the key: it
offers every agent key in turn and a server with the default `MaxAuthTries` (6) disconnects with
"Too many authentication failures" once the user has a few keys. Users with many keys often have no
`.pub` files, and generated commands, `ProxyCommand` hops and `GIT_SSH_COMMAND` name keys with `-i`.

So each hidden key file scrim's agent serves is shown, read-only, as its public key: one
authorized_keys line written to the view's directory (`fsview/ssh-public/<n>.pub`) from the parsed
public key, never from the file's bytes, and mounted (namespace view) or linked (home mirror) in
place of the file through the same replacement entries tool profiles and project file overlays use.
OpenSSH reads a public key line in an identity file as the key's public half. Only files the agent
serves are shown; every other hidden path keeps the hidden contract (an unreadable, empty file), and
so do scrim's own files. A key file changed during the session keeps showing the public key it had
at start; signing with it then fails with "the file changed since the session started", as before.

## Platforms

- Linux namespace view: as above, proven by `TestSSHUserKeysInSession`.
- macOS Seatbelt view (PR #228): its plan has the same hidden entries, so the launcher finds the
  same files; the sandbox denies the read in the session (EPERM), and ssh falls back to the `.pub`.
  Seatbelt cannot replace a file, so a hidden key stays denied there and `ssh -i` with a key that
  has no `.pub` cannot pick it. Not tested on macOS here.
- Home mirror: keys are served, and the mirror links each served key file to its public half, so
  `ssh -i $HOME/.ssh/<key>` picks the agent key. ssh's own `~` expansion uses the password database
  and reads the real `~/.ssh`, which stays readable (the mirror's documented gap).
- Windows: no session ssh-agent.

## Risks

- A session can call `/v1/ssh/user/check` with a made-up name to raise approvals; an approved one
  leaves a grant for that key's fingerprint. The approval shows the fingerprint, and the session
  can already raise approvals through the agent.
- Parsed RSA and ECDSA keys are not fully wiped (Go big integers), as for catalog keys.
