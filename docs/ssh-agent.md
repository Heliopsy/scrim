# ssh-agent

`scrim run` gives the agent an ssh-agent of scrim's own. ssh, git over SSH and `ssh-keygen -Y sign`
use it like any agent, but no key enters the session: the agent side gets public keys and
signatures. It serves two kinds of keys:

- keys in your stores, catalog entries with `ssh_key: true`, signed by the control plane;
- [your own keys](#your-own-keys): the private key files the session's filesystem view hides under
  `~/.ssh`, and the keys in the ssh-agent you started `scrim run` with, signed by `scrim run` outside
  the session.

Every signature is a policy decision (op `ssh.sign`) that can allow, deny or ask a human, and every
one is audited.

Spec: `openspec/specs/credential-injection` ("SSH agent" and the requirements
after it). Code: `internal/sshagent` (protocol), `internal/sshkeys` (keys, policy, signing),
`internal/sshuser` (your own keys), `internal/run/sshagent.go` (the session socket).

## How it fits together

```text
ssh / git ──▶ SSH_AUTH_SOCK ──▶ scrim run ──────────▶ scrim (control plane)
             <session>/        agent protocol,       POST /v1/ssh/keys, /v1/ssh/sign as the session:
             ssh-agent.sock    session bindings      catalog ssh_key entries, store read,
                                                     policy gate, approval, audit, signing
                               your own keys ──────▶ POST /v1/ssh/user/keys, /v1/ssh/user/check:
                               (hidden key files,    policy gate, approval, audit; a decision,
                               your own agent),      never a key or a signature
                               signed here after
                               an allow
```

1. `scrim run` listens on `ssh-agent.sock` in the session directory (mode 0600, this user only)
   and sets `SSH_AUTH_SOCK` to it. An inherited `SSH_AUTH_SOCK` is replaced, with a notice: the
   session reaches your own agent's keys only through scrim, with a decision and an audit entry for
   each signature.
2. The socket speaks the agent protocol. For a catalog key it forwards each list and sign request
   to the local API with the session token, so the control plane knows which session asks.
3. The control plane reads the key from its store, decides through the same gate as every other
   operation, signs, and drops the parsed key.
4. For one of your own keys, `scrim run` asks the control plane, as the session, whether the
   signature is allowed, and signs only after an allow (see [Your own keys](#your-own-keys)).

## Keys

A key is a catalog entry with `ssh_key: true` whose value is an SSH private key: OpenSSH or PEM,
ed25519, ECDSA or RSA, without a passphrase (the store protects it).

```yaml
catalog:
  entries:
    deploy:
      ref: bao://kv/agents/deploy#private_key
      ssh_key: true
    signing:
      ref: bao://kv/agents/signing#private_key
      ssh_key: true
      ssh_certificate: bao://kv/agents/signing#certificate   # optional OpenSSH certificate
```

Store the key with your store's own tools, or let an agent create one it can never read back
(`scrim secret put`, `secret_capture`). An `ssh_key` takes no `hosts` or `inject`: it is signed
with, never injected. Its value is still in the redaction set, so a key that turns up in a tool
result reaches the model as a placeholder.

The comment the agent lists is `scrim:<entry name>`. With a certificate the agent lists the key and
the certificate.

## Your own keys

The filesystem view hides `~/.ssh/id_*` from the session (the `run.fs-view-hide` default), so the
agent cannot read your private keys. ssh and git over SSH still work in the session, with no setup,
because scrim's agent serves those keys:

- **Hidden key files.** Each file the view hides under `~/.ssh` that holds an OpenSSH or PEM private
  key (the default `.ssh/id_*`, or any `run.fs-view-hide` entry under `~/.ssh` that matches one).
  `scrim run` runs outside the view: it reads the file once at start to learn its public key, and
  again for each allowed signature, parses it, signs and wipes the parsed key.
- **Your own ssh-agent.** Every key in the agent `SSH_AUTH_SOCK` named when you started `scrim run`.
  That agent signs, with its own confirmations (`ssh-add -c`) and destination constraints
  (`ssh-add -h`: scrim passes on the session binding). A hidden key file that your agent also holds
  is signed by your agent.
- **Encrypted key files** are served only when your own agent holds them. scrim never asks for a
  passphrase: an agent cannot prompt, and a passphrase typed into a terminal the session shares
  could reach the model. `scrim run` names each encrypted key your agent does not hold, at start:
  `ssh-add` it (before or during the session) and it is offered.

In the session, each key file scrim's agent serves reads as its public half: one read-only line,
`ssh-ed25519 AAAA... ~/.ssh/id_ed25519`, written from the parsed public key in place of the private
key. That is what lets `ssh -i` pick the agent's key (below). A hidden file scrim cannot serve (not
a key it can parse, or a legacy encrypted PEM key without a `.pub`) stays hidden: reading it fails.

The key bytes never enter the session: the session sees the agent protocol, public keys and
signatures. The control plane never sees them either: it gets the public key, a name and the data
to sign, and answers allow or deny.

Policy sees these signatures as `ssh.sign` with `ssh.source == "user"`, `secret.name` the key's name
(`~/.ssh/id_ed25519` for a file, `agent:<comment>` for a key only your agent holds) and
`secret.ref` `user-ssh://<SHA-256 of the public key>`. Only a `scrim run` session asks about them.
The built-in rule `builtin.user-ssh-keys` allows them for any host, as plain ssh would:

```yaml
- name: builtin.user-ssh-keys
  decision: allow                       # policy.builtin.user-ssh-keys
  when: op == "ssh.sign" && ssh.source == "user" && agent.kind == "session"
```

Deny and ask rules in your file still win. `policy.builtin.user-ssh-keys: ask` asks a human for each
signature (or grant window); `off` leaves them to your rules and `policy.default` (with
`default: deny`, the session gets none of your keys). There is no separate per-host setting: write
it as a rule, with the host named in `ssh-agent.known-hosts`:

```yaml
rules:
  - name: own-keys-github-only
    decision: deny
    when: op == "ssh.sign" && ssh.source == "user" && ssh.kind == "userauth" && dest.host != "github.com"
```

### IdentityFile, IdentitiesOnly and ssh -i

A `~/.ssh/config` with `IdentityFile ~/.ssh/id_ed25519` and `IdentitiesOnly yes` works unchanged,
as do `ssh -i ~/.ssh/id_ed25519`, `ProxyCommand` hops and `GIT_SSH_COMMAND` that name a key with
`-i`. ssh reads the public half from the identity file (in the session, the file shows it) or from
the `.pub` next to it, and offers the agent key that matches it first, also under `IdentitiesOnly
yes`. A key without a `.pub` works the same way.

This matters when you have many keys. Without the public half ssh cannot tell which agent key `-i`
means, offers each of them in turn, and a server with the default `MaxAuthTries` (6) disconnects
with "Too many authentication failures" before it reaches the right one.

The public half shown is the one the file held when the session started: replace a key file during
a session and its signatures fail ("the file changed since the session started") until you start a
new one.

### Commit signing

`git commit -S` with `gpg.format ssh` signs through the same agent. `user.signingkey` may name the
private key file (`~/.ssh/id_ed25519`: `ssh-keygen -Y sign` takes the public key from the file or
its `.pub` and asks the agent) or the key itself (`key::ssh-ed25519 AAAA...`). Each signature is
`ssh.kind == "sshsig"`, `ssh.namespace == "git"`.

### Where it works

| Platform and view | Your own keys |
| --- | --- |
| Linux, namespace view | Served. The key file shows its public half, mounted read-only; ssh picks the agent key with it. |
| macOS, Seatbelt view (not released yet) | Served, but Seatbelt can deny a file, not replace it: the hidden file is denied to the session, so ssh needs the `.pub` to pick the key ([limitations](limitations.md)). |
| Home mirror (macOS today, Linux without user namespaces) | Served. The mirror links the key file to its public half, so `ssh -i $HOME/.ssh/<key>` picks the agent key. ssh's own `~` comes from the password database and reads the real `~/.ssh`, so the key file stays readable to the session (a gap of the mirror, [run.md](run.md#home-mirror-fallback)). |
| `run.fs-view: off` | Nothing is hidden, so ssh reads the files itself; keys in your own agent are served. |
| Windows | No scrim ssh-agent; `SSH_AUTH_SOCK` is left as it is. |

With `run.network: proxy-only`, your agent's socket is masked in the session, but `scrim run`
reaches it from outside, so signing (`git commit -S`) works; ssh itself cannot connect anywhere in
that mode ([run.md](run.md#agent-network)).

## Policy

Rules see `op == "ssh.sign"`, the key's catalog entry (`secret.name`, `secret.ref`,
`secret.labels`), the session (`agent.*`), `tool.name == "ssh"`, and what scrim parsed from the
data to sign:

| Field | Meaning |
| --- | --- |
| `ssh.kind` | `userauth` (an SSH login), `sshsig` (`ssh-keygen -Y sign`, git commit signing), `list` while deciding which keys to offer |
| `ssh.user` | The login's user name, `git` for GitHub, GitLab and most git servers |
| `ssh.namespace` | The SSHSIG namespace: `git` for commit signing, `file` for files |
| `ssh.key` | SHA256 fingerprint of the signing key |
| `ssh.host_key` | SHA256 fingerprint of the server's host key, from a verified session binding; empty without one |
| `ssh.source` | `catalog` for a catalog `ssh_key` entry, `user` for [your own keys](#your-own-keys) |
| `dest.host` | The server's name, when its host key is listed in `ssh-agent.known-hosts` |

```yaml
rules:
  - name: git-over-ssh
    decision: ask
    when: >-
      op == "ssh.sign" && secret.name == "deploy" && ssh.kind == "userauth" &&
      ssh.user == "git" && dest.host == "github.com"
    grant: {ttl: 15m, scope: host}
  - name: commit-signing
    decision: allow
    when: op == "ssh.sign" && secret.name == "signing" && ssh.kind == "sshsig" && ssh.namespace == "git"
```

Data that is neither an SSH login nor an SSHSIG blob is refused before policy is asked: scrim's
agent is not a general signing oracle.

### Which host a login is for

OpenSSH 8.9 and later send `session-bind@openssh.com` before they authenticate: the server's host
key, the session identifier and the host key's signature over it. scrim verifies the signature and
checks that the login it is asked to sign carries that session identifier (and, with the
`publickey-hostbound` method, that host key). A signature made this way only authenticates to the
server holding that host key, so `ssh.host_key` is the server the signature is for.

The host key becomes a name only through `ssh-agent.known-hosts`, a list of known_hosts files you
control:

```yaml
ssh-agent:
  known-hosts: [/etc/scrim/ssh_known_hosts]
```

The first plain host name on the line listing the key is `dest.host` (`[host]:port` is written
`host:port`); hashed and wildcard entries are skipped and a `@revoked` line names nothing. Do not
point this at `~/.ssh/known_hosts`: the agent can write there, and a line it adds would give another
server a trusted name. Without the setting, or for a key no file lists, `dest.host` is empty and
rules can still match `ssh.host_key`.

A client that sends no binding (older OpenSSH, Go's `x/crypto/ssh`, some libraries) gets an empty
`ssh.host_key` and `dest.host`, so rules that name a host do not match it.

### Which keys are listed

When the client lists keys, the user and the kind of signature are not known yet. A key is listed
when some request could be allowed or asked for: rules are evaluated with `ssh.user`, `ssh.kind`
and `ssh.namespace` unknown, an allow or ask rule that depends on them counts as matching, and a
deny rule that depends on them does not. The host is known, since OpenSSH binds before it lists.
Listing decides what to offer, not what to sign: each signature is decided again with everything
known. Break-glass deny-all lists nothing.

### Approvals

An ask rule holds the signature until a human answers (`scrim approve`, a notifier link); ssh waits.
A timeout or a denial fails the signature, and ssh reports `Permission denied (publickey)`.
`scrim approvals list` shows what the signature is for, for example
`ssh login git@github.com`.

Approving creates a grant, as for every ask ([approvals.md](approvals.md)), so later signatures
for the same key and host go through until it expires. When the request had no destination host (no
`ssh-agent.known-hosts` name for the server, a client without a session binding, or an SSHSIG
signature), the grant covers every signature with that key, on any server, until it expires. To
approve each signature on its own, give the rule `grant: {scope: once}`.

## What the agent side cannot do

- Add, remove or replace keys, or lock and unlock the agent: those requests fail.
- Use a forwarded agent. A connection that binds with `is_forwarding` comes from a remote host
  through `ssh -A`; it is refused, and every list and signature on it after that.
- Read a key. The local API has no route that returns one; errors and audit entries name the
  catalog entry and fingerprints, never key material.
- Sign as another session: the socket presents its own session's token, and the control plane
  checks it belongs to this process tree.

## Audit

Every signature leaves a `decision` entry with `action: ssh.sign`, the key's reference, the rule,
the outcome and `ssh_kind`, `ssh_user`, `ssh_namespace`, `ssh_key`, `ssh_host_key` and `ssh_source`;
its target is `dest.host` or `ssh`, and its agent is the session. A signature with one of your own
keys has the reference `user-ssh://...` and the key's fingerprint; neither the data signed nor the
signature is recorded. Requests refused before policy (unparseable data, a binding mismatch, a
forwarded channel, a key scrim does not hold) are recorded with rule `ssh-agent` and the reason.

## Limitations

- An `IdentityAgent` or `IdentityFile` in the user's `~/.ssh/config` takes precedence over
  `SSH_AUTH_SOCK`. The wrapper cannot stop an agent that talks to another agent socket it finds;
  the filesystem view hides key files, not other agents' sockets.
- Keys come from the catalog of the daemon's own selection; catalog variants by agent or namespace
  are not applied to ssh keys yet.
- Parsed RSA and ECDSA keys live in Go big integers for the length of one request and cannot be
  wiped; ed25519 keys are wiped after use.
- Encrypted (passphrase-protected) keys and security keys (`sk-*`) are not supported as catalog
  keys. As your own keys they work only through your own ssh-agent.
- Your own key files are found once, when the session starts: a key created later is not served
  until the next session. Keys added to your agent later are.
- A hidden key file shows the public half it had when the session started; a key file replaced
  during the session stops signing until the next one.
- On macOS with the Seatbelt view (not released yet) a hidden key file stays denied, since Seatbelt
  cannot replace a file: ssh with `-i` or `IdentitiesOnly` needs the `.pub` next to it to pick it.
- Agent pods in Kubernetes get the socket from the edge forwarder, which carries each connection to the
  central scrim ([edge-forwarder.md](edge-forwarder.md)); the keyring and policy are the same.

## Tests

- `internal/sshagent`: the protocol against `x/crypto/ssh/agent`'s client, refused add, remove,
  lock and unlock, session bindings that do not verify, forwarded connections, and a login to an
  `x/crypto/ssh` server through the agent; the parser on logins, hostbound logins, SSHSIG blobs and
  malformed data.
- `internal/sshkeys`: listing by policy, signatures allowed, denied and refused, per-signature and
  grant-window approvals, ed25519, ECDSA, RSA with SHA-2 and a certificate, an encrypted key not
  offered, every outcome audited, and no key material in any audit entry or error.
- `internal/sshkeys` (`user_test.go`): your own keys offered and decided on `ssh.source`, denied by a
  deny rule, refused for data that is not a login or SSHSIG, refused to callers that are not a
  session, hidden by break-glass, grant windows per key, every decision audited.
- `internal/sshuser`: hidden key files found (plain, encrypted with the public key from the file,
  non-keys skipped), the list (catalog keys, usable files, your agent's keys), signatures by the
  file and by your own agent only after an allow, nothing signed after a deny, an encrypted key your
  agent does not hold named and not offered, and no key material in any error or log.
- `internal/run`: `SSH_AUTH_SOCK` in the plan, and the session socket answering as the session.
- `TestSSHAgentGitOverSSH` (`internal/daemon`): a throwaway sshd with a bare repository in rootless
  podman, a daemon whose only copy of the key is an environment store, and real `git` and OpenSSH.
  Clone and push succeed after approval, a denied signature fails the push and the server keeps
  the first commit, and the key appears in no output, log or audit entry. It runs in CI with
  `SCRIM_TEST_PODMAN=1` (job `ssh-agent`) and skips locally without podman.
- `TestSSHUserKeysInSession` (`internal/daemon`, Linux): a real `scrim run` session with the
  namespace view over a home with `~/.ssh/id_test`, against the same throwaway sshd. In the session
  `cat ~/.ssh/id_test` fails, `ssh -o IdentitiesOnly=yes -i ~/.ssh/id_test` (from an ssh config with
  `IdentityFile` and `IdentitiesOnly yes`) logs in, git clones and pushes over SSH, and two commits
  signed with `user.signingkey` as the file and as `key::` verify. Each signature is audited as the
  session with the key's fingerprint, and the key appears in no output, log or audit entry. Without
  the change it fails with ssh's `Load key "~/.ssh/id_test": Permission denied`. Same CI job.
