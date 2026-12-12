# Approvals, grants and break-glass

When a rule decides `ask` (see [policy.md](policy.md)), scrim holds the operation, records a pending
approval in the state backend and sends it to every configured notifier. The first decision that
arrives settles it. Nobody answering within the timeout is a denial.

```text
pending ──approve──▶ approved, and a grant is created
   │ ────deny──────▶ denied
   │ ────timeout───▶ expired (denied)
   └────abandoned──▶ expired (denied): every request waiting on it went away
```

An approval moves out of pending exactly once. A second button tap, a replayed link, or a decision
from a second notifier is refused and changes nothing. Every transition, every notification and
every refused link is written to the audit log in the same transaction as the change.

Egress requests (`egress`, `egress.raw`) that ask the same question at the same time share one
approval and one notification: same agent and session, action, secret or connection reference,
destination and rule. Five parallel `git` connections to `github.com:22` wait on one approval, and
allowing it once lets all five through. A request that joins a pending approval does not count
against `ratelimit.approvals`. When every request waiting on an approval has gone away (the client
closed the connection, or gave up), the approval is abandoned: it is marked expired by
`scrim:abandoned`, with an `approval.abandoned` audit entry, and its notifications are closed.
Approving it afterwards is refused as already decided, since nothing would be released.

Notifications carry names and metadata: agent, action, secret reference, destination host, method
and path (without its query string), tool, rule and reason. They never carry a secret value or a
request body.

## Settings

| Key | Default | Meaning |
| --- | --- | --- |
| `approvals.timeout` | `90s` | How long an approval waits before it is denied. A rule's `approval.timeout` overrides it. |
| `approvals.public-url` | empty | Base URL where approvers' devices reach the decision endpoint, e.g. `https://scrim.example.org`. Without it notifiers get no buttons and you decide with `scrim approve`. |
| `approvals.signing-key` | empty | Reference (`env:NAME`, `file:/path`) to a key of at least 32 bytes that signs decision links. Set it whenever the state backend is not memory or there is more than one replica; without it each process uses a random key and its links die with it. |
| `approvals.poll-interval` | `1s` | How often a held operation re-reads its approval, which bounds how long a decision recorded on another replica takes to release it. |
| `grants.default-ttl` | `30m` | Grant duration when neither rule nor approver chooses one. |
| `grants.max-ttl` | `8h` | Longest grant anything can create. A rule's `grant.max_ttl` can only lower it. |
| `policy.deny-all` | `false` | Break-glass from configuration. |
| `policy.deny-all-refresh` | `1s` | How often each replica re-reads the break-glass state. |
| `admin.url` | empty | Where `scrim approve` and friends reach the admin API: `unix:/path` or `http(s)://host:port`. Empty means `unix:$XDG_RUNTIME_DIR/scrim/admin.sock`, or `unix:$TMPDIR/scrim-<uid>/admin.sock` without `$XDG_RUNTIME_DIR` ([running.md](running.md#runtime-directory)). |

The `approvals.timeout` default stays below the two minutes Claude Code's Bash tool waits for a
command (`BASH_DEFAULT_TIMEOUT_MS`, 120000 by default). If you raise `approvals.timeout`, raise
`BASH_DEFAULT_TIMEOUT_MS` above it as well, or an answer given late arrives after the agent killed
the command, and its retry asks again.

Approval requests are rate-limited per agent (`ratelimit.approvals.*`, by default a burst of 30 and
300 per hour; see [state-and-observability.md](state-and-observability.md)). A request refused by
the limit is denied without an approval. The first refusal is announced once, at most every 10
minutes per agent, on the desktop and terminal notifiers, naming the limit; answering "Always" on
an approval stops that destination from asking again.

The full list is in [configuration.md](configuration.md). Each key is also an environment variable
(`SCRIM_APPROVALS_TIMEOUT`) and, where marked in
`scrim config show`, a flag (`--approvals-timeout`).

## Decision links

Each notifier gets its own pair of links:

```text
https://scrim.example.org/v1/approvals/<id>/decide?t=<token>
```

The token is `v1.<key id>.<payload>.<HMAC-SHA256>`, where the payload names the approval, the
action (approve or deny), the expiry (the approval's) and the notifier. A link is refused if it
was forged, signed with a key scrim no longer has, issued for another approval, or expired.

Opening a link with GET shows the request and a confirm button and decides nothing, so chat link
previews and mail scanners cannot approve anything. POST decides; that is what the ntfy buttons do.

There is one signing key. Changing it invalidates the links already sent (`token_invalid`), so
change it when no approval is pending; an approval whose link stopped working can still be decided
with `scrim approve`.

The Helm chart sets `approvals.signing-key` for central scrim unless your `config` does: it
generates a key into the Secret `<fullname>-approvals` on the first install and reads it back on
every upgrade, or takes it from `secrets.existing.approvals`
([kubernetes.md](kubernetes.md#approvals-signing-key)).

## Notifiers

### ntfy

[ntfy](https://ntfy.sh) pushes to a phone with **Approve** and **Deny** buttons. The buttons POST
straight to scrim's decision links, so ntfy never carries a decision and the phone needs to reach
`approvals.public-url`.

| Key | Meaning |
| --- | --- |
| `notify.ntfy.url` | ntfy server, e.g. `https://ntfy.sh` or your own. Setting it enables the notifier. |
| `notify.ntfy.topic` | Topic to publish to. Anyone who can read it sees approval metadata: use an access-controlled topic, or at least a long random name. |
| `notify.ntfy.token` | Reference to an ntfy access token, sent as `Authorization: Bearer`. |
| `notify.ntfy.priority` | 1 to 5, default 4. |

```yaml
approvals.public-url: https://scrim.example.org
approvals.signing-key: file:/run/credentials/scrim/approval-key
notify.ntfy.url: https://ntfy.example.org
notify.ntfy.topic: scrim-approvals-7f3a9c
notify.ntfy.token: env:SCRIM_NTFY_TOKEN
```

Subscribe to the topic in the ntfy app. Without `approvals.public-url` the message says which
`scrim approve` command to run instead.

`just e2e-ntfy` runs an approve and a deny round trip against a local ntfy in rootless podman; CI
runs the same test.

### Webhook

The webhook notifier sends each approval to an HTTP approval service and accepts its decision in
the response, by polling, or by a callback to the decision link. Its format is
[nono's approval webhook protocol v1](https://github.com/nolabs-ai/nono/blob/main/docs/protocols/approval-webhook-v1.md),
so one approval service can serve both tools.

| Key | Meaning |
| --- | --- |
| `notify.webhook.url` | Submit URL, e.g. `https://approvals.example.org/api/v1/approvals`. https, or http to a loopback host. Setting it enables the notifier. |
| `notify.webhook.secret` | Reference to a shared secret (at least 32 bytes) for request signatures. |
| `notify.webhook.hold` | Longest time one request may be held open, default `30s`; sent as `X-Nono-Timeout-Secs`, capped by the approval's remaining time. |
| `notify.webhook.poll-interval` | Pause between polls when the receiver does not hold, default `2s`. |

**Submit.** `POST <url>`:

```json
{
  "backend": "webhook",
  "request": {
    "capability_type": "endpoint",
    "request_id": "<approval id>",
    "session_id": "<agent session, or agent id>",
    "reason": "Writes to GitHub need a human",
    "child_pid": 0,
    "route_id": "github-write",
    "credential_route": "bao://kv/agents/github",
    "upstream": "api.github.com",
    "method": "POST",
    "path": "/repos/acme/app/issues",
    "rule_label": "github-write[POST /repos/acme/app/issues]",
    "scrim": {
      "agent": "claude-laptop",
      "agent_kind": "session",
      "action": "inject",
      "ref": "bao://kv/agents/github",
      "rule": "github-write",
      "expires_at": "2026-11-20T12:02:00Z",
      "approve_url": "https://scrim.example.org/v1/approvals/<id>/decide?t=...",
      "deny_url": "https://scrim.example.org/v1/approvals/<id>/decide?t=...",
      "summary": "claude-laptop: inject bao://kv/agents/github toward api.github.com"
    }
  }
}
```

`capability_type` is `endpoint` when there is a destination host, `command` (with `command`,
`caller`, `intercept_rule`) for a tool or command, and `secret` for store writes, generation and
capture, which have no nono equivalent. Receivers must ignore fields they do not know.

**Answer.** `200` with a final status, or `202` with `{"state": "pending"}` after holding the
request:

```json
{ "request_id": "<id>", "state": "granted", "decision": "granted" }
{ "request_id": "<id>", "state": "denied", "decision": "denied", "reason": "not today" }
{ "request_id": "<id>", "state": "pending" }
```

nono's spellings are accepted (`approve`, `allow`, `reject`, `block`, the `_session` variants, which
scrim treats as plain grant and deny). Session-wide answers have no meaning for scrim: grants are
created by scrim from the rule's grant settings.

**Poll.** `GET <url>/<request_id>` with the same hold semantics, repeated until a final state or the
approval expires.

**Callback.** Instead of answering, the receiver can POST to `request.scrim.approve_url` or
`deny_url` whenever its human decides. The token in the link is the authority.

**What settles.** A grant or denial settles the approval through the same single-use token check as
a phone button. A `timeout` answer, any non-2xx status, a redirect (never followed), or a body
without a recognised decision settles nothing; the approval stays pending for other notifiers and is
denied when it expires. This is where scrim differs from nono, which denies on the spot: here a
broken webhook cannot deny on behalf of a human who answers on the phone.

**Signatures.** With `notify.webhook.secret` set, every request carries:

```text
X-Scrim-Timestamp: <Unix milliseconds>
X-Scrim-Request-Id: <random nonce, fresh per HTTP request>
X-Scrim-Content-SHA256: sha256:<hex digest of the exact body bytes>
X-Scrim-Signature: hmac-sha256=<base64url HMAC-SHA256(secret, canonical)>
```

with `canonical` being these lines joined by `\n`:

```text
scrim-webhook-v1
<METHOD>
<path and query as sent>
<timestamp>
<request id>
<digest>
```

A receiver must check the signature, reject timestamps outside a short skew window and reject a
reused request ID. `webhook.Verify` in `internal/notify/webhook` is a reference implementation.
nono's signed variant (ECDSA keys from platform enrollment) is not supported; responses are
trusted on the strength of TLS to the configured URL.

### Plugins

Any other channel can be added as a notifier plugin, a separate executable configured under
`notify.plugins.<name>`. It gets the same summary and decision links as the built-in notifiers and,
like them, only delivers. See [plugins.md](plugins.md).

### Desktop

With `notify.desktop.enabled: auto` (the default) a daemon running as your own user shows each
approval as a desktop notification, through the notification server on its session bus (GNOME,
KDE Plasma, dunst, mako and most others). `on` makes a missing server an error at startup; `off`
turns it off. A daemon running as root, or without a session bus, has none.

The notification carries the same fields as the other notifiers, never a value. It gets buttons,
"Allow once", "Deny" and, for an egress approval, "Always", only when the approval belongs to a
`scrim run` session whose network is closed (`run.network: scrim` or `proxy-only`): the session bus
is masked in such a session, so nothing in it can press a button. For any other approval, and on a
notification server without buttons, the notification shows the `scrim approve` and `scrim deny`
commands instead. A button press settles the approval as the operator `desktop:<user>`, through the
same path as `scrim approve` (`--always` for "Always"); a press is accepted only from the bus name
that owns `org.freedesktop.Notifications`, never from another program on the bus.

Notifications have normal urgency, and scrim closes them as soon as their approval is settled from
anywhere (a button, `scrim approve`, a link, break-glass), expires or is abandoned, so no buttons
are left on screen for an approval that is gone. A press that cannot settle the approval says why
in a new notification: when "Always" can leave no grant, the approval stays pending and is shown
again with the reason and "Allow once" and "Deny"; a press that comes after the approval expired or
was decided elsewhere gets a short notice.

### Terminal

With `notify.terminal.enabled` (default on) the control plane prints each approval to its log
stream: the terminal of `scrim proxy`, the journal of a service, and `run-daemon.log` in the state
directory for the daemon `scrim run` starts itself, never the terminal of the agent:

```text
scrim: approval 3f9c... pending (claude-laptop: inject bao://kv/agents/github toward api.github.com, rule github-write, expires in 2m0s)
  scrim approve 3f9c...
  scrim deny 3f9c...
```

From any shell that can reach the admin API:

```sh
scrim approvals list                      # pending; --status all|approved|denied|expired, --agent, --json
scrim approvals show <id>
scrim approve <id> --ttl 1h --reason "release window"
scrim deny <id> --reason "not during the freeze"
```

Without desktop buttons (over ssh, without a notification server, with `run.network: open`) you
do not need to copy ids:

```sh
scrim approve --latest            # the newest pending approval of your own scrim run sessions
scrim approve --latest --always
scrim deny --latest
scrim approvals watch             # shows each new approval and asks: y once, a always, n deny, s skip
```

"Your own sessions" are the `scrim run` sessions bound to the user the admin socket's caller runs
as (every session for root, or for a caller with `admin.token` over TCP). `--latest` prints the
approval it decided. Run `scrim approvals watch` in a terminal of its own, not the agent's; with
`--no-prompt` (or when its input ends) it only prints each approval and its commands, and `--all`
shows every pending approval.

`--ttl` is capped at the rule's `grant.max_ttl` and `grants.max-ttl`; the output says when it was.
The operator's name comes from the admin connection and is recorded as the approver.

The admin socket accepts the user scrim runs as and root, by peer credentials, and never a process of
a `scrim run` session: the session's root and everything it started, with or without the session
token. That holds when the agent runs as the operator's user (`scrim install --user`, or the daemon
`scrim run` starts itself), so approve from a terminal outside the session. While a session is
active, a caller whose process tree scrim cannot read (the process is gone, `/proc` is unreadable,
the platform does not report it) is refused as well, and each refusal is audited as `tool.admin`
with the caller's user, process and session. See [run.md](run.md#scrims-own-files) and
[limitations.md](limitations.md).

## Egress approvals

Programs in a `scrim run` session read the real values of the project's files and the environment
([run.md](run.md#real-values-and-egress)). When the forward proxy finds one of those values in a
request toward a host the value is not bound to, it decides the operation `egress`, with the
value's `secret.*` attributes and the request's `dest.*`. A deny rule refuses, an allow rule lets it
through, and with no rule scrim asks, whatever `policy.default` says:

```yaml
rules:
  - name: db-password-to-our-api
    decision: allow
    when: op == "egress" && secret.ref.endsWith("#DB_PASSWORD") && dest.host == "api.internal.example"
  - name: never-to-paste-sites
    decision: deny
    when: op == "egress" && dest.host in ["pastebin.com", "gist.github.com"]
```

The approval goes to every configured notifier; on a desktop the default desktop notifier shows it,
so the default setup needs no notifier configured. `scrim run` does not print it in the agent's
terminal: anything written there while the agent runs garbles a full-screen agent. Without a
desktop notifier `scrim run` says before the agent starts how to answer, and lists the approvals
asked after the agent exits ([run.md](run.md#real-values-and-egress)). Answer it from the
notification or from a terminal outside the session (`scrim approvals list` shows its ID):

```sh
scrim approve <id>            # allow once: releases the held request only
scrim approve --always <id>   # also allow this value toward this host from now on
scrim deny <id>               # 403 egress_denied, nothing is sent
```

`--always` (the admin API's `"always": true`) leaves a grant for the agent identity on
`value://<fingerprint>` and the host. The fingerprint is an HMAC of the value with the placeholder
key, so the grant names no value, covers the same value under any file or variable, and stops
matching when the value changes or the placeholder key rotates. It has no expiry and no use limit:
`grants.max-ttl` does not apply, since it is a binding you chose, not a lease. It covers every later
session of the same agent identity (each `scrim run` is a new session) and survives restarts.
`scrim grants list` shows its expiry as `never` (the admin API as 2262-04-11T23:47:16.854775807Z,
the latest time every state backend stores); `scrim grants revoke <id>` ends it. When no grant can
be left (a request without a known agent identity, for one), `--always` is refused with the reason
and the approval stays pending, so you can still allow it once or deny it; it never falls back to
allow once in silence. A press of "Always" on a desktop notification that is refused this way shows
the notification again with the reason and the "Allow once" and "Deny" buttons. `--always` is
refused for any other kind of approval.
Break-glass deny-all refuses every egress without asking.

A refused request tells the agent which approval it waited on and what to do next. The 403
`egress_denied` (and `policy_denied`) body carries them next to the message, so the agent can name
the approval to you:

```json
{"error": {"type": "scrim_tool_proxy_error", "code": "egress_denied",
  "message": "the request carries the value of `project://app/.env#PGPASSWORD`, which may not go to https://paste.example: approval timed out (approval 3f9c...); nothing was sent",
  "approval_id": "3f9c...",
  "hint": "approval 3f9c... got no answer in time; ask your user to answer the next one (the desktop notification, scrim approvals watch, or scrim approve --latest, with --always to allow it from now on), then retry"}}
```

A request refused by the approvals rate limit has a hint and no approval id.

### Connections scrim cannot read

With the session network, every connection a program of the session opens goes through scrim.
TLS with a server name and HTTP are read and scanned as above. Anything else (ssh, a database
protocol, TLS a client pins, SMTP) cannot be read: toward a private address (RFC 1918,
`100.64.0.0/10`, link-local, `fc00::/7`) it goes through without a decision, and toward a public
address, or this host's loopback, it is decided as the operation `egress.raw`. A server the session
starts on its loopback is reached in the session and never reaches scrim; a port only the host
listens on is decided under the name `localhost` (`connection://localhost:5432`, whichever address
family the program used), so "Always" covers that port. `dest.host` is the name the session looked
up for the address, or the address, and `secret.ref` is `connection://<host>:<port>`, so a rule
sees the port there. With no rule scrim asks, and `--always` leaves a grant on that connection
reference, so later connections to the same host and port go through:

```yaml
rules:
  - name: forge-ssh
    decision: allow
    when: op == "egress.raw" && secret.ref in ["connection://github.com:22", "connection://gitlab.com:22"]
```

## Tool-call approvals

Approvals are not only for secrets. With scrim's tool-call hook installed, every tool call Claude
Code, Codex or Gemini CLI is about to make goes to scrim's policy first, as the operation
`tool.call`. A rule can
deny the call or hold it for an approval, through the same approval flow, notifiers and timeout as a
secret's use.

```sh
scrim install --hooks                  # Claude Code and Codex: PreToolUse and more; Gemini CLI: BeforeTool
scrim install --hooks --fail-closed    # the same, but deny tool calls scrim cannot decide
```

[interception.md](interception.md#6-hooks-only) lists the files and handlers install writes. The
hook (`scrim hooks run --event PreToolUse`, `BeforeTool` for Gemini CLI) sends four things to the local API
(`POST /v1/tool-calls`): the tool name, the MCP server of an `mcp__<server>__<tool>` tool (Gemini CLI's
`mcp_context.server_name`), the
`command` of a shell tool and the file path of a file tool (`file_path`, `notebook_path`, `path`, or
the first file of a Codex `apply_patch`). File contents, an edit's old and new text and other
arguments are not sent.

### Rules

The data plane redacts those fields before anything else happens, so rules, approvals, audit entries
and notifications see the command with placeholders where it held a known value. Rules match on
`tool.name`, `tool.server`, `tool.input.command` and `tool.input.path`
([policy.md](policy.md#what-a-rule-can-see)):

```yaml
rules:
  - name: push-protected
    decision: ask
    reason: Pushes to protected branches need a human
    when: >-
      op == "tool.call" && tool.name == "Bash" &&
      tool.input.command.matches("git push( .*)? (origin )?(main|master|release/[^ ]+)( |$)")
    approval: {timeout: 5m}

  - name: no-rm-rf
    decision: deny
    reason: Recursive deletes are not allowed
    when: op == "tool.call" && tool.input.command.matches("(^|[;&| ])rm -[a-zA-Z]*r[a-zA-Z]*f")

  - name: cluster-changes
    decision: ask
    reason: Cluster and infrastructure changes need a human
    when: >-
      op == "tool.call" &&
      ["kubectl", "helm", "terraform"].exists(c, tool.input.command.startsWith(c + " ")) &&
      ["apply", "delete", "install", "upgrade", "uninstall", "destroy"].exists(v, tool.input.command.contains(" " + v))

  - name: billing-mcp
    decision: ask
    reason: The billing MCP server moves money
    when: op == "tool.call" && tool.server == "billing"
```

These match the command as text. They catch the commands an agent usually writes, not a command
written to get around them (`sh -c "$(echo cm0gLXJm | base64 -d)"`); for that, deny the tool or
the server instead.

How a call is decided:

| Rules | Call |
| --- | --- |
| no tool rule matches | runs under the agent's own permissions, whatever `policy.default` says, so installing the hook without tool rules changes nothing |
| an allow rule | runs |
| a deny rule | refused; the agent shows the model the rule and its reason |
| an ask rule | held until the approval settles: approved runs, denied or timed out is refused with the rule's reason |

Only tool rules, whose condition contains `"tool.call"` (as in `op == "tool.call"`), decide tool
calls ([policy.md](policy.md#tool-rules)). Rules written for secret use, including those without an
`op` test such as a catch-all `!agent.known` deny or an `ask` on everything an agent does, never
touch a tool call; give the same agent a tool rule of its own if its tool calls should be held too.

Approving a tool call releases that one call. No grant is created, since a tool call names no
secret, so the next matching call asks again. Break-glass deny-all leaves calls the rules let
through alone and refuses an ask, because no approval can be raised while it is on.

An allowed call gets no answer from the hook, so the agent's own permission settings still apply:
scrim's rules take calls away and never grant one the agent would have asked the user about. The
hook never answers `ask`, which Codex does not support and which would let the terminal user approve
in scrim's place. OpenCode has no command hooks, so its tool calls are not decided this way.

### Who the caller is

Under `scrim run`, the hook inherits `SCRIM_SESSION_TOKEN` and `SCRIM_API_SOCKET` from the session,
so the call is decided as that session (`agent.kind == "session"`, `agent.session`). Outside a
session the hook connects as the local user, who is decided as the agent identity the user is
mapped to (`agent.kind == "peer"`), or as an unknown caller (`agent.known == false`) when the user
is mapped to none. The tool call is decided either way, so a tool rule can single out unknown
callers (`op == "tool.call" && !agent.known`).
A session token scrim refuses (the session ended or was revoked) denies the call.

The hook is the only route: it decides nothing itself and there is no route through the local API
that settles an approval. Tool-call approvals are decided like every other one, with
`scrim approve`, the admin API or a decision link, never by the agent whose call is held.

### When scrim cannot decide

| Situation | Default | `--fail-closed` |
| --- | --- | --- |
| scrim not running, configuration not loadable, the call cannot be redacted | the call runs; the user sees a "could not check" message | denied with the reason |
| an ask still pending when the hook's wait ends (10 minutes) | denied | denied |
| the session token refused | denied | denied |
| the hook cannot start or the agent's hook timeout passes | the call runs | Claude Code: blocked (`onFailure: "block"`); Codex and Gemini CLI: runs, they have no such setting |

`--fail-closed` goes in the hook command of the agents installed with it, so one machine can have a
strict agent and a lenient one. An approval timeout above 10 minutes is cut to 10 for tool calls:
the agents give the hook 11 minutes before they treat it as failed.

### Notifications and audit

A held call is an approval like any other: `scrim approvals list` shows it with the action
`tool.call`, and the admin API returns `tool_server` and `tool_input` (`command`, `path`). Notifiers
get the tool, MCP server, command and file, each cut to 512 bytes; the webhook sends it as
`capability_type: command`. Every decision is audited with the tool, the redacted command and path,
the agent CLI and how many values were redacted. None of them ever holds a value the redactor knows.

## Just-in-time grants

Approving an ask creates a grant. So does an allow rule with `grant.ttl` ("allow with a duration").
A grant belongs to one agent identity and one secret reference, and covers:

| `grant.scope` | Later requests it covers |
| --- | --- |
| `request` (default) | same destination host and same tool |
| `host` | same destination host, any tool |
| `secret` | anything on that reference that policy would send to ask |
| `once` | nothing: the approval releases the one operation, and the next one asks again |

An `egress` approval creates no grant unless it is approved with `--always`
([Egress approvals](#egress-approvals)).

A request without a destination host (an SSHSIG signature, for one) leaves a `request` or `host`
grant that covers any host.

A grant only ever turns an ask into an allow. A deny rule still denies, break-glass still denies,
and another agent never matches it. `grant.uses` limits how many operations it lets through; the
operation the approval released does not count against it.

```sh
scrim grants list                 # active grants; --all for expired, revoked and used up; --agent
scrim grants revoke <id> --reason "done"
```

Grants are read from the state backend on every use, never cached, so expiry, revocation and an
exhausted use count take effect on the next request, on every replica that shares the backend.
With the memory backend a restart drops every grant and approval, and held operations end denied.
With SQLite grants survive a restart, but an approval still pending when the daemon stopped is
expired when it starts again (audited as `approval.expired` with `cause=restart`): the operation it
held ended with the old process, so answering it could not release anything. With PostgreSQL a
pending approval survives the restart of a replica and can be answered until its deadline, because
another replica may be holding the operation.

## Break-glass deny-all

```sh
scrim deny-all on --reason "token pasted into a transcript"
scrim deny-all status
scrim deny-all off --reason "rotated"
```

While it is on, every injection, restore, grant and approval is refused: policy decisions are deny,
grants are not honoured, no approval can be created or approved, every pending approval is denied
on the spot, and the data plane snapshot carries `break_glass` so the data plane denies without
asking. Provider redaction keeps working.

The state is the newest `breakglass.engaged` or `breakglass.released` audit entry, so it survives a
restart with a durable backend, reaches every replica within `policy.deny-all-refresh`, and nobody
can change it without leaving an audit entry. Turning it off always takes an explicit `scrim
deny-all off`. When `policy.deny-all: true` is set in configuration, `off` is refused until the
setting is changed.

## Admin API

The CLI commands above call these endpoints. They belong on the authenticated admin listener only;
the handler refuses any request the listener has not attributed to an operator. On the Unix socket a
process of a `scrim run` session is never an operator.

| Method and path | Body | Result |
| --- | --- | --- |
| `GET /v1/approvals?status=&agent=&limit=&own=` | | approvals; `own=true` keeps those of the caller's own `scrim run` sessions |
| `GET /v1/approvals/{id}` | | approval |
| `POST /v1/approvals/{id}/approve` | `{"ttl": "1h", "reason": "..."}` | approval, grant ID and ttl, `ttl_capped` |
| `POST /v1/approvals/{id}/deny` | `{"reason": "..."}` | approval |
| `GET /v1/grants?agent=&active=false` | | grants |
| `POST /v1/grants/{id}/revoke` | `{"reason": "..."}` | grant |
| `GET /v1/deny-all` | | status |
| `POST /v1/deny-all` | `{"active": true, "reason": "..."}` | status |

Errors are `{"error": "...", "code": "..."}` with codes `already_decided` (409), `expired` (410),
`token_invalid` (403), `token_expired` (410), `deny_all` (403), `deny_all_configured` (409),
`not_found` (404), `bad_request` (400), `unauthenticated` (401), `conflict` (409, a concurrent
state change) and `internal` (500).

The decision link endpoint, `GET` and `POST /v1/approvals/{id}/decide`, is the only part meant to be
reachable from outside, at `approvals.public-url`.
