# Policy rules

Every time an agent uses, requests, creates or captures a secret, scrim asks the policy whether it
may. The answer is `allow`, `deny` or `ask`. Ask holds the operation until a human approves it (see
[approvals.md](approvals.md)) or a just-in-time grant covers it.

Rules are written in [CEL](https://cel.dev), the Common Expression Language. Redaction is not
governed by policy: provider requests are always redacted, whatever the rules say.

## Where rules live

Rules are in their own file, named by `policy.rules-file` (`SCRIM_POLICY_RULES_FILE`,
`--policy-rules-file`). YAML or JSON; unknown keys are an error, so a misspelt `when` cannot silently
turn a rule into "match everything".

```yaml
default: deny          # optional; falls back to policy.default, which ships as deny
rules:
  - name: github-read
    decision: allow
    when: secret.ref == "bao://kv/agents/github" && dest.method in ["GET", "HEAD"]

  - name: github-write
    decision: ask
    when: secret.ref == "bao://kv/agents/github" && !(dest.method in ["GET", "HEAD"])
    reason: Writes to GitHub need a human
    approval:
      timeout: 5m          # overrides approvals.timeout
      notifiers: [ntfy]    # default: every configured notifier
    grant:
      ttl: 30m             # grant created on approval
      max_ttl: 2h          # an approver cannot ask for more
      uses: 20             # 0 means unlimited within the ttl
      scope: host          # request (default), host, secret or once
```

Check a file before deploying it:

```sh
scrim policy check policy.yaml
scrim policy eval policy.yaml --agent claude-laptop --op inject \
  --ref bao://kv/agents/github --host api.github.com --method POST
scrim policy snapshot policy.yaml     # the table the data plane receives
```

A configuration whose rules do not compile is refused at start-up. On reload, a broken file keeps
the previous rules in force and the error shows in health status.

## Out of the box

With no rules file and `policy.default: deny`, scrim does this:

| Operation | Without rules | Why |
| --- | --- | --- |
| provider requests (`llm.forward`) | redacted and forwarded | the default decision never stops provider traffic; only a deny rule, or an ask rule that is not approved, refuses it |
| restore of a placeholder into a tool call (`restore`) | whatever the tool policy allows | rules can only take a restore away; the default is not consulted |
| credential injection (`inject`) | injected for an identified agent, toward a host the credential is bound to | the built-in rule `builtin.inject-bound` |
| signing with your own ssh keys in a `scrim run` session (`ssh.sign`, `ssh.source == "user"`) | allowed, for any host | the built-in rule `builtin.user-ssh-keys` ([ssh-agent.md](ssh-agent.md#your-own-keys)) |
| a value a `scrim run` session registered, toward a host it is not bound to (`egress`) | asked | with no rule an egress always asks, whatever `policy.default` says ([approvals.md](approvals.md#egress-approvals)) |
| a connection out of a `scrim run` session that scrim cannot read, toward a public address or the host's loopback (`egress.raw`) | asked | as for `egress`; private addresses are reached without a decision, the session's own loopback never reaches scrim, the host's loopback is `connection://localhost:<port>` ([approvals.md](approvals.md#connections-scrim-cannot-read)) |
| everything else (store writes, generation, grants, agent tools) | denied | `policy.default` |
| an agent's own tool call, from scrim's tool-call hook (`tool.call`) | runs, under the agent's own permissions | only tool rules decide tool calls, and neither the default nor any other rule does ([Tool rules](#tool-rules)) |

### The built-in injection rule

A credential is only ever offered for injection after its host binding matched (design D5: the
binding is the primary control, and a credential without one is never injected). On top of that,
scrim adds one rule after the rules from your file:

```yaml
- name: builtin.inject-bound
  decision: allow                       # policy.builtin.inject
  when: op == "inject" && agent.known
  reason: credential bound to this destination
```

- Deny rules still win, and ask rules still ask: rules combine as usual, so a deny on `dest.path`
  or an ask for non-GET methods in your file applies.
- Unknown callers (no session, no mapped peer) get no injection; they fall through to
  `policy.default`.
- `policy.builtin.inject: ask` makes it an ask rule; `off` removes it, and injection is then decided
  by your rules and `policy.default` alone (with `default: deny`, nothing is injected).
- Rule names starting with `builtin.` are reserved. The rule shows in `scrim policy snapshot` and
  `scrim policy check` (`2 built-in` with `builtin.user-ssh-keys`), and the setting in
  `scrim config show --effective`.
- For a `scrim run` session the data plane cannot tell whether `agent.known` holds, so each
  injection asks the control plane once (see [identity.md](identity.md#cost)).

### The built-in rule for your own ssh keys

`scrim run` serves the private keys its filesystem view hides under `~/.ssh`, and the keys in your
own ssh-agent, through scrim's ssh-agent. A second built-in rule lets the session sign with them,
for any host, as plain ssh would:

```yaml
- name: builtin.user-ssh-keys
  decision: allow                       # policy.builtin.user-ssh-keys
  when: op == "ssh.sign" && ssh.source == "user" && agent.kind == "session"
  reason: your own ssh key, served to your session
```

Deny and ask rules in your file win over it as over any allow. `policy.builtin.user-ssh-keys: ask`
makes it an ask rule; `off` removes it. Catalog `ssh_key` entries are not covered by it. See
[ssh-agent.md](ssh-agent.md#your-own-keys).

## What a rule can see

| Variable | Type | Fields |
| --- | --- | --- |
| `op` | string | `llm.forward`, `inject`, `restore`, `store.read`, `store.write`, `secret.gen`, `grant`, `exec`, `mcp.tool`, `secret.ask`, `ssh.sign`, `database.auth`, `tool.call`, `egress`, `egress.raw` |
| `agent` | object | `id`, `kind` (`peer`, `session`, `k8s`, `mtls`, empty when unknown), `known` (bool), `session`, `labels` (map) |
| `secret` | object | `ref`, `name` (catalog name), `store`, `class`, `labels` (map, see [Labels from stores](#labels-from-stores)) |
| `provider` | string | `anthropic`, `openai`, `gemini`, ... |
| `dest` | object | `host`, `method`, `path` |
| `tool` | object | `name`, `command`; for `tool.call` also `server` and `input` (`input.command`, `input.path`), see below |
| `ssh` | object | `kind` (`userauth`, `sshsig`, `list`), `user`, `namespace`, `key`, `host_key` (SHA256 fingerprints), `source` (`catalog` or `user`); set for `ssh.sign` only, see [ssh-agent.md](ssh-agent.md) |
| `now` | timestamp | request time |

For `database.auth` (the database proxies and the read-only database tool, see
[databases.md](databases.md)), `dest.host` is the database server's host, `dest.method` is `connect`
or `query`, `dest.path` is `/<database name>`, `tool.name` is `database-proxy` or `database_query`
and `tool.command` the kind (`postgres`, `mysql`). A placeholder the tool binds is decided as
`inject` toward the database host with `tool.name == "database_query"`.

For `tool.call` (an agent's own tool call, sent by its PreToolUse hook before the tool runs, see
[approvals.md](approvals.md#tool-call-approvals)), `tool.name` is the tool as the agent names it
(`Bash`, `Edit`, `apply_patch`, `mcp__github__create_issue`), `tool.server` the MCP server of an
`mcp__<server>__<tool>` name, `tool.input.command` the command of a shell tool and
`tool.input.path` the file of a file tool. `tool.command` is empty. The data plane redacts all four
before the rules see them, so a known value in a command is its placeholder, and a rule cannot test
for a value. Try a rule with
`scrim policy eval --op tool.call --tool Bash --tool-input-command "git push origin main"`.

### Tool rules

**Only tool rules decide tool calls.** A tool rule is one whose `when` contains the string
`"tool.call"`, normally as `op == "tool.call"` (or `op in [..., "tool.call"]`). For a tool call,
every other rule is skipped: rules without an `op` test, rules on `tool.name` alone, catch-alls such
as `!agent.known`, and the built-in rules. They keep the meaning they had before tool calls existed
and never deny, ask or allow a tool call. When no tool rule matches, the call runs under the agent's
own permissions whatever `default` and `policy.default` say, so installing the hook without tool
rules changes nothing. Among tool rules the usual combination applies (deny over ask over allow).

```yaml
- name: deny-contractor            # a secret rule: no "tool.call", so it never sees tool calls
  decision: deny
  when: agent.id == "contractor"
- name: contractor-tools           # the same agent's tool calls need a tool rule of their own
  decision: ask
  when: op == "tool.call" && agent.id == "contractor"
```

The data plane never decides `tool.call` itself; it skips tool rules for the operations it
decides, since their `op` test fails.

Agent attributes come from the transport (socket peer, session token, service account token,
certificate), never from request content. Identity sources put what they know into `agent.labels`
under these keys: `uid` and `session_name` (local callers), `namespace`, `service_account`, `pod`
and `pod_uid` (Kubernetes), `spiffe_id`, `cert_cn`, `cert_issuer_cn` and `cert_sha256` (client
certificates), plus the labels of a session's `label:` selectors.

Fields that do not apply are empty strings, and an empty `secret.ref` means the request touches no
secret.

### Functions

Everything in CEL's standard library and its strings extension, plus `glob`:

| Pattern | Matches |
| --- | --- |
| `*` | any run of characters except `/` |
| `**` | any run of characters including `/` |
| `?` | one character except `/` |
| `\x` | the literal `x` |

```cel
secret.ref.glob("bao://kv/prod/*")        // bao://kv/prod/db, not bao://kv/prod/eu/db
secret.ref.glob("bao://kv/prod/**")       // anything below prod
dest.host.glob("*.github.com")            // api.github.com, not github.com
```

## How rules combine

1. Every rule is evaluated; a rule without `when` matches everything.
2. Among the rules that match, **deny wins over ask, and ask over allow**.
3. Within the winning decision, the **first rule in the file** is the one reported in audit and
   whose `approval` and `grant` settings apply.
4. When nothing matches, `default` applies; without one, `policy.default` (deny).

Tool calls (`op == "tool.call"`) are decided by [tool rules](#tool-rules) only, and run when none
matches.

Order therefore never lets a later allow override an earlier deny, but it does choose which of
several asks sets the timeout and grant.

A rule that fails on a request, typically by reading a label the agent does not have, counts as
matching if it denies or asks, and as not matching if it allows. Errors can only make a decision
stricter. Use `has()` or `in` when a label is optional:

```cel
has(agent.labels.team) && agent.labels.team == "infra"
"team" in agent.labels && agent.labels.team == "infra"
agent.labels.?team.orValue("") == "infra"
```

Break-glass deny-all (`scrim deny-all on`, or `policy.deny-all: true`) overrides every rule. See
[approvals.md](approvals.md#break-glass-deny-all).

## Examples

Only the deploy namespace may touch production:

```yaml
- name: prod-only-deploy
  decision: deny
  when: secret.ref.glob("bao://kv/prod/**") && agent.labels.namespace != "deploy"
```

Unknown callers get nothing but redaction:

```yaml
- name: no-unknown
  decision: deny
  when: "!agent.known"
```

Read-only Hetzner for one agent, writes need a human and leave a 30 minute grant:

```yaml
- name: hetzner-read
  decision: allow
  when: agent.id == "codex" && secret.ref == "bao://kv/agents/hetzner" && dest.method == "GET"
- name: hetzner-write
  decision: ask
  when: agent.id == "codex" && secret.ref == "bao://kv/agents/hetzner" && dest.method != "GET"
  grant: {ttl: 30m, scope: host}
```

Agents may create secrets, but only under their own prefix, and never at night:

```yaml
- name: own-prefix
  decision: allow
  when: op in ["store.write", "secret.gen"] && secret.ref.startsWith("bao://kv/agents/" + agent.id + "/")
- name: no-night-writes
  decision: deny
  when: op == "store.write" && now.getHours("Europe/Berlin") < 6
```

Git over SSH with scrim's ssh-agent: logins as `git` to github.com ask once, then a 15 minute
grant covers that host ([ssh-agent.md](ssh-agent.md)):

```yaml
- name: git-over-ssh
  decision: ask
  when: >-
    op == "ssh.sign" && secret.name == "deploy" && ssh.kind == "userauth" &&
    ssh.user == "git" && dest.host == "github.com"
  grant: {ttl: 15m, scope: host}
```

Agent tool calls: pushes to protected branches ask, recursive deletes are refused, and the
`billing` MCP server needs a human ([approvals.md](approvals.md#tool-call-approvals) has more):

```yaml
- name: push-protected
  decision: ask
  when: >-
    op == "tool.call" && tool.name == "Bash" &&
    tool.input.command.matches("git push( .*)? (origin )?(main|master|release/[^ ]+)( |$)")
- name: no-rm-rf
  decision: deny
  reason: Recursive deletes are not allowed
  when: op == "tool.call" && tool.input.command.matches("(^|[;&| ])rm -[a-zA-Z]*r[a-zA-Z]*f")
- name: billing-mcp
  decision: ask
  when: op == "tool.call" && tool.server == "billing"
- name: no-etc-writes
  decision: deny
  when: op == "tool.call" && tool.name in ["Write", "Edit", "apply_patch"] && tool.input.path.glob("/etc/**")
```

Allow with a duration: the first allowed read leaves a grant behind, visible in `scrim grants list`
and revocable like any other:

```yaml
- name: catalog-reads
  decision: allow
  when: op == "store.read" && secret.class == "display"
  grant: {ttl: 1h}
```

## Labels from stores

`secret.labels` describes where a secret lives, in every backend's own terms, so a rule can follow a
Vaultwarden collection, an OpenBao mount or an Infisical environment instead of a reference
spelling. Every operation that names a secret carries them: `store.write`, `secret.gen`,
`store.read`, grants, `inject` and `restore`. The data plane gets, for each value, only the label
keys some rule's condition reads, so rules without label conditions cost it nothing; a rule added
on reload re-sends what it needs with the next snapshot.

Run `scrim catalog labels <name|reference>` to see every label a secret has and where each comes
from, and `scrim policy eval --label key=value` to try a rule against them.

| Keys | Set by | Example |
| --- | --- | --- |
| `store.name`, `store.kind`, `store.path`, `store.container`, `store.field` | scrim, for every secret of every store | `store.kind=vaultwarden`, `store.container=kv/prod/app` |
| `<kind>.<attribute>` | the store adapter, from the store's own structure | `vaultwarden.org=Acme`, `openbao.mount=kv`, `infisical.environment=prod`, `env.variable=GITHUB_TOKEN`, `file.format=json` |
| `<kind>.<attribute>.<value>` | the adapter, one per value of a multi-valued attribute | `vaultwarden.collection.Prod=true` |
| `<kind>.meta.<key>` | the adapter, from metadata store users can edit (custom fields, tags) | `vaultwarden.meta.owner=alice` |
| `scrim.*` | catalog metadata kept in the store | `scrim.hosts=api.github.com` |
| anything else | the store's `labels` option (below) | `team=Acme` |

`store.path` is the reference path without selectors or field, `store.container` the path before
its last segment (empty at the top), `store.field` the field when the reference names one. The
attributes each backend reports are listed in its page under [stores](stores/README.md#labels).

A multi-valued attribute (a Vaultwarden item in several collections) is one comma-joined key plus
one presence key per value, so membership is an exact test:

```cel
"vaultwarden.collection.Prod" in secret.labels       // in collection Prod, whatever else
secret.labels["vaultwarden.collection"] == "Prod"     // in Prod and nothing else
```

Labels are trustworthy where the store's permissions are. A native label (`vaultwarden.org`) comes
from the store's structure: changing it needs the right to move the item. User-editable metadata
never becomes a native label, it stays under `<kind>.meta.`, so a person who can edit a custom field
cannot put an item "into" a collection. Match on `<kind>.meta.*` only if whoever can edit the item
may decide the outcome. scrim replaces any `store.*` label an adapter reports and drops labels an
adapter reports under another backend's prefix.

### Rules on labels

A label that a secret does not have is an error in CEL, and an erroring deny or ask rule counts as
matching (see [How rules combine](#how-rules-combine)). Test for the key first, which also keeps the
rule in the data plane:

```cel
"vaultwarden.org" in secret.labels && secret.labels["vaultwarden.org"] == "Acme"
has(secret.labels.team) && secret.labels.team == "payments"
secret.labels["store.path"].startsWith("prod/")
```

Anything in Vaultwarden collection Prod, folder Deploy or organisation Acme needs a human (an ask on
`restore` keeps the placeholder, since a streamed reply cannot wait for one). The second rule is the
write-only form, for when reads and injection there may go ahead:

```yaml
- name: vaultwarden-governed
  decision: ask
  when: >-
    "vaultwarden.collection.Prod" in secret.labels ||
    ("vaultwarden.folder" in secret.labels && secret.labels["vaultwarden.folder"] == "Deploy") ||
    ("vaultwarden.org" in secret.labels && secret.labels["vaultwarden.org"] == "Acme")
  reason: Prod, Deploy and Acme secrets need a human
- name: vaultwarden-governed-writes
  decision: ask
  when: >-
    op in ["store.write", "secret.gen"] &&
    ("vaultwarden.collection.Prod" in secret.labels || ("vaultwarden.org" in secret.labels &&
    secret.labels["vaultwarden.org"] == "Acme"))
  reason: Writes into Prod or Acme need a human
```

No production value is restored into a tool call, whatever store it lives in:

```yaml
- name: no-prod-restore
  decision: deny
  when: op == "restore" && "tier" in secret.labels && secret.labels.tier == "prod"
```

Where the labels come from:

- A secret in a store's redaction set carries the labels its store reported at the last refresh.
- Any other secret a request names (a write to an existing item, a grant on a secret scrim has not
  loaded) is looked up in its store when the request is decided, so "any write into collection Prod
  asks" holds for items scrim never loaded. The lookup reads metadata only where the backend can
  (`stores.MetadataReader`); otherwise scrim reads the secret and wipes its values at once. Nothing
  new is cached: the next request looks it up again.
- An item that does not exist yet gets the labels it would have: the `store.*` labels from its
  reference, the derived labels below, and the native labels its adapter can tell from the reference
  alone (`stores.WriteLabeler`). So `store.container` works for "any write under this folder" before
  anything is there.

If the store cannot answer the lookup (it is down, or refuses scrim), the labels are **unknown**:
every rule whose outcome depends on `secret.labels` counts as erroring, so a deny or ask rule
matches and an allow rule does not, while a rule decided without them (`op == "inject" && ...` on
a write) is unaffected. The decision's audit entry carries `secret_labels: unknown: <error>`. A
store outage can therefore stop writes that a label rule governs; it never lets one through.

### Deriving your own labels

Each store can derive labels with its own names in configuration, so rules stay the same when a
secret moves between backends. Each entry is a label name and where it comes from:

```yaml
# scrim.yaml (configuration, not a rules file)
stores:
  vw:
    kind: vaultwarden
    labels:
      team: vaultwarden.org                                     # copy another label
      env: {value: prod}                                        # constant for the whole store
      shared: {from: vaultwarden.collection.Shared, value: "yes"}   # constant when a label exists
      tier: {from: store.path, regex: "^prod/", value: prod}    # when a label matches
      app: {from: store.path, regex: "^apps/([^/]+)/", value: "$1"} # submatch
```

A string is short for `{from: <label>}`. With `from` and no `value` the label copies the source;
with `regex` and no `value` it is the matched text, and `$1` or `${name}` in `value` expand to
submatches. A rule with `from` sets nothing when the source label is missing or does not match.
Sources are the native and `store.*` labels, not other derived labels. A derived label never
replaces a native or `store.*` label, and a name under `store.`, `scrim.` or a backend kind's prefix
(`vaultwarden.`, `env.`) is refused when the configuration loads. Names are lower-case letters,
digits, `-` and `_`, separated by dots.

## How the data plane decides

The data plane handles every byte of agent traffic and does not run CEL (design D7). The control
plane compiles each rule into a decision table: alternatives (`||`) of conjunctions (`&&`) of simple
conditions on the fields above, with negation pushed down. A condition is one of equality or `in`,
`startsWith`, `endsWith`, `contains`, `glob`, and `has()` or `in` on a label map, against a literal.

Anything else is **residual**: `now`, `matches` (regular expressions), string functions such as
`lowerAscii`, comparing two fields, optional values, list macros, and rules that would expand past
64 alternatives. A residual part does not make the whole rule slow. The data plane evaluates the
parts it can; when they already rule the rule out, the residual part is never needed.

The data plane decides on its own only when its answer is certain to be the control plane's, same
decision and same rule. Otherwise it asks the control plane, which evaluates the full rules:

| Data plane outcome | When |
| --- | --- |
| deny | the first deny rule that could match does match, or deny-all is set |
| allow | no deny or ask rule can match, the first allow rule that could match does, and it has no grant ttl |
| ask the control plane | an ask rule matches, a residual rule could decide, or an allow rule with a grant ttl decides |

`scrim policy check` reports how many rules the data plane decides entirely on its own, and
`scrim policy eval` shows both answers. If a residual rule sits high in the precedence order (a
residual deny rule that matches broadly), every request it could match pays a control-plane round
trip; narrow it with a simple condition first, as in `op == "store.write" && now.getHours() < 6`.

The table format is versioned (`Policy.table_format` in `proto/scrim/dataplane/v1`). The Go
reference evaluator is `internal/policy` (`Snapshot.Evaluate`), and
`internal/policy/testdata/conformance.json` holds vectors any data plane implementation must
reproduce. The Rust data plane's evaluator (`dataplane/crates/scrim-policy`) passes all of them,
and is property-tested against an independent port of the Go reference.

Asks are held for `approvals.timeout`, or for the longest `approval.timeout` a rule sets if that is
longer (sent to the data plane as `Policy.ask_timeout_millis`), and denied when no answer arrives in
time or the control plane is not connected. The table carries no per-rule timeout: the data plane
holds every ask for the longest, and the control plane expires each approval at its own rule's
timeout, which then answers deny. The data plane never
caches a grant: a request that needs one asks again, and the control plane checks the grant.

### Injection and provider requests

Each credential a request through the tool proxy would carry is decided as `op == "inject"`, with
`secret.ref`, `secret.name`, `secret.store`, `secret.class`, `secret.labels`, `dest.host`,
`dest.method` and `dest.path`, after its host binding allows it. A deny refuses the whole request with
`403 policy_denied`, and nothing is sent. The default effect applies, so with
`policy.builtin.inject: off`, `default: deny` without an allow rule for `inject` injects nothing.

Each provider request is decided as `op == "llm.forward"` with `provider`. Redaction is not governed
by policy, so only deny and ask rules apply here: the default effect does not stop provider traffic,
and break-glass keeps forwarding (redacted) while it stops restore and injection. A deny or a
refused ask answers `403 policy_denied` in the provider's error shape. The control plane answers an
ask about a provider request with the same rules: when its full evaluation lands on the default,
the request is forwarded, an allow rule forwards it, a deny rule refuses it, and an ask rule raises
an approval (`internal/gate` `TestForwardConformance` checks the two agree).

The agent fields come from the transport ([identity.md](identity.md#provider-and-tool-traffic)).

### Rules and the exec broker

Each secret a command run through the [exec broker](exec-broker.md) would receive is decided as
`op == "exec"`, with the secret's fields, `tool.name` (the command name, `git`) and `tool.command`
(the whole command line with placeholders, `git push origin main`). For a command on the secret's
allow list (`exec.commands`) the default decision is allow, audited as rule `exec.allow-list`; deny
and ask rules still apply. Any other command needs a rule that allows it. The control plane decides
these requests, so every condition works, residual ones included.

```yaml
- name: pushes-need-a-human
  decision: ask
  when: op == "exec" && tool.name == "git" && tool.command.startsWith("git push ")
```

### Rules and restore

Restoring a placeholder into a response (`op == "restore"`) is governed by the tool policy first
(see [the restore policy](../dataplane/crates/scrim-policy/README.md)); rules can only take a restore
away. A deny or ask rule that matches, or could match, a restore keeps the placeholder; allow rules
and the default decision are not consulted, so `default: deny` does not switch restore off. The data
plane cannot hold a streamed response for an approval, so an ask on restore keeps the placeholder
too. A restore request carries `tool.name`, the value's `secret.ref`, `secret.name`, `secret.store`,
`secret.class` and `secret.labels`, and the agent identity when the listener knows it. A rule that
depends on a field the data plane does not have keeps the placeholder (a value whose snapshot entry
has no labels, from an older control plane, counts as not having them).

```yaml
- name: no-prod-in-tools
  decision: deny
  when: op == "restore" && secret.ref.glob("bao://kv/prod/**")
```
