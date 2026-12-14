# Agent tools

scrim gives agents tools to find, request, create and capture secrets, and to ask a person for one,
without the agent or the model ever seeing a value. The tools are offered twice, with the same
inputs, outputs, policy and audit:

- as an MCP server on standard input and output, `scrim mcp`
- as CLI commands, `scrim secret ...`

Both are thin clients of the control plane's [local agent API](#local-agent-api). Who the caller
is comes from the transport, never from a tool argument; see [identity.md](identity.md).

No tool takes a value as an argument, and no result, error or progress message contains one. A
result that refers to a secret carries its reference (`bao://kv/agents/github#token`) and its
placeholder. Values move around the model instead of through it:

| Tool | How the value moves |
| --- | --- |
| `secret_gen` | made inside scrim, written to the store, wiped |
| `secret_capture` | the command runs in the tool process; only the extracted value goes to scrim |
| `secret_ask_human` | a person types it into a local entry page, which writes it to the store |
| `scrim secret put --stdin` | read from standard input (echo off on a terminal) and sent to scrim |
| `secret_exec` | used, not moved: scrim runs an allowed command as another user with the value and returns redacted output |
| [brokered MCP servers](#brokered-mcp-servers) | used, not moved: scrim starts a configured MCP server outside the session with the value and redacts what it sends |

## Running the agent API

The tools need the control plane's local API, which the daemon serves: `scrim proxy`
([running.md](running.md)), a service from `scrim install` ([service.md](service.md)), or the
daemon `scrim run` starts for its session when none runs.

```sh test daemon
scrim proxy
```

It listens on `api.sock` in the [runtime directory](running.md#runtime-directory):
`$XDG_RUNTIME_DIR/scrim/api.sock`, or `$TMPDIR/scrim-<uid>/api.sock` when `$XDG_RUNTIME_DIR` is
unset (setting `api.socket`; the system service uses `/run/scrim/api.sock`). It serves the human
entry page on a free loopback port (setting `entry.listen`). Check what identity a process gets:

```sh test proxied
scrim api whoami
```

`scrim api serve` runs the agent API and the entry page alone, without the data plane. Results then
carry no placeholders, written values do not reach a redactor, and the routes that need the daemon
(`/v1/endpoints`, `/v1/redact`, `/v1/exec`, the ssh-agent routes) answer `not_found` or
`unavailable`. It also cannot run beside a `scrim proxy` on the same state database or socket. Use
the daemon instead.

## MCP setup

`scrim mcp` reads `SCRIM_API_SOCKET` (or `--api-socket`) to find the API and
`SCRIM_SESSION_TOKEN` when it runs inside `scrim run`. Both are optional for a single user on one
machine: without the socket setting it uses this user's socket, or the system service's
`/run/scrim/api.sock` when only that exists, and without a token the caller is identified by its
Unix user alone.

### Claude Code

<!-- docs-test: skip: changes Claude Code's own configuration -->

```sh
claude mcp add scrim -- scrim mcp
```

or, shared with a project, in `.mcp.json`:

```json
{
  "mcpServers": {
    "scrim": { "command": "scrim", "args": ["mcp"] }
  }
}
```

Claude Code starts MCP servers with its own environment, so a session token set by `scrim run`
reaches `scrim mcp` without further configuration.

### Codex

In `~/.codex/config.toml`:

```toml
[mcp_servers.scrim]
command = "scrim"
args = ["mcp"]
```

Codex starts MCP servers with a reduced environment, so the session variables have to be passed
through by name with `env_vars = ["SCRIM_API_SOCKET", "SCRIM_SESSION_TOKEN", "SCRIM_SESSION_ID"]`
(not an `env` table, which would put the token in the file). `scrim run -- codex` does this for the
session with `-c` options; see [run.md](run.md).

### OpenCode

In `opencode.json`:

```json
{
  "mcp": {
    "scrim": {
      "type": "local",
      "command": ["scrim", "mcp"],
      "environment": {
        "SCRIM_API_SOCKET": "{env:SCRIM_API_SOCKET}",
        "SCRIM_SESSION_TOKEN": "{env:SCRIM_SESSION_TOKEN}",
        "SCRIM_SESSION_ID": "{env:SCRIM_SESSION_ID}"
      }
    }
  }
}
```

OpenCode substitutes `{env:...}` when it loads the configuration, so the token stays out of the
file. Its tools appear to the model as `scrim_secrets_list` and so on. `scrim run -- opencode` adds
the same server for the session through `OPENCODE_CONFIG_CONTENT`; see [run.md](run.md).

### Gemini CLI

In `~/.gemini/settings.json`:

```json
{
  "mcpServers": {
    "scrim": {
      "command": "scrim",
      "args": ["mcp"],
      "env": {
        "SCRIM_API_SOCKET": "$SCRIM_API_SOCKET",
        "SCRIM_SESSION_TOKEN": "$SCRIM_SESSION_TOKEN",
        "SCRIM_SESSION_ID": "$SCRIM_SESSION_ID"
      }
    }
  }
}
```

Gemini CLI starts stdio MCP servers with an environment that drops names holding `TOKEN`, so the
session variables are passed in `env`. It resolves `$...` from its own environment when it loads the
settings, so the token stays out of the file. It starts stdio servers only in a trusted folder.
`scrim run -- gemini` adds the same server to the session's copy of the settings; see
[run.md](run.md#gemini-cli-gemini).

## Tools

Each section shows the MCP call, the CLI equivalent and a result. Errors have the same shape on
every path:

```json
{"error": {"code": "denied", "message": "denied by policy: no rule matches"}}
```

Codes: `invalid`, `unauthenticated`, `forbidden`, `denied`, `needs_approval`, `not_found`,
`conflict`, `unavailable`, `rate_limited`, `internal`. Messages never quote a value or a dependency's error text.

### secrets_list

Lists the secrets the caller may see under policy: reference, name, store, placeholder, bound hosts
and non-secret metadata. Filters: `store`, `prefix`, `binding`.

```json
{"name": "secrets_list", "arguments": {"prefix": "bao://kv/agents/"}}
```

```sh test session
scrim secret ls --prefix bao://kv/agents/
```

```json
{"secrets": [{"ref": "bao://kv/agents/github", "name": "agents/github", "store": "bao",
  "bindings": ["api.github.com"]}]}
```

A secret whose policy decision is deny for the caller is not listed.

### secret_request

Asks for time-limited use of a secret. Takes `ref`, `duration` (Go duration, such as `30m`) and
`reason`, which the approver sees. Returns `granted`, `denied`, or `pending` with an `approval_id`.
A duration above the maximum is capped and `capped` is true.

```json
{"name": "secret_request", "arguments": {"ref": "bao://kv/agents/hetzner", "duration": "30m",
  "reason": "deploy the web project"}}
```

```sh test session exit=4
scrim secret request bao://kv/agents/hetzner --duration 30m --reason "deploy the web project"
```

```json
{"status": "pending", "ref": "bao://kv/agents/hetzner", "approval_id": "3f2a9c0d...", "duration": "30m0s"}
```

A grant lets scrim use the secret for the agent (for example inject it toward its bound host). It
never shows the agent the value.

### Writes and the agent's store identity

`secret_gen`, `secret_capture`, `secret_ask_human` and `scrim secret put` write. scrim's rules
decide first (`store.write`, `secret.gen`, `secret.ask`). For a store with per-agent identity
([identity.md](identity.md#store-identity-per-agent)) that can check a write (`openbao`, `vault`,
`gcpsm`, `bws`, `vaultwarden`), scrim then asks the agent's own store identity whether it may write
there and refuses the write when it may not, or when the agent has no identity for that store:

```json
{"code": "denied", "message": "refused by the agent's store identity: store vw: write vw://TeamA/New?org=Acme: permission denied by store: the agent's own account may not add items to this collection"}
```

Stores that cannot check a write without writing (`awssm`, `ssm`, `azkv`, `infisical`, `doppler`,
`onepassword`) refuse it, and scrim logs a warning naming `identity.refuse-unchecked-writes`. That
setting is `*` by default; a list of store instances refuses only for those, and `[]` writes to all of
them with scrim's own identity once the rules allow it. Stores without
per-agent identity are written with scrim's own identity, as before.
`identity.skip-agent-write-checks` (weakening) turns the check off.

### secret_gen

Generates a value inside scrim and stores it. `format` is `chars` (default), `hex`, `base64`,
`base64url`, `uuid` or `passphrase`; `length` (8 to 4096, default 32) applies to the character
formats; `charset` (`alnum`, `alnum-symbols`, `alpha`, `lower`, `digits`) to `chars`; `words` and
`separator` to `passphrase` (EFF large wordlist). Every character is drawn uniformly from
`crypto/rand`. Without `overwrite`, an existing secret is not replaced.

```json
{"name": "secret_gen", "arguments": {"ref": "bao://kv/agents/app-db#password", "length": 32}}
```

```sh test session
scrim secret gen bao://kv/agents/app-db#password --length 32
```

```json
{"status": "stored", "ref": "bao://kv/agents/app-db#password", "store": "bao", "length": 32}
```

A reference without `#field` writes the field `value`.

### secret_capture

Runs a command without a shell, takes a value from its standard output and stores it. Extraction:
the whole output (trimmed), `json_path` (`.token`, `.data[0].key`, `["odd key"]`) or `pattern`
(first capture group of a regular expression). Policy and the agent's store identity are checked
before the command runs, so a token-creating command is not run only to have its output refused.

The command runs in the tool process, as the agent. Standard input is empty, standard error is
discarded, and the output is never returned: a failure reports the exit status only.

```json
{"name": "secret_capture", "arguments": {"ref": "bao://kv/agents/ci-token",
  "command": ["gh", "api", "-X", "POST", "/repos/acme/web/actions/runners/registration-token"],
  "json_path": ".token"}}
```

<!-- docs-test: skip: calls the GitHub API with gh, and some-command stands for any command printing JSON -->

```sh
scrim secret capture bao://kv/agents/ci-token --json-path .token -- \
  gh api -X POST /repos/acme/web/actions/runners/registration-token
# or, from a pipe:
some-command | scrim secret capture bao://kv/agents/ci-token --json-path .token --stdin
```

```json
{"status": "stored", "ref": "bao://kv/agents/ci-token#value", "store": "bao", "length": 29, "exit_code": 0}
```

Output is read up to 1 MiB; values are at most 64 KiB.

### secret_ask_human

Asks a person for a value the agent cannot get itself. scrim opens an ask, sends the person a
one-time link to the local entry page, and waits up to `wait_seconds` (default 120 for MCP) for the
answer. The agent gets `stored`, `declined`, `timed_out`, or `pending` with an `id` to poll with
`approval_status`. It never gets the link.

The link reaches you through the daemon that serves the agent API, never through the agent's
terminal:

- the desktop notifier (`notify.desktop.enabled`) shows it with an Open button; clicking the
  notification or the button opens it in your browser
- the ntfy notifier (`notify.ntfy.*`) publishes it with the link as the message's click target and
  an Open button; the link points at the loopback entry page, so it works only on the machine
  that runs scrim, and anyone who reads the topic sees it until it is used or expires
- the daemon's log has it: the terminal of `scrim proxy`, a service's journal, or
  `$XDG_STATE_HOME/scrim/run-daemon.log` for the daemon `scrim run` starts in the background
  (the state directory is hidden from sessions with a filesystem view)
- `scrim run` lists, after the agent exits, every link of its session that is still open

Webhook and plugin notifiers do not carry it.

```json
{"name": "secret_ask_human", "arguments": {"ref": "bao://kv/agents/hcloud",
  "prompt": "Hetzner Cloud API token for project web"}}
```

<!-- docs-test: skip: waits for a person to answer on the entry page -->

```sh
scrim secret ask bao://kv/agents/hcloud --prompt "Hetzner Cloud API token for project web"
```

```json
{"id": "ask_9c1e...", "status": "stored", "ref": "bao://kv/agents/hcloud#value"}
```

The person has `timeout_seconds` (default 900) to answer.

#### The entry page

- served on loopback only (`entry.listen`, default `127.0.0.1:0`), plain HTTP: the link carries a
  256-bit one-time token, and nothing leaves the machine
- the token is burned on the first submission or decline; a reused or expired link shows a page
  saying so and changes nothing
- requests for any `Host` other than the page's own address are refused, which stops DNS
  rebinding; submissions need a same-origin `Origin` (and `Sec-Fetch-Site` when sent)
- no scripts, no external assets; `Content-Security-Policy: default-src 'none'` with the inline
  stylesheet allowed by hash, `frame-ancestors 'none'`, `form-action 'self'`, `no-referrer`,
  `no-store`
- the page shows the asking agent, the target reference and the agent's prompt as untrusted text,
  so the person can tell an unexpected request from a real one
- policy is checked again when the value is submitted, so a deny-all engaged while the person types
  still applies
- single-line values only; use `scrim secret put --stdin` for certificates and other multi-line
  values

Asks live in the control plane's memory: a restart drops open asks, the agent sees `not_found`, and
nothing is stored.

### approval_status

Checks an approval from `secret_request` (`pending`, `approved`, `denied`, `expired`) or an ask
from `secret_ask_human` (`pending`, `stored`, `declined`, `timed_out`).

```json
{"name": "approval_status", "arguments": {"id": "3f2a9c0d..."}}
```

<!-- docs-test: skip: takes the id that secret request or secret ask returned -->

```sh
scrim secret status 3f2a9c0d...
```

```json
{"id": "3f2a9c0d...", "kind": "approval", "status": "approved", "ref": "bao://kv/agents/hetzner",
  "grant_id": "grt_77b0..."}
```

Another agent's (or another session's) approval or ask is reported as `not_found`.

### grants_list

Lists the caller's active grants with reference, scope, expiry and remaining uses.

```json
{"name": "grants_list", "arguments": {}}
```

```sh test session
scrim secret grants
```

```json
{"grants": [{"id": "grt_77b0...", "ref": "bao://kv/agents/hetzner", "expires_at": "2026-11-20T12:30:00Z"}]}
```

### database_list and database_query

`database_query` runs one read-only statement on a database configured under `databases`, with
placeholders bound as query parameters and the result redacted; `database_list` names the databases
and their local proxy endpoints. The CLI forms are `scrim database ls` and
`scrim database query DATABASE SQL [--param ...]`. Details, policy and limits:
[databases.md](databases.md).

```json
{"name": "database_query", "arguments": {"database": "app",
  "sql": "SELECT id FROM api_keys WHERE key = '⟦scrim:stripe:01a1b2c3d4e5f60718⟧'"}}
```

```json
{"database": "app", "columns": ["id"], "rows": [["42"]]}
```

### scrim secret put --stdin

The CLI-only way to store a value that is already in a pipe. It has no MCP tool, because an MCP
tool cannot take a value.

<!-- docs-test: skip: api.example.com stands for the service that issues the token -->

```sh
curl -s -X POST https://api.example.com/tokens | jq -r .token | scrim secret put bao://kv/agents/new-token --stdin
```

```text
stored bao://kv/agents/new-token#value in bao
```

On a terminal it prompts on standard error and reads with echo off. One trailing newline is
removed unless `--keep-newline` is given. Without `--stdin` the command refuses to run: values never
come from arguments, where shell history and process listings would keep them.

### secret_exec

Runs a command scrim allows with a secret the agent never holds: the agent puts the secret's
placeholder where the value belongs, scrim runs the command outside the agent's process as another
user, and the exit status and redacted output come back. The CLI form is `scrim exec`. Which
commands may run, what is always refused and the security argument are in
[exec-broker.md](exec-broker.md).

```json
{"name": "secret_exec", "arguments": {"command": ["psql", "-h", "db.internal", "-c", "select 1"],
  "env": {"PGPASSWORD": "SCRIM_DB_PASSWORD"}}}
```

<!-- docs-test: skip: needs a configured exec.commands entry and a database -->

```sh
scrim exec --env PGPASSWORD=SCRIM_DB_PASSWORD -- psql -h db.internal -c 'select 1'
```

```json
{"exit_code": 0, "stdout": " ?column? \n----------\n        1\n", "stderr": "", "refs": ["bao://kv/app/db#password"]}
```

## CLI output and exit codes

Every `scrim secret` command takes `-o json` for the same fields the MCP tool returns. Errors with
`-o json` are the error envelope on standard output.

| Exit | Meaning |
| --- | --- |
| 0 | success: granted, stored, approved |
| 1 | error |
| 3 | denied by policy, or the caller is not allowed |
| 4 | pending: an approval or ask is still open |
| 5 | declined, timed out or expired |

## Local agent API

HTTP/1.1 with JSON on the Unix socket, every route under `/v1`, every response carrying
`Scrim-Api-Version: v1`. A client of another version is refused rather than misread.

| Route | Tool |
| --- | --- |
| `GET /v1/version` | (open) API and server version |
| `GET /v1/endpoints` | (open) readiness, base URL, forward proxy, bypass list, upstream proxy and public CA, nothing secret (`scrim run` with the system service) |
| `GET /v1/whoami` | the caller's identity |
| `POST /v1/sessions` | mint a session token (`scrim run`); `config` names the repository's config files and their `root` ([configuration per repository](run.md#configuration-per-repository)), accepted only from a process outside every session |
| `DELETE /v1/sessions/self` | end the caller's session |
| `POST /v1/sessions/self/renew` | move the session's expiry `ttl_seconds` (default `session.ttl`) from now, up to `session.max-ttl` from the mint; only the session's own `scrim run` process ([identity.md](identity.md#renewal)) |
| `DELETE /v1/sessions/{id}` | revoke a session of the same user |
| `PUT /v1/sessions/self/values` | add the values found in the session's project files to the redaction set (`scrim run`) |
| `GET /v1/own-paths` | the files and directories scrim reads secrets or key material from, paths only, each with `read_only` when sessions may read it but not change it (a config file without literal secrets), for a local user with `sessions:mint` (`scrim run`'s [filesystem view](run.md#scrims-own-files)); sessions and every process of a session's tree are refused; `?config=<file>&root=<dir>` adds those of a session configuration |
| `GET /v1/secrets` | `secrets_list` |
| `POST /v1/secrets/request` | `secret_request` |
| `POST /v1/secrets/generate` | `secret_gen` |
| `POST /v1/secrets/check` | policy pre-check for a write |
| `PUT /v1/secrets/value` | store a value: raw body, reference in the query |
| `POST /v1/asks` | `secret_ask_human` |
| `GET /v1/status/{id}` | `approval_status` |
| `GET /v1/grants` | `grants_list` |
| `POST /v1/redact` | redact text for an agent hook: raw body in, `{"text", "replacements"}` out |
| `POST /v1/exec` | `secret_exec`, the [exec broker](exec-broker.md) |
| `GET /v1/databases` | `database_list` |
| `POST /v1/databases/query` | `database_query` |
| `POST /v1/ssh/keys` | the public keys the session's [ssh-agent](ssh-agent.md) offers |
| `POST /v1/ssh/sign` | an ssh signature, after a policy decision; may wait for an approval |
| `POST /v1/ssh/user/keys` | which of your own ssh keys `scrim run` may offer its session (sessions only) |
| `POST /v1/ssh/user/check` | a policy decision for one signature with your own key, which `scrim run` makes itself; may wait for an approval (sessions only) |

The caller is identified from the socket's peer credentials and, when present, the
`Authorization: Bearer` session token. Unmapped users are refused. JSON bodies with unknown fields
are refused, so a `value` field cannot be smuggled into a tool call. `PUT /v1/secrets/value` is the
only route that stores a value and no route returns one; the session token from
`POST /v1/sessions` is the one credential the API returns, once, to the process that will start the
agent.

`PUT /v1/sessions/self/values` is what `scrim run` calls with the secret values it found in project
files ([run.md](run.md#secrets-in-project-files)). Only a session may call it. The body is the values
and their names (`<file>#<key>`), each a uvarint length and the bytes, up to 1000 values and 4 MiB;
the call replaces the session's set and returns once the data plane applied it. The values are
redacted, never injected or stored, and wiped when the session ends. Each call is audited as
`tool.session_values` with the count, never a value or name.

`POST /v1/redact` is what `scrim hooks run` calls (hooks-only interception,
[interception.md](interception.md#6-hooks-only)). Its body is raw bytes, up to 3 MiB, such as a tool
result; the data plane runs them through the same redactor and guard as a provider request and only
the redacted copy comes back. With no snapshot applied, a redactor error or a guard that withholds,
the call fails with `unavailable` and nothing of the text is returned. A call that replaced values
or failed is audited as `tool.redact` with the references found, never the text. Like sending text
through the LLM proxy, the route tells the caller whether a string is a known value; it is no
oracle beyond that.

## Brokered MCP servers

An MCP server the agent starts runs inside its session: the filesystem view, the network and the
environment of `scrim run`. A server that needs a secret, a display or its own network cannot work
there. tix needs `TIX_TOKEN`, and the helper that decrypts it needs sops and an age key the view
hides. camoufox, a stealth Firefox, needs a display, and its own TLS fingerprint, which scrim's
forward proxy would replace.

scrim can run such servers for the session. A server declared under `mcp.servers` is started by
scrim outside the session, with the secrets, display and network its configuration gives it, and
bridged into the agent's MCP configuration as `scrim mcp bridge <name>`:

```yaml
mcp:
  servers:
    tix:
      command: /home/alice/go/bin/tix
      args: [mcp, --config, /dev/null, --no-discovery]
      env:
        TIX_SERVER_URL: https://tix.example.org
        TIX_TOKEN: {secret: "bao://kv/agents/tix#token"}
      network: direct
      deny-tools: [task_delete]
    camoufox:
      command: /home/alice/.local/bin/camoufox-mcp
      args: [work]
      display: true
      network: direct
```

`scrim run -- claude` then registers both servers next to `scrim mcp` and says so:

```text
scrim run: MCP server tix runs outside the session as alice (network direct), bridged by scrim mcp bridge tix
scrim run: MCP server camoufox runs outside the session as alice (network direct, with the display), bridged by scrim mcp bridge camoufox
```

| Field | Meaning |
| --- | --- |
| `command` | absolute path of the server, or a name looked up in `exec.path` (required) |
| `args` | arguments; each a string or `{secret: <reference>}` |
| `env` | variables; each value a string or `{secret: <reference>}` |
| `network` | `scrim` (default): through scrim's forward proxy as the session; `direct`: the host's network, no proxy |
| `display` | `true` passes `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY` and `XDG_RUNTIME_DIR` from the session's `scrim run` (default `false`) |
| `as` | `scrim` (default): scrim's own user; `exec-user`: `exec.user`, as for the [exec broker](exec-broker.md#who-runs-the-command) |
| `allow-tools` | globs of tool names the agent may call (default `*`) |
| `deny-tools` | globs of tool names refused and hidden from the agent |
| `ask-tools` | globs of tool names that wait for a person's approval on every call |

A secret is a reference: a store reference, `env:NAME`, `file:/path` or `cred:NAME`, resolved by
scrim when the server starts. A value written in place is refused. The name `scrim` is reserved for
scrim's own server.

### How it runs

- The bridge connects to the local agent API socket with the session's token and names the server.
  It cannot name a command, arguments or variables: only configured servers start, as configured.
  `scrim mcp bridge sh` fails with "is not configured", and nothing runs.
- scrim starts the server when the bridge connects, as scrim's own user or `exec.user`, never as
  root, outside the agent's process tree, namespaces and filesystem view. Its environment is built
  from nothing: `PATH` from `exec.path`, `HOME`, `LANG`, the user's name, the display variables when
  asked for, the proxy variables for `network: scrim`, and its own `env`.
- Its secret values are in the redaction set before it starts. Each store secret is decided as
  `op == "exec"` with `tool.name` `mcp:<name>`, like a command the exec broker runs; the server's
  configuration allows it unless a rule denies or asks. Each start is audited as `mcp.server` with
  the references.
- One process runs per session and server. It is killed when the bridge disconnects, when the agent
  restarts its MCP client (the new bridge replaces it), when the session ends and when scrim exits.

### What the agent sees

- Every message from the server goes through the data plane's redactor and guard, then the exec
  broker's own check for the values the server was started with. The agent sees `token=⟦scrim:…⟧`
  where the server printed its token.
- Images, audio and resource blobs are checked decoded for those values. A part holding one is
  replaced by a text part saying it was withheld; other parts pass unchanged, and are scanned again
  under `redaction.binary` when the agent sends them to its model. Text drawn into pixels is not
  read.
- A message that cannot be redacted or still holds a value is withheld: the agent gets a JSON-RPC
  error for that request instead.
- A call to a tool in `deny-tools` or outside `allow-tools` is answered by scrim with a tool error
  and never reaches the server; those tools are left out of `tools/list`. Every other call is
  decided as `op == "mcp.tool"` with `tool.name` `<server>/<tool>` (for example `tix/task_close`),
  allowed unless a rule denies or asks. A tool in `ask-tools` always waits for an approval.
- The server's standard error goes to scrim's debug log, redacted, never to the agent.

```yaml
rules:
  - name: closing-tasks-needs-a-human
    decision: ask
    when: op == "mcp.tool" && tool.name == "tix/task_close"
```

### Network and display

`network: scrim`, the default, gives the server `HTTPS_PROXY` pointing at scrim's forward proxy with
the session's credentials, and a CA bundle with scrim's CA. Its traffic is identified as the
session, injected, checked and audited like the agent's own. Use `network: direct` for a server that
must keep its own TLS, like camoufox, or that cannot work through a proxy.

For an HTTP API the server does not need the value at all: give it the placeholder and let the
forward proxy inject the value on the API's host.

```yaml
catalog:
  entries:
    tix:
      ref: bao://kv/agents/tix#token
      hosts: [tix.example.org]
      placeholder: SCRIM_TIX_TOKEN
mcp:
  servers:
    tix:
      command: /home/alice/go/bin/tix
      args: [mcp, --config, /dev/null, --no-discovery]
      env:
        TIX_SERVER_URL: https://tix.example.org
        TIX_TOKEN: SCRIM_TIX_TOKEN
```

`display: true` passes the display variables `scrim run` had when it started the session; the agent
cannot change them. Under `run.network: proxy-only` the agent has no display, but a brokered server
with `display: true` does, since it runs outside the agent's network namespace.

### Who can read the server's environment

The server holds its secrets in its environment, which `/proc/<pid>/environ` shows to a process of
the same user in the same user namespace.

- With the [namespace view](run.md#namespace-view-linux) or `run.network: proxy-only` the session
  runs in a user namespace of its own, and the kernel refuses that read even for the same user.
- With the [home mirror](run.md#home-mirror-fallback), the [Seatbelt view](run.md#seatbelt-view-macos)
  (macOS, where `ps eww` shows another process's environment) or `run.fs-view: off`, and scrim
  running as the agent's user, the session can read it. `scrim run` warns about each such server.
  The bridge itself only needs the agent API socket, which every view leaves reachable.
- With `as: exec-user` and `exec.user` set, the server runs as another user, and the agent's user
  cannot read it whatever the view.

Arguments are in `/proc/<pid>/cmdline`, which every user can read: keep secrets in `env`. See
[limitations.md](limitations.md#limits-of-particular-features).

### Replacing a server of the same name

A brokered server replaces a server of the same name in the agent's own configuration for the
session: Claude Code's `--mcp-config` takes precedence over its user, local and project scopes,
Codex's `-c mcp_servers.<name>.*` options override `config.toml` (scrim also clears its `env`),
OpenCode's `OPENCODE_CONFIG_CONTENT` is merged over its files, and Gemini CLI's session copy of its
settings gets scrim's entry in place of yours. `scrim run` says when it replaces an
entry of the project's `.mcp.json`. Nothing is written to the agent's files.

## MCP directories

`scrim mcp` is listed in MCP directories so agents and people can find it. Every listing describes
it as what it is: part of scrim, a client of the local agent API. Listing tools and starting the
server work anywhere, with no daemon and no configuration; a tool call needs a scrim daemon on the
same machine ([Running the agent API](#running-the-agent-api)) and answers `unavailable` without
one. Install scrim with [install.md](install.md) first, then register the server as in
[MCP setup](#mcp-setup).

### Official MCP Registry

The [official MCP Registry](https://registry.modelcontextprotocol.io) lists scrim as
`io.github.Heliopsy/scrim`. The entry is [`server.json`](../server.json) at the repository root,
against the registry's published schema
(`https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`). It has a
`websiteUrl` that points here and no package: the registry's package types are npm, PyPI, NuGet,
crates.io, OCI images and MCPB bundles, and none of them gives a server that works on its own.

- An OCI package would start `scrim mcp` in a container. The daemon identifies callers by their
  socket peer credentials ([identity.md](identity.md)), and a container's process does not run as
  the user the daemon maps, so every tool call would be refused. The registry's moderation removes
  servers that do not work.
- An MCPB bundle would carry a second copy of the `scrim` binary, about 30 MB per platform, for a
  client that still needs scrim installed and running, and the bundle's copy could be a different
  release than the daemon it talks to. Installing scrim and registering `scrim mcp` gives the same
  result without either problem.

The release workflow publishes each release once it is published and verified (job `mcp-registry`
in `.github/workflows/release.yaml`). It logs in with the workflow's GitHub OIDC token, which the
registry accepts for `io.github.<repository owner>/*`, so no secret is stored. The name is
compared case-sensitively with the owner in that token, which is why it is spelled
`io.github.Heliopsy`. The job sets `version` from the tag, runs `mcp-publisher validate`, then
`mcp-publisher publish`. It skips, with a notice, a pre-release (so the registry's latest stays the
latest release) and a version the registry already has: published versions cannot be changed or
removed, only hidden, so a rerun never tries to publish twice. CI (job `mcp-metadata`) checks
`server.json` against the published schema, its name against the repository owner and its version
against `.release-please-manifest.json`; release-please moves the version with every release.

Check the listing:

<!-- docs-test: skip: queries the public MCP Registry -->

```sh
curl -s 'https://registry.modelcontextprotocol.io/v0.1/servers/io.github.Heliopsy%2Fscrim/versions/latest' | jq .server
```

### Glama

[Glama](https://glama.ai/mcp/servers) indexes public MCP servers. Its page for an organisation's
repository is claimed through [`glama.json`](../glama.json) at the repository root, which names the
GitHub accounts that maintain the listing; after a change to the file, run Glama's claim flow
again. Glama scores a server after it builds an image for it and checks that it starts and answers
`initialize` and `tools/list`. The repository's own `Containerfile` is assembled from release
binaries in the release workflow, so Glama cannot build it from the tree. The image is entered in
Glama's admin page for the server instead, taking `scrim` from the published image:

```dockerfile
FROM ghcr.io/heliopsy/scrim:latest AS scrim
FROM debian:stable-slim
COPY --from=scrim /usr/local/bin/scrim /usr/local/bin/scrim
ENTRYPOINT ["scrim", "mcp"]
```

The binary is static, so the base only has to suit Glama's build. In this image `scrim mcp` lists
its ten tools and answers each call with `unavailable` (no daemon), which is what a user without
scrim installed would see too.

## Audit

Every tool call writes an audit entry (action `tool.<name>`) with the agent, principal, user and
process ID, reference, store, decision, rule and outcome. A write also records which store
identity it was checked with (`store_identity`) and how (`store_write_check`: `checked`,
`unchecked`, `skipped` or `shared`). Refused credentials and unmapped callers
are audited as action `tool.auth`. No entry holds a value. If the audit entry cannot be written, the
call fails.

## Current limits

- MCP over HTTP is not served yet; only stdio. Brokered MCP servers speak stdio too.
- Brokered MCP servers are not relayed by the edge forwarder in Kubernetes, and not available on
  Windows.
- Writing one field of a multi-field secret replaces the secret's fields in stores that do not
  merge fields.
