# Design: brokered MCP servers

## Context

An MCP server an agent starts runs inside the agent's session: its process tree, its filesystem
view, its network and its environment. That is right for servers that need nothing the agent should
not have. It breaks the ones that need a secret (tix and its token), a display (camoufox), or their
own network (camoufox's TLS fingerprint, which scrim's MITM proxy would replace). The pieces to fix
it exist: the exec broker runs a command outside the session with secrets the agent never holds, and
the data plane redacts text. The work is to start servers from scrim and bridge them in.

## D1. The daemon starts the server

Candidates were the `scrim run` launcher, the daemon and the exec broker.

- The launcher runs outside the namespace view as the agent's user and is the session's root. It
  cannot read store secrets without a new API that hands values to a process, and the agent can
  reach that API too (same user, same socket). That would break "agents never read secrets back".
  It also has no redactor.
- The daemon resolves references from its stores (the refresher puts store values in the
  redaction set before returning them, the path database passwords take), holds the redactor and
  the gate, runs as scrim's user or a service user, and already runs processes for the exec broker.
- The exec broker is a library inside the daemon. Its request is one command with a bounded run
  time and collected output; an MCP server is a long-lived stream. The broker's pieces are reused
  (run-as account and its root and resolution rules, `exec.path` lookup, process attributes with
  `Pdeathsig` and a process group, the independent output check) instead of a second
  implementation.

So the daemon starts the server (package `mcpbroker`), reusing the exec broker's pieces. `as:
exec-user` runs it as `exec.user`, the exec broker's identity; scrim needs the right to switch
users for it, as for the exec broker.

Lifetime: one process per session and server, started when the bridge connects (agents start their
MCP servers at start-up, so this is "at start" in practice and "lazily" for agents that do not),
killed when the bridge disconnects, when the session ends (revoked, swept or expired), when a new
bridge for the same server connects (the agent restarted its MCP client), and when scrim exits
(`Pdeathsig` on Linux, `Broker.Close` everywhere). A replacement instead of a refusal, because a
restarting client's old connection can still be open when the new one arrives.

## D2. The bridge

`scrim mcp bridge <name>` is registered next to `scrim mcp` in each preset's MCP configuration,
using the same registration path and variables (`SCRIM_API_SOCKET`, `SCRIM_SESSION_TOKEN`,
`SCRIM_SESSION_ID`, passed by name to Codex and OpenCode). It connects to the agent API socket with
`POST /v1/mcp/servers/{name}/connect` and an HTTP upgrade to `scrim-mcp`, after which the connection
carries the server's newline-delimited JSON-RPC both ways. No dedicated socket: the agent API socket
is already reachable from the session (it is kept in the view), identifies the caller by peer
credentials plus the session token, and has the audit for refused credentials. Errors before the
upgrade are the API's ordinary JSON errors, so the bridge prints a plain reason.

The request names a server and nothing else: no command, argument or variable. The configured
command and arguments are the only ones that run, which is what keeps the agent from starting
arbitrary commands through the bridge. Only sessions may connect: brokered servers are tied to a
session's lifetime and display, and a peer-identified agent can start its own MCP servers.

Gemini CLI: its session settings get the same entries, replacing a same-named server of the
user's settings whole (its settings are deep-merged otherwise), and allowed through `mcp.allowed`
and `mcp.excluded` like `scrim`.

## D3. Redaction of what the server sends

Every message from the server is parsed as JSON. Binary fields (image and audio `data`, resource
`blob`) are taken out and replaced by markers, the rest goes through the data plane's redactor and
guard (`Supervisor.Redact`, the `/v1/redact` path), the result is parsed again, the markers are
restored, and the whole message is checked by the exec broker's own check (`execbroker.Leaks`:
verbatim, reversed, hex, base64 at every alignment, base32, percent) for the values the server was
started with.

Binary parts are taken out because the redactor works on text: base64 of a screenshot is several
megabytes the redactor would scan for nothing and could push a message past its size limit. Each
part is instead checked, decoded and as base64, for the server's own values. A part that holds one
is replaced by a text part saying it was withheld; it is never cut or repaired, since a repaired
image is a corrupted one. Other parts pass unchanged, and when the agent sends them on to its model
the LLM proxy scans them again under `redaction.binary`. Text rendered into pixels is not read
anywhere (docs/limitations.md).

Withholding: a response becomes a JSON-RPC error with the same id, so the agent's call fails
instead of hanging; a notification or server-to-agent request is dropped. Redaction failure never
relays the message (AGENTS.md).

The server's standard error is redacted the same way and logged at debug level only, cut to 1 KiB a
line. It never reaches the agent.

## D4. Policy over tool calls

Three globs per server: `allow-tools` (default `*`), `deny-tools`, `ask-tools`. Deny wins over ask,
ask over allow. A call refused by the lists never reaches the gate or the server. Every other
`tools/call` is decided by the gate as `op == "mcp.tool"`, the action scrim's own MCP tools use, with
`tool.name` `<server>/<tool>` and `tool.command` the server name, so rules and audit see brokered
calls next to scrim's own. As for the exec broker's allow list, the configuration is the allow: the
engine's default decision becomes allow for an `allow-tools` match. For an `ask-tools` match any
allow becomes an ask (a rule can still deny), because the operator asked for a person on every call.
Approvals wait in their own goroutine so pings and cancellations keep flowing.

Each store secret a server receives is decided as `op == "exec"`, `tool.name` `mcp:<name>`: the same
action as a brokered command, so a rule such as "no prod secrets for agents' commands" also covers
MCP servers.

## D5. Secrets in env and args, and /proc

Values are references (store, `env:`, `file:`, `cred:`), resolved when the server starts; a literal
is refused at configuration load. Store values come through the store's refresher, which puts them
in the redaction set; all values are also registered for the session (`mcp://<server>#<variable>`)
and the snapshot is applied before the server starts, so the first line it prints is redacted.
Store references are redact targets of their stores (`app.AddRedactRefs`), loaded and refreshed with
them.

Who can read `/proc/<pid>/environ` (the kernel's `PTRACE_MODE_READ` check): a process with the
server's uid and gid in the server's user namespace, or one with `CAP_SYS_PTRACE` in it. The
commoncap check refuses a process in another user namespace even with the same uid. The namespace
view and the proxy-only network put the session in a user namespace of its own, so a server running
as the agent's own user is not readable from the session there; it is without them (home mirror,
`run.fs-view: off`, a host without user namespaces). There is no PID namespace: the session sees the
server's pid. `TestSameUserServerEnviron` pins both cases and fails if the kernel's rule changes.
`as: exec-user` gives real protection whatever the view, at the cost of running scrim with the right
to switch users. `scrim run` warns when the server runs as the agent's user and the session shares
its user namespace. Arguments are in `/proc/<pid>/cmdline`, readable by every user: the docs say to
keep secrets in `env`.

## D6. Network and display

`network: scrim` (default): `HTTPS_PROXY` and `HTTP_PROXY` point at scrim's forward proxy with the
session's credentials (the token the bridge presented), and the trust variables at a bundle of the
system roots and scrim's CA written for the server and removed with it. The server's traffic is then
identified as the session, injected, policy-checked and audited like the agent's own, and with
`run.network: proxy-only` nothing it sends leaves unseen. It is the default because it keeps that
property; a server that ignores proxy variables still reaches the network directly (it runs outside
the agent's network namespace), so the default does not break servers, it only leaves them less
covered. `network: direct` gives the server the host's network with no proxy: for servers that pin
their own TLS (camoufox) or must not be intercepted. A strong pattern for an HTTP API needs no value
in the server at all: `env: {TIX_TOKEN: SCRIM_TIX_TOKEN}` (a placeholder, plain text) with
`network: scrim` and a catalog entry binding the secret to the API's host lets the forward proxy
inject it.

`display: true` passes `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY` and `XDG_RUNTIME_DIR` from the
session's `scrim run`, which sends them once with `PUT /v1/sessions/self/mcp` before the agent
starts; later calls cannot change them, so the agent cannot point a server at a display of its own.
Without them (an older `scrim run`), the daemon's own variables are used. Off by default: a server
with the display can show windows and read what the display shows.

## D7. Existing .mcp.json entries

Claude Code's `--mcp-config` takes precedence over the user, local and project scopes (checked with
2.1.335: a same-named server in each of them did not start). Codex's `-c mcp_servers.<name>.*`
overrides key by key, so scrim also clears `env`. OpenCode merges `OPENCODE_CONFIG_CONTENT` over its
files. So the brokered server replaces an entry of the same name for the session, nothing is
written to the agent's files, and `scrim run` prints the replacement for a project `.mcp.json` entry
and one line per registered server.

## Not done

- MCP over HTTP or SSE between bridge and server; servers speak stdio.
- The edge forwarder in Kubernetes does not relay the upgraded stream; sessions there cannot use
  brokered servers.
- Windows: the broker refuses, like the exec broker.
- Placeholders in tool arguments are passed to the server as they are, never restored.
