# scrim run

`scrim run` starts an agent with its traffic going through scrim. It is the wrapper interception
mode: everything it sets applies to the agent's process and its children only, and nothing in your
shell, your agent's configuration or the system changes.

```sh test
scrim run -- claude
scrim run -- codex exec "fix the failing test"
scrim run -- opencode run "fix the failing test"
scrim run -- gemini -p "fix the failing test"
scrim run --print-env -- claude      # show what would be set, start nothing
```

Spec: `openspec/specs/interception` ("Wrapper mode") and
`specs/agent-identity` ("Session tokens from scrim run").

## What happens

1. **scrim is found or started.** `scrim run` reuses the scrim already running for your user or the
   system service, or starts one in the background that your later `scrim run` sessions share, and
   waits until its data plane is ready to redact. See
   [Which scrim serves the run](#which-scrim-serves-the-run).
2. **A session is minted.** `scrim run` asks the local agent API for a session token
   (`POST /v1/sessions`). The token is bound to your Unix user and to this `scrim run` process and
   its descendants; see [identity.md](identity.md).
3. **A session directory is created** under `$XDG_RUNTIME_DIR/scrim/run/` (mode 0700;
   `$TMPDIR/scrim-<uid>/run/` without `$XDG_RUNTIME_DIR`, see
   [running.md](running.md#runtime-directory)) for the CA files, the MCP configuration and the
   [ssh-agent](ssh-agent.md) socket.
4. **Project files are scanned.** Secret values in the working directory's `.env*`, `*.tfvars`,
   application config and similar files are registered with scrim for this session and applied to the
   data plane before the agent starts, so they are redacted from its first request. Programs in the
   session read the real files, and scrim's forward proxy asks before one of those values leaves
   for a host it is not bound to. See [Secrets in project files](#secrets-in-project-files) and
   [Real values and egress](#real-values-and-egress). Secret-looking variables of your own
   environment (`GITHUB_TOKEN`, `HCLOUD_TOKEN`) are registered with them and keep their values. See
   [Secrets in the environment](#secrets-in-the-environment).
5. **The agent starts as a child** with the environment and arguments below. While it runs,
   `scrim run` renews the session before it expires, so an agent left open overnight keeps its
   identity, grants and approvals (up to `session.max-ttl`, see
   [identity.md](identity.md#renewal)).
6. **When the agent exits**, `scrim run` ends the session (`DELETE /v1/sessions/self`), removes the
   session directory and exits with the agent's status. If `scrim run` itself is killed, scrim
   revokes the session once it sees the process is gone.

Everything after the agent's name belongs to the agent, so `--` is only needed when the agent's
name could be read as a flag. `scrim run` flags go before it:

| Flag | Meaning |
| --- | --- |
| `--agent claude\|codex\|opencode\|gemini\|goose\|crush\|kilo\|aider\|zed\|generic` | Pick the preset instead of deriving it from the command name. |
| `--print-env` | Print what would be set and exit. Mints no session and writes no session files; when no scrim is running it starts one for the command, as a run would. `-o json` for JSON. |
| `--name NAME` | Session name shown in `scrim api whoami` and audit (default: the command name). |
| `--ttl 2h` | Session token lifetime between renewals (default `session.ttl`). `scrim run` renews the session while the agent runs, up to `session.max-ttl`, and ends it when the agent exits. |
| `--chain URL`, `--no-chain` | This session's chained upstream: another one scrim allows, or none (setting `run.chain`). See [Chained proxies](#chained-proxies). |
| `--run-mcp=false` | Do not register `scrim mcp`, nor the [brokered MCP servers](#brokered-mcp-servers), with the agent (setting `run.mcp`). |
| `--run-placeholder-env=false` | Do not export declared placeholders (setting `run.placeholder-env`). |
| `--run-scan-project=false` | Do not scan the working directory for secret values (setting `run.scan-project`). |
| `--run-scan-interval 30s` | How often project files are rescanned while the agent runs; `0` scans once (setting `run.scan-interval`, default 10s). |
| `--run-project-overlay` | The stricter mode: show project files with placeholders, read-only (setting `run.project-overlay`, off by default). See [The overlay](#the-overlay). |
| `--run-environment-placeholders` | The stricter mode for your environment: give secret-looking variables placeholders (setting `run.environment-placeholders`, off by default). See [Secrets in the environment](#secrets-in-the-environment). |
| `--run-ssh-agent=false` | Do not serve scrim's ssh-agent to the session (setting `run.ssh-agent`). See [ssh-agent.md](ssh-agent.md). |
| `--run-profiles auto` | Tool profiles to apply: names, `auto` or `none` (setting `run.profiles`). See [Tool profiles](#tool-profiles). |
| `--run-fs-view auto\|namespace\|home\|off` | Session filesystem view (setting `run.fs-view`). See [Filesystem view](#filesystem-view). |
| `--run-fs-view-allow-readable-own-files` | Weakening: start the agent even when the view cannot hide some of [scrim's own files](#scrims-own-files). |
| `--run-network auto\|scrim\|open\|proxy-only` | The agent's network (setting `run.network`, default `auto`). See [Agent network](#agent-network). |
| `--run-allow-degraded` | Weakening: start the session with the home mirror and the open network when a seccomp filter refuses the namespaces. See [Failing closed](#failing-closed). |
| `--run-allow-unredacted-start` | Weakening: start the agent even when scrim cannot serve it. See [Failing closed](#failing-closed). |

## Environment contract

### Every agent

| Variable | Value | Why |
| --- | --- | --- |
| `ANTHROPIC_BASE_URL` | `http://127.0.0.1:<port>/anthropic` | Anthropic SDKs and Claude Code send Messages requests to scrim's LLM proxy. |
| `OPENAI_BASE_URL` | `http://127.0.0.1:<port>/openai/v1` | OpenAI SDKs send requests to scrim's LLM proxy. Codex ignores it (see below). |
| `GOOGLE_GEMINI_BASE_URL` | `http://127.0.0.1:<port>/gemini` | Gemini CLI and the Google Gen AI SDKs send Gemini API requests to scrim's LLM proxy. Their own `x-goog-api-key` (or `key=`) is forwarded untouched. |
| `ANTHROPIC_API_URL`, `ANTHROPIC_API_BASE` | `http://127.0.0.1:<port>/anthropic` | LangChain (`ANTHROPIC_API_URL`) and LiteLLM (`ANTHROPIC_API_BASE`) read these before `ANTHROPIC_BASE_URL`, so an inherited one would send them around scrim. See [frameworks.md](frameworks.md). |
| `OPENAI_API_BASE` | `http://127.0.0.1:<port>/openai/v1` | LangChain reads it before `OPENAI_BASE_URL`; LiteLLM and CrewAI after it. |
| `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`, `http_proxy` | `http://<session id>:<token>@127.0.0.1:<port>`, scrim's forward proxy | Tool traffic (curl, git, SDKs) goes through scrim for credential injection and response redaction. The user info identifies the session: clients send it as `Proxy-Authorization`, which ends at the proxy, so policy and grants apply to this agent. `--print-env` mints no session, so it shows the plain forward-proxy URL and leaves out the variables that need one (`GIT_HTTP_PROXY_AUTHMETHOD`, `SSH_AUTH_SOCK`, `SCRIM_SESSION_ID`). |
| `GIT_HTTP_PROXY_AUTHMETHOD` | `basic` | git otherwise sends proxy credentials only after a `407` challenge, which scrim's forward proxy never sends, so its tunnels would carry no session and injection toward bound hosts would be refused. Set only when the proxy URL carries the session. |
| `NO_PROXY`, `no_proxy` | `localhost,127.0.0.1,::1` plus chained local upstreams | Loopback, including the LLM base URL, is reached directly. |
| `NODE_EXTRA_CA_CERTS` | `<session>/scrim-ca.pem` | Node.js adds scrim's CA to its bundled roots. |
| `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `AWS_CA_BUNDLE`, `PIP_CERT`, `NPM_CONFIG_CAFILE`, `CARGO_HTTP_CAINFO`, `DENO_CERT` | `<session>/ca-bundle.pem` | Runtimes that replace their trust store get the system roots plus scrim's CA. |
| `SCRIM_API_SOCKET` | the local agent API socket | Read by `scrim mcp` and `scrim secret`. |
| `SCRIM_SESSION_TOKEN` | the session token | Presented by `scrim mcp` and `scrim secret`. Never printed by `scrim run`. |
| `SCRIM_SESSION_ID` | the session's public ID | For logs and scripts. |
| declared placeholders | for example `SCRIM_GITHUB_TOKEN=SCRIM_GITHUB_TOKEN` | See [Declared placeholders](#declared-placeholders). |
| provider key variables | a placeholder for each provider credential scrim holds | See [Provider keys by reference](#provider-keys-by-reference). The variables of the agent's own key for that provider are removed. |
| secret-looking variables of your environment | for example `GITHUB_TOKEN=⟦scrim:...⟧`, a placeholder for its value | Only with `run.environment-placeholders: true`. See [Secrets in the environment](#secrets-in-the-environment). |
| `SSH_AUTH_SOCK` | `<session>/ssh-agent.sock` | ssh and git over SSH sign through scrim's ssh-agent, with keys from scrim's stores and with your own keys (the key files the filesystem view hides, the keys in your own agent), a policy decision per signature and an audit entry each ([ssh-agent.md](ssh-agent.md)). An inherited agent is replaced (`scrim run` still reaches it from outside the session) and `SSH_AGENT_PID` removed. Not set with `run.ssh-agent: false`, nor on Windows, where your own `SSH_AUTH_SOCK` is left as it is. |

`ALL_PROXY` and `all_proxy` are removed, so nothing skips the forward proxy through them. An
inherited `GEMINI_API_BASE` is removed with a warning: LiteLLM builds its Gemini URL from it
differently from one version to the next, so scrim sets none, and without it LiteLLM calls
Google's host through the forward proxy ([frameworks.md](frameworks.md#litellm-and-aider)).

The Anthropic route takes both forms of the base URL: clients that append `/v1/messages`
(Anthropic SDKs, Claude Code, LangChain, LiteLLM) and clients that read `ANTHROPIC_BASE_URL` as
ending in the version and append `/messages` (the Vercel AI SDK, Mastra) reach the provider at
`/v1/messages`.

When scrim runs without its forward proxy, the proxy and CA variables are not set; your own
`HTTPS_PROXY` stays in place for tool traffic, and `NO_PROXY` keeps your entries with loopback
added so the LLM base URL is never sent to that proxy.

The session bundle starts from the file your `SSL_CERT_FILE` names, if set, otherwise from the
system trust store (`/etc/ssl/certs/ca-certificates.crt` and the other usual locations). The
contents of an inherited `NODE_EXTRA_CA_CERTS` file are kept in `scrim-ca.pem`. A file holding a
private key is never copied.

When a variable scrim sets was already set to something else in your environment (a base URL
pointing at a local proxy, `NO_PROXY=*`), `scrim run` replaces it for the session and says so
before the agent starts. A corporate `HTTPS_PROXY` is replaced for the agent too, and becomes
scrim's upstream proxy ([Corporate proxies](#corporate-proxies)).

### Claude Code (`claude`)

| Addition | Why |
| --- | --- |
| `--mcp-config=<session>/mcp.json` inserted after `claude` | Registers `scrim mcp` for this session, and `scrim mcp bridge <name>` for each [brokered MCP server](#brokered-mcp-servers). The `=` form keeps the option from taking the prompt as a second value. Claude Code starts MCP servers with its own environment, so the session token reaches them. |
| `--settings=<session>/claude-settings.json` inserted after `claude` | Repeats scrim's base URL (and a served cloud mode's) as settings `env`. Claude Code applies it over the environment and over `~/.claude/settings.json`, so a launcher script that exports its own `ANTHROPIC_BASE_URL`, or an `env` block in your settings, cannot send prompts around scrim. A command that passes its own `--settings` gets a warning. |
| `ANTHROPIC_CUSTOM_HEADERS` gets `x-scrim-session: <token>` | Claude Code adds these headers to every API request, so the base-URL listener can identify the session. The listener strips the header before the provider. Headers you set there yourself are kept (an inherited `x-scrim-session` line is dropped). `--print-env` has no session, so it does not list this variable. |

Claude Code's cloud provider modes (`CLAUDE_CODE_USE_BEDROCK`, `CLAUDE_CODE_USE_MANTLE`,
`CLAUDE_CODE_USE_ANTHROPIC_AWS`, `CLAUDE_CODE_USE_FOUNDRY`, `CLAUDE_CODE_USE_VERTEX`) are kept: when
one is on and scrim has a [provider route](providers/README.md#claude-code-under-scrim-run) of the
matching kind, `scrim run` points Claude Code's base URL variable for the mode at that route and
turns Claude Code's own authentication off, since scrim signs the redacted request. Without such a
route, or with `CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD`, which scrim does not serve, it refuses to
start the agent, because Claude Code would reach the provider directly.

Claude Code honours `ANTHROPIC_BASE_URL`, `HTTPS_PROXY`, `NO_PROXY` and `NODE_EXTRA_CA_CERTS`, and
sends its own authentication (API key or subscription login) to the base URL; scrim passes it
through to the provider, unless scrim holds the key for it
([Provider keys by reference](#provider-keys-by-reference)).

### Codex (`codex`)

| Addition | Why |
| --- | --- |
| `-c openai_base_url="<llm>/openai/v1"` after `codex` | Current Codex reads the OpenAI base URL from its configuration, not the environment. `-c` sets it for this run only; `~/.codex/config.toml` is untouched. |
| `-c mcp_servers.scrim.command=...`, `.args=["mcp"]`, `.env_vars=[...]` | Registers `scrim mcp`. Codex starts MCP servers with a reduced environment; `env_vars` passes `SCRIM_API_SOCKET`, `SCRIM_SESSION_TOKEN` and `SCRIM_SESSION_ID` through by name, so the token never appears on a command line. Each [brokered MCP server](#brokered-mcp-servers) gets the same options under its own name, with `.args=["mcp","bridge","<name>"]` and `.env={}`. |
| `CODEX_CA_CERTIFICATE` | Codex's own CA override, set to the session bundle. |

Codex's base-URL requests are not identified: its built-in `openai` provider takes no extra
headers and the id is reserved, and a provider defined by `scrim run` would change where a ChatGPT
sign-in sends its requests. They reach scrim as an unknown caller (rules on `agent` see
`agent.known == false`). Codex's tool traffic, and with a ChatGPT sign-in its model traffic too,
goes through the forward proxy and carries the session. With an API key you can identify the base
URL requests yourself with a provider of your own:

```toml
model_provider = "scrim"
[model_providers.scrim]
name = "scrim"
base_url = "http://127.0.0.1:<port>/openai/v1"
env_key = "OPENAI_API_KEY"
env_http_headers = { "x-scrim-session" = "SCRIM_SESSION_TOKEN" }
```

Codex options given at the top level apply to every subcommand, so `scrim run -- codex exec ...`
works. Codex first tries the Responses API over WebSocket. scrim serves the WebSocket and redacts
every message like a request body; if the provider refuses the handshake, Codex falls back to HTTPS.
Both go to scrim's loopback listener, never to the provider. Codex ignores `OPENAI_BASE_URL`, and a
project's `.codex/config.toml` cannot set `openai_base_url` or `model_provider`, so a repository
cannot point it elsewhere. Codex's HTTP clients (rustls) trust `CODEX_CA_CERTIFICATE`, then
`SSL_CERT_FILE`; both name the session bundle. When `~/.codex/config.toml` (or `$CODEX_HOME`) selects
a `model_provider` other than `openai` at its top level, or `-c model_provider=...` does, `scrim run`
warns before the agent starts: that provider's `base_url` is used, not scrim's. Tested with Codex CLI
0.171 over WebSocket, against a fake model.

### OpenCode (`opencode`)

| Addition | Why |
| --- | --- |
| `OPENCODE_CONFIG_CONTENT` | OpenCode's inline configuration, which it merges over its global, `OPENCODE_CONFIG` and project files. It sets `provider.anthropic`, `provider.openai` and `provider.google` `options.baseURL` to scrim's routes (`<llm>/anthropic/v1`, `<llm>/openai/v1`, `<llm>/gemini/v1beta`), `enabled_providers` to those three, and `options.headers` with `x-scrim-session: {env:SCRIM_SESSION_TOKEN}` on each. OpenCode substitutes `{env:...}` when it loads the configuration, so the token is never written into it. |
| `scrim` under `mcp` in the same configuration | Registers `scrim mcp` as a local MCP server, with `SCRIM_API_SOCKET`, `SCRIM_SESSION_TOKEN` and `SCRIM_SESSION_ID` passed through `environment` by `{env:...}` reference, and an entry of its own name the same way for each [brokered MCP server](#brokered-mcp-servers). Not set with `run.mcp: false`. |
| `--standalone=true` | OpenCode 2 runs with a server of its own, a child of OpenCode in the session, instead of attaching to its background service outside the session ([below](#opencode-2s-background-service)). Added after `run`, `mini`, `api`, `stats`, `models`, `auth <command>` and `session <command>`, and first for the default command. OpenCode 1 ignores it. |

OpenCode builds its providers on the AI SDK, whose base URLs end in the API version
(`ANTHROPIC_BASE_URL` without `/v1` would miss scrim's Messages route), so the preset sets them in
OpenCode's configuration instead of relying on the common variables. Its model requests are
identified by the session header; the base-URL listener strips it before the provider.

`enabled_providers` keeps OpenCode to the providers scrim serves: any other (OpenCode Zen, GitHub
Copilot, OpenRouter, Bedrock, a custom OpenAI-compatible provider scrim has no route for) would send
its requests to its own endpoint, which the LLM proxy never sees. A list you set yourself is
narrowed, never widened: when your global configuration (`~/.config/opencode/config.json`,
`opencode.json` or `opencode.jsonc`), the file `OPENCODE_CONFIG` names or your
`OPENCODE_CONFIG_CONTENT` sets `enabled_providers` (the last of them that does, as OpenCode ranks
them), the session enables only the providers in both that list and the ones scrim serves, and
`scrim run` refuses to start OpenCode when none is left. A configuration file
that cannot be parsed is refused too, since its list could not be kept. `disabled_providers` is left
as you set it. `scrim run` refuses a `-m`/`--model` of another provider before the agent starts.
Your own `OPENCODE_CONFIG_CONTENT` is kept with scrim's settings merged over it (objects key by
key, other values replaced); it must be plain JSON, and `--print-env` shows it as
`<inherited OPENCODE_CONFIG_CONTENT>` because it may hold your keys. Keys come from
`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GOOGLE_GENERATIVE_AI_API_KEY` or `opencode auth login` as
usual, and are passed through to the provider. For a provider whose API key scrim holds
([Provider keys by reference](#provider-keys-by-reference)), the configuration sets
`options.apiKey` to `{env:...}` of the placeholder's variable, so the placeholder wins over a key
from `opencode auth login`.

A self-hosted OpenAI-compatible server (llama-server, Ollama, vLLM) is served through a
[`providers` instance of kind `openai-compatible`](providers/README.md#self-hosted-openai-compatible-servers).
For each one the preset adds an OpenCode provider with the instance's name: `options.baseURL` is
`<llm>/<name>/v1`, with the session header, and the name joins `enabled_providers` (narrowed by
your list like the others), so `-m <name>/<model>` is accepted. Only the base URL and the header are
set: the provider itself (`npm`, usually `@ai-sdk/openai-compatible`, `models`, an `apiKey`) comes
from your OpenCode configuration, which OpenCode merges beneath `OPENCODE_CONFIG_CONTENT`. A launcher
that writes such a provider to a file named by `OPENCODE_CONFIG` works unchanged, as long as the
scrim instance has the provider's name:

```yaml
providers:
  taichi:
    kind: openai-compatible
    upstream: http://127.0.0.1:11435
```

<!-- docs-test: skip: needs a model server on 127.0.0.1:11435 and an OpenCode provider named taichi -->
```sh
scrim run --agent opencode -- opencode run -m taichi/my-model "fix the failing test"
```

OpenCode is a Bun binary. Its own HTTPS (its `webfetch` tool, for one) goes through `HTTPS_PROXY`
with the session in the proxy URL and trusts scrim's CA through `NODE_EXTRA_CA_CERTS`. Nobody can
answer a permission prompt of `opencode run`, so allow the tools it may use unattended with
`permission` in your configuration or `OPENCODE_PERMISSION`. Tested with OpenCode 1.19.6 on the
Anthropic, OpenAI (Responses API) and Gemini routes and an `openai-compatible` route, against a fake
model.

#### OpenCode 2's background service

OpenCode 2 (`@opencode/cli`, 2.0.0 and later) runs its sessions in a server, and by default its
commands attach to one background service per user (`opencode serve --service`). They find it
through a registration file in `$XDG_STATE_HOME/opencode` (`~/.local/state/opencode/service.json`),
which names its URL on the host's loopback, port 49374 unless its service configuration sets another.
That service loads OpenCode's configuration and sends the model requests with its own environment.
One started outside the session (by an `opencode` you ran without scrim, or the desktop app) never
sees `OPENCODE_CONFIG_CONTENT`: the prompts and tool results, with whatever secrets they hold,
would go to the provider directly. So the preset:

- adds `--standalone=true` (see the table), so OpenCode starts a server for the command alone, inside
  the session, with the session's environment;
- refuses `--server`, `--standalone=false` and `opencode attach`, which name a server outside the
  session;
- with the [scrim network](#the-scrim-network), keeps OpenCode's service ports (49374, the port the
  registration names, the port `opencode service set port` saved) out of the session: a connection to
  them refuses, whatever was approved for `connection://localhost:<port>`, so an `opencode` the agent
  starts itself cannot attach to the service either;
- with an [open network](#agent-network), warns before the agent starts when something listens on one
  of those ports: OpenCode itself runs standalone, but an `opencode` the agent starts would attach.

`opencode mcp`, `plugin`, `debug`, `service`, `serve`, `machine` and `pair` are left as they are:
they run no model, or a server of their own. A command that is not `opencode` (a launcher given
`--agent opencode`) keeps its arguments, and `scrim run` warns that it cannot add the flag. For OpenCode
1, which has no such service and refuses options it does not know, the flag is left out: the preset
runs `opencode --version` to tell, and adds the flag when the version cannot be read. Tested with
OpenCode 2.5.1 and 2.1.4, the service running outside the session with a provider of its own, on the
open and the scrim network.

### Gemini CLI (`gemini`)

| Addition | Why |
| --- | --- |
| `GEMINI_CLI_HOME=<session>/gemini` | Gemini CLI reads its settings, credentials and transcripts from `~/.gemini`, with `~` taken from `GEMINI_CLI_HOME`. It has no option or variable for an MCP server, and it skips system settings files that root does not own, so the session gets a home of its own: `.gemini` there holds a link to every entry of your `~/.gemini` (credentials, `tmp/` with the transcripts, `trustedFolders.json`, extensions), and a `settings.json` that is your settings with scrim's merged over them. Your `~/.env` and `~/.agents` are linked too. Your `settings.json` is not changed. |
| `security.auth.selectedType` and `enforcedType`: `gemini-api-key` | The Gemini API with a key, the only Gemini CLI auth type scrim serves. The key comes from `GEMINI_API_KEY` or the key Gemini CLI stored, and is passed through to the provider, unless scrim holds it ([Provider keys by reference](#provider-keys-by-reference)): then `GEMINI_API_KEY` is the session's placeholder, which Gemini CLI prefers over a key it stored. |
| `mcpServers.scrim` in the same settings | Registers `scrim mcp`. Gemini CLI starts stdio MCP servers with an environment that drops names holding `TOKEN`, so `SCRIM_API_SOCKET`, `SCRIM_SESSION_TOKEN` and `SCRIM_SESSION_ID` are set in the server's `env` as `$SCRIM_...` references, which Gemini CLI resolves from its own environment when it loads the settings; the token is never written to the file. An `allowed` list under `mcp` in your settings gets `scrim` added, and an `excluded` list there loses it. Each [brokered MCP server](#brokered-mcp-servers) gets an entry of its own name the same way, running `scrim mcp bridge <name>`; it replaces a server of that name from your settings whole. Not set with `run.mcp: false`. |
| `GEMINI_CLI_CUSTOM_HEADERS` gets `x-scrim-session: <token>` | Gemini CLI adds these headers to every Gemini API request, so the base-URL listener can identify the session. The listener strips the header before the provider. Headers you set there yourself are kept. `--print-env` has no session, so it does not list this variable. |
| `CODE_ASSIST_ENDPOINT`, `GOOGLE_VERTEX_BASE_URL` | Set to a path on the LLM base URL that is not a route, so scrim answers `404` and forwards nothing. See below. |

Gemini CLI sends Gemini API requests (`streamGenerateContent`, `generateContent`, and `countTokens`
for prompts with images or files) to `GOOGLE_GEMINI_BASE_URL`, which every session sets to scrim's
`/gemini` route. The key goes in `x-goog-api-key`, or as a bearer token with
`GEMINI_API_KEY_AUTH_MECHANISM=bearer`, and is passed through. With
`proxy.credentials.gemini-api-key`, the placeholder goes in `x-goog-api-key` and scrim's LLM proxy
puts the real key there; `scrim run` removes `GEMINI_API_KEY_AUTH_MECHANISM`, so the placeholder is
not also sent as a bearer token. Gemini CLI's model requests never carry the key as a `key=` query
parameter. Its voice transcription does (a WebSocket straight to
`generativelanguage.googleapis.com`, not through the base URL), so with the key held by scrim
voice input fails with an invalid key.

**Google account sign-in is not served.** With a Google account (`oauth-personal`), Compute or Cloud
Shell credentials, Gemini CLI talks to Code Assist (`cloudcode-pa.googleapis.com`), whose requests
wrap the prompt in a shape scrim's LLM proxy has no route for; through the forward proxy they would
reach Google as tool traffic, without the model-request redaction. Vertex AI mode has its own base
URL and authentication. So the session selects the API key in Gemini CLI's settings, and when your
settings or `GOOGLE_GENAI_USE_GCA`, `GOOGLE_GENAI_USE_VERTEXAI`, `GEMINI_CLI_USE_COMPUTE_ADC` or
`CLOUD_SHELL` select one of the others, `scrim run` says it uses the API key instead. A workspace's
`.gemini/settings.json` ranks above your settings and could select another auth type again, and a
project `.env` could set the variables; `CODE_ASSIST_ENDPOINT` and `GOOGLE_VERTEX_BASE_URL` point
those requests at scrim, which refuses them. Gemini CLI loads `.env` files without replacing
variables that are already set, so a project cannot move the base URLs. Without a key, Gemini CLI
stops and asks for `GEMINI_API_KEY`.

Gemini CLI starts stdio MCP servers only in a trusted folder (`gemini trust`, or
`GEMINI_CLI_TRUST_WORKSPACE=true`); elsewhere it reports `scrim` as failed and runs without it. Its
own HTTPS (web fetches, update checks, usage statistics) goes through `HTTPS_PROXY` with the session
in the proxy URL and trusts scrim's CA through `NODE_EXTRA_CA_CERTS`; `NO_PROXY` keeps the base URL
direct. `gemini -p` has nobody to answer a tool confirmation, so allow the tools it may use with
`--approval-mode yolo` or `--allowed-tools`. Tested with Gemini CLI 0.72.0 against a fake model.

### Goose (`goose`)

| Addition | Why |
| --- | --- |
| `ANTHROPIC_HOST`, `OPENAI_HOST`, `GOOGLE_HOST` | Goose's `anthropic`, `openai` and `google` providers take the host to call from these, set to scrim's routes (`<llm>/anthropic`, `<llm>/openai`, `<llm>/gemini`), and append their API paths (`v1/messages`, `v1/chat/completions` or `v1/responses`, `v1beta/models/...`). Goose reads a setting from the environment before its `config.yaml`, which is not changed. |
| `OPENAI_CUSTOM_HEADERS` gets `x-scrim-session=<token>` | Identifies Goose's OpenAI requests. Goose reads this variable from the environment only when `OPENAI_API_KEY` is set there too (otherwise both come from its keyring), so it is set only then. Headers you set there yourself are kept. |
| `--with-extension "scrim:<scrim> mcp"` after `goose run` or `goose session` | Registers `scrim mcp` for this run, and `scrim mcp bridge <name>` for each [brokered MCP server](#brokered-mcp-servers). Goose starts extensions with its own environment, so the session variables reach them without being on the command line. Not added for a bare `goose`, for other subcommands or with `run.mcp: false`. |

Goose's Anthropic and Gemini requests are not identified: it has no header variable for those
providers. They reach scrim as an unknown caller and are redacted with the global set. When
`--provider`, `GOOSE_PROVIDER` or `active_provider` / `GOOSE_PROVIDER` in
`~/.config/goose/config.yaml` selects a provider other than `anthropic`, `openai` or `google`,
`scrim run` warns: that provider's requests do not go to the LLM proxy. Goose has no default
provider; set one with `GOOSE_PROVIDER` or `goose configure`. Its HTTP client (reqwest with rustls)
honours `HTTPS_PROXY` and `NO_PROXY`.

### Crush (`crush`)

| Addition | Why |
| --- | --- |
| `ANTHROPIC_API_ENDPOINT`, `OPENAI_API_ENDPOINT`, `GEMINI_API_ENDPOINT`, and each with a `CRUSH_` prefix | Crush's provider catalog takes the endpoints of its `anthropic`, `openai` and `gemini` providers from these (`$ANTHROPIC_API_ENDPOINT` in the catalog), resolved when it builds the client: `<llm>/anthropic`, `<llm>/openai/v1`, `<llm>/gemini`. While it configures providers Crush reads a `CRUSH_<NAME>` variable in place of `<NAME>`, so both are set. |
| `CRUSH_CLIENT_SERVER=false` | Crush runs the session itself instead of attaching to a shared Crush server another environment started. |

A `providers.<id>.base_url` in your `crush.json` replaces the catalog's endpoint, so its requests
would not reach scrim: `scrim run` warns when your global `crush.json` (in `~/.config/crush` or
`~/.local/share/crush`, or the directories `CRUSH_GLOBAL_CONFIG` and `CRUSH_GLOBAL_DATA` name) sets
one for these providers. A project's `crush.json` can set one too and is not checked. Crush takes
extra headers and MCP servers only from its configuration files, so its model requests are not
identified, and `scrim mcp` is yours to add once. Crush starts stdio MCP servers with its own
environment plus their `env`, so under `scrim run` the server gets the session variables, and
outside it acts as your own user:

```json
{
  "mcp": {
    "scrim": { "type": "stdio", "command": "scrim", "args": ["mcp"] }
  }
}
```

Crush's HTTP clients use Go's default transport: `HTTPS_PROXY` and, on Linux, `SSL_CERT_FILE` apply,
so without the preset its requests to the providers' hosts still go through the forward proxy. The
`*_API_ENDPOINT` variables come from Crush's provider catalog, not its documented settings.

### Kilo Code (`kilo`)

| Addition | Why |
| --- | --- |
| `KILO_CONFIG_CONTENT` | Kilo's inline configuration, which it merges over its global files (`~/.config/kilo/kilo.json` and the others), `KILO_CONFIG` and project files. The same settings as the [OpenCode preset](#opencode-opencode): the `anthropic`, `openai` and `google` providers at scrim's routes with the session header by `{env:SCRIM_SESSION_TOKEN}` reference, `enabled_providers` narrowed to those (your own list narrowed, never widened), each `openai-compatible` route as a provider, and `scrim mcp`. |
| `KILO_NO_DAEMON=1` | `kilo` and `kilo run` attach to a running Kilo daemon (`kilo daemon`) by default, which would serve the session with its own environment and configuration. With this variable Kilo starts its own server for the session. Do not pass `--attach`. |

Kilo is a fork of OpenCode and reads `KILO_CONFIG_CONTENT`, not `OPENCODE_CONFIG_CONTENT`. Its
default provider, the Kilo Gateway (`kilo`), is not served: `enabled_providers` leaves it out, a
list of yours that holds only it is refused, and so is `-m kilo/<model>`. A configuration your
organisation pushes from the Kilo console, or managed (MDM) configuration, ranks above
`KILO_CONFIG_CONTENT`; `scrim run` cannot see either.

### Aider (`aider`)

| Addition | Why |
| --- | --- |
| `--set-env ANTHROPIC_BASE_URL=...`, `ANTHROPIC_API_BASE`, `OPENAI_BASE_URL`, `OPENAI_API_BASE` after `aider` | Aider loads `.env` files (`~/.aider/oauth-keys.env`, then `.env` in your home, the git root and the working directory, and `--env-file`) over its environment, so a project's `.env` could move the base URLs. `--set-env` is applied after them. URLs only; the session token is never on the command line. |

Aider calls providers through LiteLLM, which reads `ANTHROPIC_API_BASE` and `ANTHROPIC_BASE_URL`
(appending `/v1/messages`) and `OPENAI_BASE_URL` and `OPENAI_API_BASE`, so its Anthropic and OpenAI
requests go to scrim's LLM proxy. Gemini models are not given a base URL: the LiteLLM version Aider
0.86 pins appends only `:generateContent` to `GEMINI_API_BASE`, so they call
`generativelanguage.googleapis.com` through the forward proxy, which hands them to the LLM proxy
(Aider's HTTP client honours `HTTPS_PROXY` and `SSL_CERT_FILE`). Aider takes extra headers only from
a model settings file, so its base-URL requests are not identified; its tool traffic and its Gemini
requests through the forward proxy carry the session. `--openai-api-base` sets `OPENAI_API_BASE`
after `--set-env`; LiteLLM still sends OpenAI requests to `OPENAI_BASE_URL` first, and `scrim run`
warns. Aider has no MCP client, so no `scrim mcp` is registered.

### Zed (`zed`)

`scrim run` cannot route Zed, and says so before it starts. Zed reads its model URLs only from its
settings (`language_models.<provider>.api_url`), never from the environment, and `zed` hands the
window to a Zed already running, which keeps its own environment. A session-scoped settings file
would need a Zed of its own (`--user-data-dir`), without your extensions, history and sign-ins.
Point Zed at scrim in your settings instead; this changes every Zed window, which is the point of a
redaction proxy:

```json
{
  "language_models": {
    "anthropic": { "api_url": "http://127.0.0.1:9790/anthropic" },
    "openai": { "api_url": "http://127.0.0.1:9790/openai/v1" },
    "google": { "api_url": "http://127.0.0.1:9790/gemini" }
  },
  "context_servers": {
    "scrim": { "command": "scrim", "args": ["mcp"] }
  }
}
```

Zed's settings expand no variables, so its model requests reach scrim as an unknown caller and are
redacted with the global set. Zed sends the Gemini key as a `key=` query parameter, which scrim
forwards untouched like the header. `scrim mcp` started by Zed outside `scrim run` acts as your own
user ([identity.md](identity.md)). External agents Zed starts over ACP (`agent_servers`) inherit
Zed's environment plus their `env` settings, so a custom agent whose `command` is `scrim` with
`args` `["run", "--", "<adapter>"]` runs that agent under `scrim run`.

### Other agents (`generic`)

Any other command gets the common environment only. Agents built on the Anthropic or OpenAI SDKs
pick up the base URLs; anything that honours the proxy variables sends its tool traffic through
scrim. Proxy traffic carries the session; requests to the base URL are identified only when
the agent sends `x-scrim-session: $SCRIM_SESSION_TOKEN` with them (most SDKs take default
headers, for example `default_headers` in the Anthropic and OpenAI Python SDKs). Without it they
reach scrim as an unknown caller. [frameworks.md](frameworks.md) has the variables and the header for
LangChain, the Vercel AI SDK, the OpenAI Agents SDK, PydanticAI, CrewAI, Mastra and LiteLLM.

Some agents send their model requests from a shared background process rather than the command you
start. Cline's CLI (npm `cline` 3.x) connects to a hub on `127.0.0.1:25463`, found through a file
under `~/.cline/data/locks/hub`, when one is running, and the hub uses its own environment. With the
scrim network the session reaches that port only after an `egress.raw` approval of
`connection://localhost:25463`: deny it, and never answer it with "Always". With an open network,
point the hub lookup into the session so Cline runs in process:
`CLINE_HUB_DISCOVERY_PATH="$(mktemp -u)" scrim run -- cline`, or run it with `--data-dir` (its
sandbox mode, which never uses the hub) or `CLINE_SESSION_BACKEND_MODE=local` (honoured by
`cline "<task>"`, not by the interactive interface).

## Brokered MCP servers

An MCP server that needs a secret, a display or its own network cannot run inside the session: the
view hides the files its secret comes from, the forward proxy sits in its TLS, and the `scrim` and
`proxy-only` networks remove the display. Declare it under `mcp.servers` instead and scrim starts it outside the session
for each session that uses it ([agent-tools.md](agent-tools.md#brokered-mcp-servers)).

Before the agent starts, `scrim run` asks the daemon for the configured servers, passes it its own
`DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY` and `XDG_RUNTIME_DIR` for servers with `display: true`
(once; the agent cannot change them), and registers `scrim mcp bridge <name>` for each server in the
preset's MCP configuration next to `scrim mcp`. It prints one line per server, says when it replaces
a server of the same name in the project's `.mcp.json`, and leaves out a server that cannot start
(`network: scrim` without a forward proxy, `as: exec-user` without `exec.user`), saying why. When a
server runs as your own user and the session shares its user namespace (the home mirror, or
`run.fs-view: off`), it warns that the session can read the server's environment.

The server stops when the agent closes the bridge, and with the session.

## Declared placeholders

Each declared catalog placeholder that resolves for the session (see [catalog.md](catalog.md)) is
exported as a variable of the same name holding the placeholder itself:

```sh test env
SCRIM_GITHUB_TOKEN=SCRIM_GITHUB_TOKEN
```

So `curl -H "Authorization: Bearer $SCRIM_GITHUB_TOKEN" https://api.github.com/user` inside the
session sends the placeholder, and the tool proxy swaps in the real token on the way to
`api.github.com` only. The agent and the model never see the value.

The catalog is resolved for the session's agent, `catalog.profile` and `catalog.environment`.
Placeholders whose name is one of scrim's own settings or variables (`SCRIM_LOG_LEVEL`,
`SCRIM_API_SOCKET`, `SCRIM_STORES_...`) are not exported, with a warning. Turn the export off with
`run.placeholder-env: false`.

## Tool profiles

CLIs such as `gh`, `git`, `kubectl`, `aws` and `terraform` get their configuration generated with
placeholders under `<session-dir>/profiles` and are pointed at it with their own override variables
(`GH_TOKEN`, `KUBECONFIG`, `AWS_SHARED_CREDENTIALS_FILE`, ...). Inherited variables that could hold a
real credential (`GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, ...) are removed. Which profiles apply is
`run.profiles` (`auto`: every profile a catalog entry names in its tools list). See
[cli-tools.md](cli-tools.md).

## Secrets in project files

Before the agent starts, `scrim run` walks the working directory (four levels deep, skipping `.git`,
`node_modules`, `vendor`, `.terraform`, build output and virtualenvs) for the files secrets are
usually written into: `.env` and `.env.*` (not `.env.example`, `.sample`, `.template`), `*.env`,
`*.tfvars` and `*.tfvars.json`, `application*.properties|yml`, `appsettings*.json`, compose files,
`secrets.*`, `credentials.*`, `.npmrc`, `.pypirc`, `.netrc`, direnv's `.envrc` and YAML, JSON, TOML or
INI files under a `config/` or `conf/` directory, plus the files `run.project-files` names. A project
file that is a symbolic link is read when it leads to a file inside the working directory (its values
are named after the link); one leading outside it is not read, and the view hides what it leads to.
In them it takes the value of every key whose name says it holds a secret (`TOKEN`, `KEY`, `SECRET`,
`PASSWORD`, `DSN`, `AUTH`, ...) and the password of every URL with credentials, skipping empty values, references
(`{{scrim:...}}`, `SCRIM_*`, `${...}`, `$VAR`), placeholders, booleans, one repeated character, paths
and sample words. sops ciphertext is not a secret either: a value of the exact form
`ENC[<cipher>,data:...,iv:...,tag:...,type:...]` is skipped, as is the metadata sops writes (the
`sops:` block of YAML and JSON, the `[sops]` section of INI, `sops_*` keys in dotenv), so a fully
sops-encrypted file gives no findings and is not overlaid. A value that only starts with `ENC[` is
still a secret. Length does not matter: a short or default value (`postgres`, `root`, a PIN) under
a secret key is registered and redacted like any other, and the overlay shows its placeholder. Only
template text (`placeholder`, `your-token`, ...) counts as a sample word; `changeme`, `password` and
`secret` are values like any other. Nothing has to
be moved into a store or changed for this to work.

`run.project-files` adds files: project-relative patterns in which `**` matches any number of
directories. An entry starting with `all-keys:` makes every value in matching files secret, whatever
its key is called, so `STRIPE=...` in a `.envrc` is replaced too. Under `all-keys:` the scan still
skips empty values, references, placeholders, comments, booleans (`true`, `false`, `yes`, `no`,
`on`, `off`, `null`) and punctuation; numbers count as values, since a PIN or an account number can be
the secret. The list is strings in the config file and, as `SCRIM_RUN_PROJECT_FILES`, a JSON array or
a comma-separated list:

```yaml
run:
  project-files:
    - "config/*.secrets"
    - "all-keys:**/.envrc"
```

Files named `.env`, `.env.*`, `*.env` and `.envrc` are read as dotenv files: quoted values that span
lines (a PEM key), `export`, spaces around `=`, `KEY: value`, CRLF line endings, a byte order mark,
`#` comments after a value and duplicate keys (every occurrence is replaced). Other files are read
line by line. A file the scan cannot read with confidence is hidden from the session (mode 0000),
never shown as a copy that could still hold part of a value: in a dotenv file, a line that is not
`KEY=VALUE` or a comment, a quote that never closes, or a quoted value over several lines that the
parsers read differently (text after its closing quote, `\'` inside single quotes); in any file, a
secret key whose value is a YAML block (`password: |`) or an unclosed quote. On one line, such a
value (`PASSWORD="ab"cd`) is replaced whole, to the end of the line. `scrim run` names each such file before
the agent starts.

A direnv `.envrc` is shell: its `export KEY=VALUE` and `KEY=VALUE` lines are read as above, and any
other line is a command (`use nix`, `PATH_add bin`, `source_env`), in which every `NAME=VALUE` word
(`DEPLOY_TOKEN=x make deploy`) is read too. Only a quote that does not close on its line makes an
`.envrc` unparsed. The session reads the real `.envrc`, so direnv and git keep working.

A file git tracks unchanged against `HEAD` in the working directory's repository (or one of its
worktrees) is never hidden or overlaid, even when a hide pattern matches it or the scan cannot parse
it: the repository, which the session reads, holds the same content, and hiding or replacing the
file breaks git (`status` shows it changed, `add -A` stages what the session sees, `stash` and
`checkout` cannot write it). `scrim run` lists such files; the values the scan reads in them are
redacted, others are not, as they are not in `git show` either.

The values are sent to scrim over the local agent API (`PUT /v1/sessions/self/values`, the body is
the values, their names and the hosts `scrim run` inferred for them; the daemon takes it only from
the `scrim run` process that started the session, never from the agent or anything it starts, which
hold the same session token) and added to the redaction set
as `project://<file>#<key>`, with format-preserving placeholders where the value has a shape (its
known prefix, length and alphabet, as `placeholder_format: shape` gives a catalog credential). The
call returns only after the data plane applied them, so the agent's first request is already
redacted, and it answers with each value's placeholder and the hosts it is injected toward. The
values leave the redaction set when the session ends.

Spec: `specs/credential-injection` ("Secrets in project files", "Project values in force before the
first request", "Project file overlay", "Project values are injected toward their bound hosts",
"Covered paths replaced outside the session"). Code:
`internal/projectscan`, `internal/run/project.go`, `internal/run/overlay.go`,
`internal/daemon/projectbind.go`.

### Real values and egress

By default programs in the session read the real project files and environment: `psql` logs in
with the password from `.env`, a test suite signs with the real JWT secret, and nothing needs
configuring. The model still never sees the values: every provider request is redacted, whatever a
value's length. What scrim adds is a check on where the values go.

The tool proxy scans every request a program sends through it (`HTTPS_PROXY`) for the values the
session registered: in the path, the query, every header, `Authorization: Basic` credentials and
the decoded body, raw or in any encoding the redaction guard reads (JSON and URL escaping, base64,
hex, the configured transforms). Values shorter than 8 bytes, and words of letters only shorter than
12 bytes (`postgres`, `changeme`), are redacted but not watched: they appear in ordinary traffic.

- Toward a host the value is bound to ([Injection toward bound hosts](#injection-toward-bound-hosts))
  the request goes through as sent.
- Toward any other host it is decided as the operation `egress` ([policy.md](policy.md)): an allow
  or deny rule decides it, and with no rule scrim asks, whatever `policy.default` says.
  Every configured notifier gets the approval; on a desktop it shows as a notification
  ([approvals.md](approvals.md#egress-approvals)). Answer it there or from another terminal with
  `scrim approvals list`, then `scrim approve <id>`, `scrim approve --always <id>` or
  `scrim deny <id>`.

`scrim run` writes nothing into the agent's terminal between the agent's start and its exit: a line
printed under a full-screen agent such as Claude Code lands on top of its interface and garbles its
input. Its own notices, warnings and log lines written meanwhile are held and printed once the agent
has exited. When the daemon has no desktop notifier (none on its session bus, `notify.desktop.enabled:
off`, a system service, an ssh session), `scrim run` says so before the agent starts and lists the
approvals that were asked after it exits:

```text
scrim run: approvals: no desktop notifications, and nothing is printed here while the agent runs; answer them from another terminal with scrim approvals list, then scrim approve <id> or scrim deny <id>
...
scrim run: 1 approval was asked while the agent ran:
scrim run:   6f1c...: a request to paste.example carries the value of project://app/.env#DB_PASSWORD (rule default)
```

A value the agent asked you for with `secret_ask_human` works the same way: the one-time entry
link goes to the desktop notification (click it to open the entry page), ntfy and the daemon's
log, never into the agent's terminal, and once the agent exits `scrim run` lists every link of the
session still open ([agent-tools.md](agent-tools.md#secret_ask_human)):

```text
scrim run: 1 value the agent asked you for is still waiting:
scrim run:   bao://kv/agents/hcloud (Hetzner Cloud API token): enter it at http://127.0.0.1:41721/entry/... (one-time link, expires 3:04PM)
```

"Allow once" releases the held request. "Always" also allows that value toward that host from now
on, for every session of the same agent identity, without editing configuration: it is a grant on
the value's fingerprint (an HMAC with the placeholder key, never the value) that does not expire;
`scrim grants list` shows it with the expiry `never` and `scrim grants revoke` ends it. The same
holds for a connection scrim cannot read (`connection://<host>:<port>`). A refused or unanswered
request gets `403 egress_denied` and nothing is sent. A request body too large to hold for a decision (over
32 MiB) that carries such a value is cut off instead.

Under the [scrim network](#the-scrim-network) (the default on Linux) this covers every connection
the session makes, including programs that ignore `HTTPS_PROXY`; a connection scrim cannot read is
decided by address. Under `run.network: open` only what goes through the forward proxy is checked;
see [limitations.md](limitations.md#real-values-in-the-session).

Spec: `specs/credential-injection` ("Real values in the session", "Session values are watched on
egress"), `specs/policy-approvals` ("Egress decisions", "Allow once, always or deny", "Session
approvals while the agent owns the terminal").
Code: `dataplane/crates/scrim-toolproxy/src/egress.rs`, `dataplane/crates/scrim-dataplane/src/egress.rs`,
`internal/gate/gate.go`, `internal/run/prompt.go`, `internal/run/hold.go`.

### The overlay

The stricter mode. With `run.project-overlay: true` and the [namespace view](#namespace-view-linux),
the agent never sees the real file. Each file in which the scan found a value is replaced, for the
agent's process tree only, by a copy in the session directory: the same bytes, except that every
value found is replaced by its placeholder. Comments, quotes, `export`, keys, other lines and line
endings stay as they are, and in a URL only the password changes:

```text
# real .env                                       # what the agent reads
export OPENAI_API_KEY=<the real key>              export OPENAI_API_KEY=<its placeholder>
DATABASE_URL=postgres://app:<real password>@db/a  DATABASE_URL=postgres://app:<placeholder>@db/a
PORT=8080                                         PORT=8080
```

The placeholder of an `sk-proj-` key starts with `sk-proj-` and has the key's length.

The placeholder is the catalog's declared placeholder when a catalog entry binds the value (for
example `SCRIM_STRIPE_KEY`), otherwise a format-preserving one: the value's known prefix, length and
alphabet, so a program that checks a key's shape still accepts it. A value too short or too unusual
for that (under 16 characters, or with spaces or quotes) gets the bracket placeholder
`⟦scrim:<slug>:<code>⟧`, percent-encoded inside a URL so the URL still parses. Files the scan read
and found no value in are left as they are.

The copies are mounted read-only. An agent that edits an overlaid file gets "Read-only file system"
instead of overwriting it, so nothing the agent writes is lost silently and the real file never
receives placeholders. Edit such a file outside the session. A file without values is not overlaid
and stays writable, so moving its values into a store with `scrim project move` (optional) also
makes it writable in the session.

While the agent runs:

- `scrim run` rescans every `run.scan-interval` (default 10s), and at once when a project file
  appears in the project directory or a directory that holds one. Changed values are registered
  again, and every copy whose file changed is rewritten in place, so the agent reads the new
  content with new placeholders.
- A file that holds values for the first time, whether you or the agent wrote it, is overlaid from
  then on, and `scrim run` prints `<file> now holds secret values: the session sees it with
  placeholders, read-only`. Until the rescan covers it (at most `run.scan-interval`, usually under
  a second for a new file), a new file is readable as written.
- An editor that saves by writing a new file and renaming it over the old one, or a delete and
  create, removes the session's mount from that path (the kernel detaches mounts on a file
  unlinked in another mount namespace). `scrim run` checks every covered path twice a second, and a
  keeper process that stays in the session's namespaces mounts the copy again. Between the rename
  and that check the new file is readable, and the editor's temporary file is never covered. If the
  keeper is gone (the agent can kill it, as any process of its user) and a covered path changes,
  `scrim run` stops the agent instead of leaving the file readable.
- A covered path that no longer exists when the view is mounted, or when the keeper covers it
  again (a build or temporary directory another program removed), has nothing left to hide: it is
  skipped and logged at debug level, and the session starts or keeps running. Any other failure to
  mount the view still refuses the start.

Without the namespace view (macOS, Windows, Linux hosts without unprivileged user namespaces,
`run.fs-view: home` or `off`) the overlay cannot be mounted: the real files stay readable, their
values are only redacted from model traffic, and `scrim run` says so before the agent starts.

### Injection toward bound hosts

A program the agent starts (`npm run dev`, a test suite, `curl`) reads the copy and sends the
placeholder. scrim's forward proxy replaces it with the real value on requests to the hosts the
value is bound to, as for any [catalog](catalog.md) credential, and refuses the request toward every
other host. A value's hosts come from, in this order:

1. a catalog entry whose `ref` names the value's place, `project://<file>#<key>` (for example
   `project://.env#STRIPE_SECRET_KEY`), or `project://<file>` for every key of the file; its hosts,
   `inject` locations and declared placeholder apply;
2. a catalog entry bound to hosts whose current store value is the same value: the project value is
   that credential;
3. the hosts `scrim run` infers from the project, as [`scrim catalog suggest`](catalog.md) does: the
   host of the URL a password is part of, the host of a URL setting with the same prefix in the
   same file (`ACME_API_KEY` goes with `ACME_API_URL=https://api.acme.test`), or the API host of a
   known provider named in the key (`OPENAI_API_KEY` goes to `api.openai.com`, `GITHUB_TOKEN` to
   `api.github.com`);
4. none: the value is injected nowhere, and a request carrying its placeholder is refused
   (`credential_unavailable` or `unbound_destination`).

An inferred binding injects anywhere in a request to its hosts (headers, Basic authentication,
query string, body), as a catalog entry without `inject` does. Add a catalog entry for a value that
goes to another host.

Before the agent starts, `scrim run` prints each overlaid file and key with its hosts, never a
value:

```text
scrim run: .env: shown with placeholders, read-only
scrim run:   OPENAI_API_KEY (line 2): injected toward api.openai.com (from the provider name (.env))
scrim run:   DATABASE_URL.password (line 3): injected toward db (from the URL it is part of)
scrim run:   SESSION_SECRET (line 5): unbound, injected nowhere
```

What injection cannot do, and you should know before relying on the overlay:

- **Values a program uses itself.** A JWT signing secret, an encryption key, a webhook signing
  secret or a database password is used inside the program or over a protocol scrim's HTTPS proxy
  does not carry (a Postgres or Redis connection). The program gets the placeholder and signs,
  encrypts or logs in with it, which fails or produces something the real service rejects. Run
  such programs outside the session, give the agent a development value that is not secret, or use
  [`scrim exec`](cli-tools.md) or a [database proxy](databases.md) where they fit.
- **Hosts scrim does not intercept**, or plain `http://` (injection over HTTP is opt-in per catalog
  entry).
- **Values the scan does not find**: a secret under a key whose name does not say so, in a file
  not listed with `all-keys:`. It stays in the copy as written.
- **Short values on an older data plane**: a data plane that does not redact values shorter than 4
  characters reports them, and `scrim run` warns that they are NOT redacted, naming file, line and
  key. The overlay shows such a value as asterisks instead of a placeholder.

`scrim project scan` lists what the scan finds (file, line, key; never the value) and `scrim doctor`
counts it as a pass, since `scrim run` redacts every value. Moving values into a store is optional:
`scrim project move` writes each value into a store through the agent API (policy and audit apply)
and replaces it in the file with a `{{scrim:<ref>}}` reference, asking before each one. Nothing is
written or rewritten without a yes (`--yes` answers yes to all). Add a catalog entry for the
reference so its placeholder is injected where the file's value was sent.

If the values cannot be registered, or a copy cannot be written, `scrim run` refuses to start the
agent (exit 125); `run.scan-project=false` skips the scan. A working directory that is the home
directory or `/` is not scanned.
`run.project-overlay` is read when `scrim run` starts; changing it applies to the next session.

### Placeholders in tool calls

Every value the scan registers is redacted, whatever its strength, so a development password such
as `POSTGRES_PASSWORD=postgres` changes ordinary text the model sees: a folder `eltpostgres`
reaches it as `elt⟦scrim:...⟧`. With `run.restore-project-values` on (the
default), scrim restores the placeholders of the session's own project values in the responses to
that session's requests, so a path, a folder name or a command the model writes back keeps working:
the agent receives `eltpostgres` in its Read, Edit or shell call.

They are restored as [display values](catalog.md) are, by the tool policy: read and search tools
get them, shell tools where the escaping analysis keeps them data (`ls`, `cat`, `grep`; not `sh -c`
of an unknown command, not a redirection target), edit tools in paths and where the call shows the
value is already in the file, write, network and unknown tools never; assistant text under
`restore.display-mode: values`; nothing under break-glass, and a deny or ask rule on
`op == "restore"` keeps the placeholder (`secret.class` is still `credential`, `secret.store` is
`scrim-project`). Format-preserving placeholders, which values of 16 characters or more get, are
not found in responses and stay as they are.

Only these values are restored, and only for the session that registered them:

- values read from the session's project files; not the [environment's](#secrets-in-the-environment)
  `project://$env#...` values;
- values no catalog entry binds, by its reference or by holding the same value: those are that
  credential, which is never restored;
- values no other source of scrim holds (a store, a session token), so a store credential's
  placeholder never resolves through a project value;
- in responses to requests that carry the session's token (`scrim run` sets it up); a bare session
  id, another session's token or another caller keeps the placeholder, even for the same
  `project://.env#KEY` of another checkout.

The value is still redacted from every request to the provider, including the output of the
command it was restored into, and still injected only toward its bound hosts.

What this gives up: the [overlay](#the-overlay) keeps the real value away from the agent's
processes, and restoring it into tool calls lets them have it back. Anything that can steer the
model, the agent itself or a prompt injection in a file it reads, can ask for
`echo <placeholder> > /tmp/x` and read the value from the file. The value is one written into the
session's own working tree (without the namespace view the session reads that file anyway), it
still never reaches the provider, and no other session or store value is exposed. If a project file
holds a value the agent must not have, turn the setting off (`run.restore-project-values: false`,
read by the scrim that serves the session) or move the value into a store with `scrim project
move`. Spec: `specs/redaction` ("Project values are restored for their own session", "Project
value restore scope").

### A workstation, start to finish

One config file, `~/.config/scrim/config.yaml`:

```yaml
apiVersion: scrim.dev/v1
kind: Config
stores:
  local:
    kind: file
    root: ~/.local/share/scrim/secrets
catalog:
  entries:
    stripe:
      ref: project://.env#STRIPE_SECRET_KEY
      hosts: [api.stripe.com]
run:
  project-overlay: true   # the stricter mode: the session sees placeholders in .env
```

Then:

<!-- docs-test: skip: installs a user service and starts Claude Code -->
```sh
scrim install --user
cd ~/code/shop
scrim run claude
```

Before Claude Code starts, `scrim run` prints what it covers:

```text
scrim run: .env: shown with placeholders, read-only
scrim run:   STRIPE_SECRET_KEY (line 1): injected toward api.stripe.com (from catalog entry stripe)
scrim run:   OPENAI_API_KEY (line 2): injected toward api.openai.com (from the provider name (.env))
scrim run: protections: 1 project file shown with placeholders, read-only
scrim run: protections: no inherited variable holds a secret-looking value
scrim run: protections: namespace view, 14 paths hidden, 2 ssh keys shown as their public half
scrim run: protections: network scrim: every connection goes through scrim; systemd --user, D-Bus and other outside services' sockets are masked; podman runs in the session with its own store
```

In the session, `cat .env` shows placeholders, `npm test` reaches Stripe's API with the real key
through scrim, and `cat ~/code/other-shop/.env` fails with "Permission denied": the default
`run.fs-view-hide` hides the `.env` files of every project under your home directory. On macOS, or
on a Linux host without unprivileged user namespaces, the protections lines say what is not active.

## Secrets in the environment

A shell often exports tokens the agent has no business reading: `GITHUB_TOKEN`, `HCLOUD_TOKEN`, a
CI token, whatever a shell rc sources from a secrets file. `scrim run` treats them as it treats
project values. Before the agent starts it takes every inherited variable whose name says it holds a
secret, by the same rule as a key in a project file (`TOKEN`, `KEY`, `SECRET`, `PASSWORD`, `DSN`,
`AUTH`, ...; not `..._FILE`, `..._URL`, `..._PATH`), with a value the scan would register (not empty,
a reference, a boolean, a path, a sample word or sops ciphertext) and at least 8 characters long. It
registers each value with the session's project values, as `project://$env#<NAME>`: redacted from
provider traffic and watched on egress like a project value
([Real values and egress](#real-values-and-egress)). The variable keeps its value. With
`run.environment-placeholders: true` (the stricter mode) the agent gets the placeholder scrim
returns for it instead (the catalog's declared placeholder, else the format-preserving one, else the
bracket form), injected toward its hosts as below.

The hosts a value is injected toward follow the order in
[Injection toward bound hosts](#injection-toward-bound-hosts): a catalog entry for
`project://$env#<NAME>`, a catalog credential with the same value, or the API host of a known
provider named in the variable (`GITHUB_TOKEN` and `GH_TOKEN` go to `api.github.com`). `gh` or `curl`
in the session then sends the placeholder and scrim's forward proxy puts the real token in toward
GitHub. A variable with none is only redacted: its placeholder is refused everywhere.

Left as they are:

- variables `scrim run` sets or removes itself (the [environment contract](#environment-contract),
  tool profiles, declared placeholders, the variables `proxy.credentials.<kind>` is read from);
- `SCRIM_*`;
- the provider key variables an agent sends its own key in (`ANTHROPIC_API_KEY`,
  `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_AUTH_TOKEN`, `OPENAI_API_KEY`, `CODEX_API_KEY`,
  `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `GOOGLE_GENERATIVE_AI_API_KEY`), so the agent keeps working
  with its own key; [Provider keys by reference](#provider-keys-by-reference) moves those into
  scrim;
- values shorter than 8 characters, and every variable whose name does not look secret.

The values are read again from `scrim run`'s environment for every registration (a project rescan
replaces the whole set, so they are sent with it) and wiped once sent. By default `scrim run`
counts them in its protections lines (`protections: 2 secret-looking environment variables keep
their real values: redacted from the model, watched on egress`). With placeholders on, it lists
each variable with its hosts before the agent starts, never a value:

```text
scrim run: environment variables shown with placeholders:
scrim run:   GITHUB_TOKEN: injected toward api.github.com (from the provider name (environment))
scrim run:   HCLOUD_TOKEN: unbound, redacted and injected nowhere
scrim run: protections: 2 environment variables hold placeholders
```

With placeholders on, `--print-env` shows them as `GITHUB_TOKEN=<placeholder>` and registers
nothing, and a program in the session that uses such a value itself (a database password over the
database's protocol, a signing key) gets the placeholder and fails, as with project values. If the
values cannot be registered, `scrim run` refuses to start the agent (exit 125); unset the variables
or set `run.scan-project=false` to skip them.

Spec: `specs/credential-injection` ("Secrets in the environment"). Code:
`internal/run/environment.go`.

## Filesystem view

Profiles point tools at their generated files through override variables. Some tools have none
(doctl's `config.yaml`), and some find the home directory through the password database instead of
`HOME`. For those, `scrim run` gives the agent a view of the home directory in which the credential
paths show the generated placeholder file or are hidden. Which paths: every `paths` entry of the
applied tool profiles (`~/.aws/credentials`, `~/.kube/config`, `~/.docker/config.json`, `~/.netrc`,
`~/.config/gh/hosts.yml`, ...; see [cli-tools.md](cli-tools.md)) and the patterns in
`run.fs-view-hide`. Only paths that exist are covered, and a session with none starts without any of
this. The view also hides [scrim's own files](#scrims-own-files) and shows the
[project files](#the-overlay) of the working directory with placeholders.

`run.fs-view-hide` holds home-relative paths and glob patterns, a leading `!` taking matches out
again. Its default hides ssh private keys (`.ssh/id_*`, not `.ssh/id_*.pub`) and the `.env` files of
every project under your home directory, the names the project scan reads, not their examples:

```yaml
run:
  fs-view-hide:
    - .ssh/id_*
    - "!.ssh/id_*.pub"
    - "**/.env"
    - "**/.env.*"
    - "**/*.env"
    - "!**/*.example"
    - "!**/*.sample"
    - "!**/*.template"
    - "!**/*.dist"
    - "!**/*.defaults"
    - "!**/*.tmpl"
    - "!**/*.tpl"
```

A `**` segment matches any number of directories. Such a pattern matches regular files only (a
Python virtual environment named `.env` is not hidden) and is matched against one walk of the home
directory when the session starts. A symbolic link that matches is hidden by the file it leads to;
directory links are not followed. The working directory's git repository and its worktrees are
walked first, with bounds of their own, skipping only `.git`, `node_modules`, compiler caches
(`target`, `.gradle`, `.terraform`) and virtualenvs, so their build output, vendored trees and
`.worktrees` are covered whatever the size of the rest of home. The rest of home skips the
directories the project scan skips (`.git`, `node_modules`, `vendor`, build output, virtualenvs,
`.cache`; not `.worktrees`, whose git worktrees are projects) and
tool, browser and package trees under home (`~/.local/share/containers`, `~/.npm`, `~/.rustup`,
`~/.asdf`, `~/go/pkg`, `~/.mozilla`, `~/.config/Code`, ...; the list is `walkSkipHome` in
`internal/fsview/walk.go`), and stops at 8 directory levels, 200,000 entries, 2,000 matching files
or 3 seconds. It goes one directory level at a time, so a bound cuts off the deepest levels first
and projects a few levels below home are covered before deep trees. When it stops early, `scrim run`
says so and how many levels it walked completely: files beyond the bound are not hidden. Project
files the scan read in the working directory are not hidden by these patterns: a file with values is
overlaid, one without stays readable. Setting `run.fs-view-hide` replaces the whole list, so keep
the default entries you want.

The working directory and every directory above it, up to `/`, are checked directly before the walk,
whatever its bounds: every dotenv file in them (`.env`, `.env.*`, `*.env`, `.envrc`, not their
examples) and every file matching a pattern is hidden. A `.env` in a parent directory, which many
tools read, is never readable because the walk stopped early.

Patterns may also be absolute, `/srv/app/.env` or `/opt/**/.env`. A `**` pattern is walked from the
directories before its first wildcard, with the same bounds as the home walk, and needs at least one
such directory: `/**/.env` and `/*/**/.env` are refused, since they would walk the whole filesystem.
A negation applies to absolute matches when it is absolute itself or starts with `**/`. Like the other
entries, absolute patterns are read when `scrim run` starts.

The namespace view hides a file at any path. The home mirror only changes what `HOME` leads to: it
covers the files under `$HOME` (for tools that go through `HOME`), and `scrim run` lists the ones
outside it (a `.env` above the home directory, an absolute pattern under `/srv`) as not covered.

What replaces a hidden ssh key: scrim's ssh-agent. Each private key the view hides under `~/.ssh` is
served to the session through `SSH_AUTH_SOCK`, signed by `scrim run` outside the view after a policy
decision, so `ssh`, `git push` over SSH and `git commit -S` with `gpg.format ssh` keep working. In
the session the key file shows only its public half, one read-only line written from the parsed
public key, so `cat ~/.ssh/id_ed25519` prints `ssh-ed25519 AAAA... ~/.ssh/id_ed25519`, and ssh
picks the agent key from it with `-i`, `IdentityFile` or `IdentitiesOnly yes`, with or without a
`.pub` next to it. A hidden file scrim's agent cannot serve (not a key it parses, or a legacy
encrypted PEM key without a `.pub`) stays hidden. An encrypted key is served only when your own
ssh-agent holds it ([ssh-agent.md](ssh-agent.md#your-own-keys)).

Spec: `specs/credential-injection` ("Session filesystem view for fixed paths", "Filesystem view
integrity", "Filesystem view selection", "Filesystem view fallback without namespaces", "Session home
mirror", "Session filesystem view hides scrim's own files", "Seatbelt view on macOS"). Code:
`internal/fsview`.

| `run.fs-view` | What the agent gets |
| --- | --- |
| `auto` (default) | The namespace view where the host allows unprivileged user namespaces, the Seatbelt view on macOS, the home mirror elsewhere. |
| `namespace` | The namespace view, or no agent: `scrim run` exits 125 on a host without user namespaces. |
| `seatbelt` | The Seatbelt view, or no agent: `scrim run` exits 125 where `sandbox-exec` does not work (not macOS, or inside another Seatbelt sandbox). |
| `home` | The home mirror. |
| `off` | The home directory as it is. |

What each view protects:

| | [Namespace view](#namespace-view-linux) (Linux) | [Seatbelt view](#seatbelt-view-macos) (macOS) | [Home mirror](#home-mirror-fallback) |
| --- | --- | --- | --- |
| Covered path read through `$HOME` | placeholder version or hidden | hidden | placeholder version or hidden |
| Covered path read by its absolute path or the password-database home | placeholder version or hidden | hidden | the real file |
| A path a tool profile replaces | its generated file is shown | hidden; the tool reads the profile's variable | its generated file is shown through `HOME` |
| [scrim's own files](#scrims-own-files) | hidden wherever they are | hidden wherever they are | under `$HOME` only; one outside refuses the start |
| scrim's admin socket and daemon info file | not hidden | hidden; the socket cannot be connected to | not hidden |
| A file a pattern matches that appears after the start | not covered | hidden | not covered |
| Who is covered | the agent and everything it starts | the agent and everything it starts | programs that find the home directory through `HOME` |

Windows has no filesystem view: `auto` gives `off` and says so, and `namespace` or `home` refuses to
start the agent (Windows tools find the profile directory through `USERPROFILE`, not `HOME`).
Credential files in your profile stay readable from the session.

### Namespace view (Linux)

`scrim run` starts its own executable again as a small helper in a new user and mount namespace that
maps only your uid and gid, so the agent keeps your identity and file ownership. The helper makes the
mount tree private (nothing propagates to the host), then for each covered path that exists, in
`$HOME` and in the password-database home:

- bind-mounts the profile's generated file from the session directory over it,
- bind-mounts the copy of a [project file](#the-overlay) over it, read-only,
- bind-mounts the public half of a hidden ssh key that scrim's agent serves over it, read-only, or
- bind-mounts an empty file or directory with mode 0000, read-only, over it, so `cat` fails with
  "Permission denied".

It also bind-mounts a read-only copy, owned by you, over `/etc/ssh/ssh_config` and each file in
`/etc/ssh/ssh_config.d`. The session's user namespace maps only your own user ID, so a root-owned
file shows as owned by `nobody` inside it, and OpenSSH 10 refuses an included configuration file
owned by anyone but root or you (`Bad owner or permissions on /etc/ssh/ssh_config.d/...`). The copies
hold what the files held when the session started.

Before it executes the agent, the helper starts the keeper: a process that stays in the session's
namespaces, detached from the agent, and mounts a covered path's cover again when `scrim run` sees
the path replaced outside the session (see [The overlay](#the-overlay)). This applies to every
covered path, not only project files: `aws configure` rewriting `~/.aws/credentials` outside the
session no longer exposes the new file.

It then drops every capability, sets `no_new_privs` and executes the agent in place (same process ID,
so the session stays bound to it). The agent cannot unmount the view, and the kernel locks the mounts
together against a user namespace the agent creates itself. Nothing on disk changes; the mounts go
away with the agent's process tree, and the real files are untouched.

If a mount fails, or the helper does not run, the agent is not started (exit 125): it never starts
with half a view.

On Ubuntu 23.10 and later (`kernel.apparmor_restrict_unprivileged_userns=1`) the namespace needs an
AppArmor profile for the scrim binary, which `sudo "$(command -v scrim)" install --apparmor` writes
([install.md](install.md#ubuntu-apparmor-and-the-namespace-view)). Without it `scrim run` uses the
home mirror, or with `run.fs-view: namespace` refuses, and names the cause: the restriction, the
binary no profile covers (and the paths the existing scrim profiles cover, for a moved binary), or a
scrim profile that is written but not loaded. It prints the command that fixes it for that binary.

Not covered by the namespace view:

- setuid programs (`sudo`) gain no privileges inside the user namespace. Rootless `podman` works
  under the [scrim network](#the-scrim-network), which maps your subordinate IDs for it; with
  another network it does not, and `run.fs-view: home` is the way for sessions that need it.
- Services outside the session (`systemd --user`, D-Bus, ssh to localhost, a container engine's
  daemon) run outside the view and can read the real files on the agent's behalf. The `scrim` and
  `proxy-only` networks mask their sockets; see [Agent network](#agent-network).
- A path that matches `run.fs-view-hide` but is created after the session started is not covered.
  A project file is, at the next rescan.
- A covered path replaced outside the session is readable for up to half a second, until the keeper
  covers it again.

The session directory, with the generated profile files, the credential helper links in
`<session-dir>/bin` and their target (the scrim executable), stays reachable in both views: it lives
under `$XDG_RUNTIME_DIR`, outside the covered paths. `just e2e-profiles` (TestCredentialHelpers,
TestProjectFileValues) runs git, skopeo, kubectl and aws through scrim's helpers, and the project
scan, inside the namespace view.

### Seatbelt view (macOS)

macOS has no mount namespaces, so scrim cannot put another file at a path. It starts the agent under
`sandbox-exec` with a Seatbelt profile it generates for the session instead, the kernel sandbox
Claude Code and Codex use for their own commands. The profile allows everything except reading or
writing the covered paths and connecting to scrim's admin socket. `sandbox-exec` applies it and
executes the agent in place, and every process the agent starts inherits it; no process can remove
it. The profile lives in `<session-dir>/fsview/seatbelt.sb` and is removed with the session.

What the profile denies:

- every `run.fs-view-hide` pattern, existing files and files created later alike. Each segment is
  matched like a shell glob (`*` and `?` stay within a directory), a `**` segment matches any number
  of directories and only regular files (so a virtualenv directory named `.env` stays usable), and a
  pattern that starts with `**/` matches anywhere on the machine, not only under the home directory.
  A `!` pattern takes back what earlier patterns matched exactly, never the contents of a hidden
  directory;
- the tool profiles' fixed paths, in `$HOME` and the password-database home, whether they exist or
  not;
- [scrim's own files](#scrims-own-files), wherever they are;
- scrim's admin socket and daemon info file (`admin.url`'s socket, or when it is unset your own and
  the system service's), so a process in the session cannot connect to the admin API.

Paths are matched in either letter case (APFS ignores case by default), with their symbolic links
resolved as well as given (`/tmp` is `/private/tmp` and `/var` is `/private/var` to the kernel), and
under `/System/Volumes/Data` as well. The directories above a hidden path cannot be renamed or
removed, so a hidden file cannot be moved out from under its rule.

Seatbelt cannot show the generated file at a path, so a path a tool profile replaces (aws
`credentials`, `.npmrc`, ...) is hidden rather than shown. The tool reads the generated file through
the variable the profile sets (`AWS_SHARED_CREDENTIALS_FILE`, `NPM_CONFIG_USERCONFIG`, ...). A
project file that a hide pattern matches, such as a `.env`, is denied outright, never shown with
placeholders: showing project files with placeholders needs the namespace view.

A pattern scrim cannot translate into an exact rule (a character class with characters other than
letters, digits, space and `._~@+,=%#!:`, a range across kinds such as `[a-Z]`, a backslash or a
double quote in a path) stops `scrim run` with exit 125 naming the pattern; it is never loosened. The
generated profile is applied once to `/usr/bin/true` before the agent starts, so a profile
`sandbox-exec` rejects stops `scrim run` as well.

`scrim run` prints one line before the agent starts that names the view, how many paths and patterns
it covers, and its gaps:

```text
scrim run: filesystem view: seatbelt (sandbox-exec profile): 7 paths and 2 run.fs-view-hide patterns cannot be read, written or connected to by the agent or anything it starts, by any path; not covered: ...
```

`sandbox-exec` is marked deprecated by Apple but ships with every current macOS release, and Claude
Code and Codex depend on it. `scrim run` checks it each time: when `/usr/bin/sandbox-exec` is missing
or cannot apply a profile, `auto` falls back to the [home mirror](#home-mirror-fallback) and prints a
warning that hidden files stay readable by their absolute paths, and `seatbelt` refuses to start the
agent.

Seatbelt does not nest. A process under a Seatbelt profile cannot apply another one: `sandbox-exec`
inside the session fails with `sandbox_apply: Operation not permitted` (exit 71; the macOS CI job
checks this). Agents that sandbox their own commands with Seatbelt therefore cannot do so inside a
Seatbelt session, and their sandboxed commands fail:

- Codex: run it with `--sandbox danger-full-access` (or `sandbox_mode = "danger-full-access"` in
  `~/.codex/config.toml`), so it runs commands without its own sandbox: `scrim run -- codex --sandbox
  danger-full-access`. Its approval policy (`--ask-for-approval`) still applies.
- Claude Code: leave its sandbox mode off (`"sandbox": {"enabled": false}` in its settings, the
  default); its permission rules still apply.
- Gemini CLI: leave its sandbox off (no `--sandbox`, no `GEMINI_SANDBOX`), the default.

The Seatbelt view then hides scrim's set of files, and the agent's own sandbox no longer limits what
its commands may write. To keep an agent's own sandbox instead, set `run.fs-view: home`, which gives
up the protection of absolute paths. For the same reason `scrim run` started from inside another
sandbox (a command an agent runs under its own Seatbelt profile) falls back to the home mirror with a
warning, or refuses under `run.fs-view: seatbelt`.

Not covered by the Seatbelt view:

- A tool that reads a credential file at its fixed path, ignoring the variable its profile sets,
  gets an error instead of the placeholder version.
- Services outside the session (launchd agents, ssh to localhost, a container engine's daemon) can
  still read the real files on the agent's behalf.
- A directory that holds a hidden path (`~/.ssh`, a project with a hidden `.env` found at the start)
  cannot be renamed or removed from the session.
- Credentials kept in the macOS Keychain are not files and are not covered.
- A path with characters outside ASCII is matched in the Unicode form scrim sees; APFS also opens
  the same name written in another normalisation form.
- `run.network: scrim` and `proxy-only` are not available on macOS; `auto` is `open` there ([Agent network](#agent-network)).

### Home mirror (fallback)

On macOS where `sandbox-exec` does not work, and on Linux hosts that forbid unprivileged user
namespaces (Ubuntu 24.04's default AppArmor policy, `kernel.apparmor_restrict_unprivileged_userns=1`,
until the scrim binary has its profile; `user.max_user_namespaces=0`; many containers), `HOME` points
at `<session-dir>/fsview/home`: every entry of your home directory is a symbolic link to the real
one, except along the way to a covered path, where the directory is recreated with links to its
other entries, the covered path links to the generated file (or, for a hidden ssh key scrim's agent
serves, to its public half), and a hidden path is left out. `XDG_CONFIG_HOME`, `XDG_DATA_HOME`,
`XDG_STATE_HOME` and `XDG_CACHE_HOME` move with `HOME` when they pointed into it. `scrim run` prints
the fallback, its reason and its gaps before the agent starts; on macOS it adds a warning that the
agent can read every hidden file by its absolute path. Where the cause is a seccomp filter (a
container under Docker's default profile), `scrim run` refuses instead unless `run.allow-degraded`
is set ([Failing closed](#failing-closed)).

Not covered by the home mirror:

- Tools that find the home directory through the password database instead of `HOME` (ssh, scp,
  sftp, git over ssh) read the real files. ssh in the session can still read your private keys this
  way, although scrim's agent serves them too (and `$HOME/.ssh/<key>` in the mirror shows their
  public half).
- The real files stay readable at their absolute paths: the mirror changes where `HOME` leads, it
  does not hide anything from a process that opens `/home/you/.aws/credentials`.
- New files at the top of the home directory or inside a mirrored credential directory stay in the
  session home and are removed with it.
- On macOS, credentials kept in the Keychain (git-credential-osxkeychain,
  docker-credential-osxkeychain, gh's keyring) are not files and are not covered.

### scrim's own files

When scrim runs as the same user as the agent (a user-level install, `scrim install --user`, or the
daemon `scrim run` starts itself), that user can read scrim's own secrets: the file behind a
Vaultwarden `unlock: file:...`, a `client-secret:`, notifier tokens, signing keys. `scrim run` asks
the daemon which files it reads secrets or key material from (`GET /v1/own-paths` on the agent API,
answered only to a local user that may mint sessions, never to a session) and hides each one the
agent's user can read:

- the target of every `file:` reference in scrim's configuration, wherever it is: settings, entries
  of map settings such as `identity.store-credentials`, store fields, and nested values such as a
  brokered MCP server's `env` or `args` item `{secret: file:...}`, with `~` and `${NAME}` expanded;
- scrim's config files, which the namespace view shows read-only instead of hiding unless one holds
  a literal secret (see below);
- the state directory (`$XDG_STATE_HOME/scrim`: CA keys, placeholder key, issuer keys, the SQLite
  database), and those directories or files wherever their settings move them (`tool-proxy.ca.dir`,
  `edge.ca.dir`, `redaction.placeholder-key-dir`, `identity.issuer.key-dir`, `state.sqlite.path`
  with its `-wal`, `-shm` and `-journal` files, `proxy.capture.dir`);
- token and credential files (`identity.kubernetes.token-file`, `nats.credentials-file`,
  `edge-forwarder.client-key-file`, `edge-forwarder.token-file`);
- store files: the file store's `root` (the whole directory), a sops store's files that are not
  sops encrypted (its encrypted files stay visible, see
  [sops.md](stores/sops.md#inside-scrim-run-sessions)), a Kubernetes store's
  `auth.kubeconfig`, and `auth.*token-file` options;
- the daemon's admin socket and its info file (`daemon.json`) when the daemon runs as the agent's
  user. Neither holds a secret, and the admin API refuses processes of a session in any case (see
  below); the namespace view hides them all the same. The home mirror cannot, as they live outside
  `$HOME`, and lists that among its gaps instead of refusing the session.

A path counts only while the configuration makes scrim read it. A setting whose feature is off is not
one of scrim's own files, even at a non-empty default: `identity.kubernetes.token-file` only with
`identity.kubernetes.enabled`, the `edge-forwarder.*` files only with `edge-forwarder.central` set
(the token file only without a client certificate), `state.sqlite.path` only with the sqlite backend,
`identity.issuer.key-dir` only with `identity.issuer.url` set and no `identity.issuer.signing-keys`,
and `redaction.placeholder-key-dir` only without `redaction.placeholder-keys`. So a pod's own service
account token is not hidden, and does not make `scrim run` refuse, unless scrim uses it.

A file the agent's user cannot read, such as a system service's files under its own user, needs no
cover and is skipped. The namespace view mounts the empty 0000 file or directory over each one,
inside or outside the home, and the Seatbelt view denies each one by its path. The home mirror can
only leave out paths under `$HOME`; it does not hide them from a process that opens the absolute path
(see its gaps below).

A config file that holds only references (`env:`, `file:`, `cred:`, store references) is shown to
the session as a read-only copy of its content when the session started, mounted over the file (and
over its target when the path is a link). The agent can read its policy and a repository that tracks
the file sees it unchanged, so `git status`, `git stash` and `git pull --autostash` work; writing it
fails with "Read-only file system", so the agent cannot change what scrim loads. A config file with a
literal secret in a secret field (the one `scrim config validate` warns about) stays hidden, and so
does every config file under the home mirror and the Seatbelt view. Scrim commands run inside the
session still read an empty configuration (`SCRIM_CONFIG`), not these copies.

Hiding applies to the whole session, not to the agent alone: every process it starts gets the same
view. A tool that reads one of these files fails there like the agent would, with "Permission
denied" under the namespace view. A file or sops store whose `root` is a project's secrets directory
therefore breaks `sops -d`, a deploy script that decrypts those files, or a test that loads them,
inside the session. Keep the store's `root` apart from files the project needs, or see
[sops.md](stores/sops.md#inside-scrim-run-sessions) for the other options and their risk.

`scrim run` refuses to start the agent (exit 125), naming the files, when the agent's user can read
one of scrim's own files and the view cannot hide it: outside `$HOME` with the home mirror, or a
directory that holds the session directory, the agent API socket or the scrim executable. The
weakening setting `run.fs-view-allow-readable-own-files` starts the agent anyway and prints each
file it leaves readable. The session directory, the CA bundle, the agent API socket and scrim's
ssh-agent socket stay reachable in every case.

The admin API (`scrim approve`, `scrim grants`, `scrim deny-all`) refuses processes of a scrim run
session, whatever the view: the session's root (`scrim run` itself) and every process it started,
with or without the session token, even though they run as the operator's user. `GET /v1/own-paths`,
minting a session and revoking another session on the agent API refuse them the same way, so `scrim
run` asks for scrim's own files before it mints its session. While any session is active, a caller
whose process tree scrim cannot read is refused too. Approve from a terminal outside the session.

A process the agent has started outside its tree, through a user service or a container engine, is
not a process of the session. When scrim runs as the agent's user, the policy can ask for approvals
and the session has the home mirror, no view, or `run.network: open`, `scrim run` warns that the
agent can get approvals decided outside the session, and `scrim doctor` reports it as
`approvals-reach`. For approvals that hold, use `run.fs-view: namespace` with the `scrim` network
(both the default on Linux where the host allows them), or `sudo scrim install --system
--agent-user $USER` ([limitations.md](limitations.md)).

When a config file is hidden, `SCRIM_CONFIG` in the session points at an empty config file in the
session directory, so `scrim mcp`, `scrim secret` and the credential helpers start; they reach the
daemon through `SCRIM_API_SOCKET`. A daemon older than `scrim run` does not report its files: `scrim
run` warns and starts the agent without hiding them.

The view keeps a session away from these files; any other process of the same user can still read
them. The fix is to run scrim as its own user: `sudo scrim install --system --agent-user $USER`
([service.md](service.md)), whose files are mode 0600 under the `scrim` user, or to give secrets as
systemd credentials (`cred:`). `scrim status` lists the readable files under "Filesystem view (scrim
run)" and `scrim doctor` warns about them (`own-files`).

### Checking the view

`scrim run --print-env` lists the view and every covered path:

```text
filesystem view: namespace (user and mount namespace)
  /home/you/.aws/credentials  shows <session-dir>/profiles/aws/credentials  (aws)
  /home/you/.config/doctl/config.yaml  hidden  (doctl)
  /home/you/.ssh/id_ed25519  hidden  (run.fs-view-hide)
  /home/you/.config/scrim/vw-master  hidden  (scrim's own: stores.vw.unlock)
```

`--print-env` starts no ssh-agent, so it lists every ssh key as hidden; in the session each key
scrim's agent serves shows its public half (origin `ssh key, public half`). On macOS the heading
reads `filesystem view: seatbelt (sandbox-exec profile)` and every entry is `hidden`, replaced paths
and ssh keys included.

`scrim status` shows the view sessions get on this host under "Filesystem view (scrim run)", with
the fallback reason and its gaps, and `scrim doctor` checks it (`run-fs-view`): a warning for the
fallback, `home` or `off`, a failure when `run.fs-view` is `namespace` or `seatbelt` and the host
cannot give it. When Ubuntu's AppArmor restriction is the cause, both print the one-time fix for the
binary you ran, `sudo <path of scrim> install --apparmor`
([install.md](install.md#ubuntu-apparmor-and-the-namespace-view)).

## Agent network

By default (`run.network: auto`) the agent and every process it starts run on Linux in a network
namespace of their own, the scrim network, in which every connection goes through scrim: a program
that ignores `HTTPS_PROXY`, clears its environment, dials an address itself or speaks a protocol
other than HTTP is still seen. Flag `--run-network`, variable `SCRIM_RUN_NETWORK`.

Spec: `specs/interception` ("Session network", "Proxy-only agent network"). Code: `internal/run/network.go`,
`internal/run/egress_linux.go`, `internal/run/containers.go`, `internal/fsview/helper_linux.go`,
`internal/fsview/redirect_linux.go`.

| `run.network` | What the agent gets |
| --- | --- |
| `auto` (default) | `scrim` where the host can give it (Linux with unprivileged user namespaces), else `open`, and `scrim run` says why. |
| `scrim` | A network namespace in which every TCP connection and DNS query goes to scrim, which scans it and decides it ([below](#the-scrim-network)). Refuses to start where the host cannot give it. |
| `proxy-only` | A network namespace with loopback only. The LLM base URL and the forward proxy answer at their usual addresses; nothing else is reachable. |
| `open` | Your network. Clients that honour the base URLs and `HTTPS_PROXY` go through scrim; others go direct. The default before 2.3. |

### The scrim network

The namespace is set up as for `proxy-only` (below), with three additions:

- Routes and a redirect. Default routes point at loopback, and an nftables table in the namespace
  sends every TCP connection that is not to loopback to scrim's egress listener inside it and every
  DNS query, over UDP or TCP and to any address (a loopback stub such as `127.0.0.53` included), to
  scrim's resolver inside it. Other UDP and ICMP leave nowhere. The IPv6 default route is added only
  when the host has an IPv6 route to the internet; without it an IPv6 connection fails at once with
  "network unreachable" and clients fall back to IPv4.
- Loopback is the session's own. Connections to `127.0.0.0/8` and `::1` are not redirected: scrim's
  bridged listeners and servers the session starts are reached as they are, on the address family
  they listen on, also on a port the host listens on too. A loopback port that neither the session
  nor the host listens on refuses the connection, so `wait-on`, Playwright's `webServer` and `nc -z`
  see a port open only once the server is up.
- Services on the host's loopback are asked about. A connection to a loopback port the host listens
  on (a database a container publishes on `127.0.0.1:5432`, a dev server you started outside) and
  nothing in the session serves goes to scrim with its destination unchanged, and is decided as
  `egress.raw` with the reference `connection://localhost:<port>`, for either address family.
  "Always" leaves a grant on that port, so later connections and later sessions go through without
  asking. Approving a port that runs commands (the host's sshd, a container engine's TCP socket, a
  debugger) lets the session act outside it. `scrim run` reads the host's listening ports when the
  session starts and every half second after, so a service started outside later is reachable within
  that time. This needs the kernel's nftables socket and TPROXY support (`nft_socket`,
  `nft_tproxy`); without them the host's loopback stays unreachable from the session.
- What scrim does with a connection. `scrim run` reads each connection's original address and
  hands it to scrim's forward proxy as a `CONNECT` for the session. The proxy looks at the first
  bytes: TLS with a server name is intercepted and scanned like any `HTTPS_PROXY` request, plain HTTP
  is routed by its `Host` header and scanned, and anything else is a connection scrim cannot read.
  Such a connection to a private (RFC 1918, ULA, link-local) address is relayed; one to a public
  address is asked about before a byte goes through (action `egress.raw`, reference
  `connection://<address>:<port>`), because scrim cannot tell what it carries
  ([approvals.md](approvals.md#connections-scrim-cannot-read)). The same decision covers a
  `HTTPS_PROXY` tunnel scrim cannot intercept (`kubectl` and other clients with their own CA or a
  client certificate) and a WebSocket upgrade: both are relayed unread once allowed
  ([interception.md](interception.md#connections-scrim-cannot-intercept)). When such a connection is
  to an IPv6 address the host cannot reach, scrim tries the IPv4 addresses the session's DNS gave the
  same name. Connections scrim could not carry are logged at warning level to `run-daemon.log` in
  scrim's state directory, not to the agent's terminal.
- A temporary directory of the session. `TMPDIR` points at
  `$XDG_CACHE_HOME/scrim/sessions/<id>/tmp`, removed when the session ends, so a daemon a program
  starts in the session (`gopls -remote=auto`, a build server) puts its socket there and programs
  outside the session do not find it in `/tmp`. Without `XDG_RUNTIME_DIR`, `TMPDIR` stays as it is
  (scrim's runtime directory is under it). The same applies to the namespace view without the scrim
  network.
- DNS. scrim's resolver asks scrim whether a queried name carries a value the session watches, and
  answers REFUSED when it does; otherwise it forwards the query to the resolvers in the host's
  `/etc/resolv.conf` and keeps the answer, so a later connection to that address is decided by name.
  The name stays with the address for the session's life, whatever the answer's TTL: a client that
  keeps a pooled connection or a resolved address for hours still has it named, so a grant for
  `connection://github.com:22` keeps matching and an approval names the host, not its IP. A newer
  answer for the same address replaces its name; the session remembers up to 16384 addresses and
  forgets the one used least recently first.

Outside services. The masked sockets (below) are what keeps the agent from having something outside
the session act for it: the systemd user manager and the D-Bus session bus are masked, so
`systemd-run --user`, `systemctl --user start` and D-Bus activation fail in the session ("Failed to
connect to bus"), and so does the podman socket.

Podman in the session. Rootless podman runs inside the scrim network with a store of its own: `scrim
run` maps your subordinate IDs (`/etc/subuid`, `/etc/subgid`) into the session's user namespace with
the host's `newuidmap` and `newgidmap`, puts its own `newuidmap` and `newgidmap` first on `PATH` for
the user namespaces podman creates, and points `CONTAINERS_CONF_OVERRIDE` and
`CONTAINERS_STORAGE_CONF` at session files: no systemd (cgroupfs, file events and logs), scrim's CA
in every container, and a store under `$XDG_CACHE_HOME/scrim/sessions/<id>/containers` that is
removed when the session ends. `scrim run` holds a lock on the session's directory while the session
runs; a session that starts removes the directories of sessions whose `scrim run` is gone (killed or
crashed), and those older versions left without a lock once they are a day old. The store starts
empty: images are pulled again in each session, and the pulls go through scrim like any other
connection. A container's own connections leave through
the session network too. Where the user has no subordinate IDs, `newuidmap` is not installed, or
`scrim run` itself runs in a user namespace that does not map them, the session starts without
podman and the protections line says why. Docker and the podman socket stay masked.

What the scrim network does not cover is in [limitations.md](limitations.md#real-values-in-the-session).

### Proxy-only and the masked sockets

How it works: the [namespace helper](#namespace-view-linux) is started in a new network namespace
as well as the user and mount namespaces. It brings loopback up, binds a listening socket at the
address of scrim's LLM base URL and at the address of the forward proxy (the same `127.0.0.1:port`
as outside, so the environment `scrim run` sets does not change), and hands those sockets to
`scrim run` over a Unix socket before it executes the agent. `scrim run` accepts on them from
outside the namespace and splices each connection to scrim's real listener. The agent never holds
the sockets, and no process in the namespace can reach the host's network: there is no route, and
the resolver in `/etc/resolv.conf` is unreachable from it, so names do not resolve either. The
forward proxy resolves names itself, from the hostname in each `CONNECT`, so `curl`, git over HTTPS,
package managers and SDKs that honour `HTTPS_PROXY` work as before and scrim's tool proxy sees
every request they make. This is the approach rootless podman uses, without pasta or
slirp4netns: the namespace needs no virtual interface or user-space TCP stack, because the only
destinations are scrim's own listeners. Nothing new has to be installed.

The local agent API, `scrim mcp` and scrim's ssh-agent use Unix sockets in the filesystem, which a
network namespace does not separate, so they keep working. The same is true of other programs'
Unix sockets, and some of those would act outside the namespace for the agent. `scrim run` covers
these for the agent (the list is `launcherSockets` in `internal/run/network.go`; `$XDG_RUNTIME_DIR`
stands for both the agent's runtime directory and `/run/user/<uid>`, and `/run` for `/var/run` too):

- sockets that run commands or open connections: the D-Bus session bus and the systemd user
  manager (`$XDG_RUNTIME_DIR/bus`, `$XDG_RUNTIME_DIR/systemd/private`, and the `path=` of
  `DBUS_SESSION_BUS_ADDRESS`); container engines: rootless podman, docker, containerd and BuildKit
  (`$XDG_RUNTIME_DIR/podman`, `docker.sock`, `dockerd-rootless`, `containerd-rootless`,
  `buildkit`), rootful podman, docker, containerd, CRI-O, BuildKit and libvirt (`/run/podman`,
  `/run/docker.sock`, `/run/containerd`, `/run/crio`, `/run/buildkit`, `/run/libvirt`, also
  `$XDG_RUNTIME_DIR/libvirt`), LXD and Incus (`/var/snap/lxd/common/lxd/unix.socket`,
  `/var/lib/incus/unix.socket`, `/run/incus`), and the Unix socket named by `DOCKER_HOST`,
  `CONTAINER_HOST`, `CONTAINERD_ADDRESS` or `BUILDKIT_HOST`; terminal multiplexers: tmux
  (`/tmp/tmux-<uid>`, or under `TMUX_TMPDIR`) and screen (`/run/screen`, `/tmp/screens`,
  `~/.screen`, `$XDG_RUNTIME_DIR/screen`, `SCREENDIR`); editor servers: VS Code
  (`$XDG_RUNTIME_DIR/vscode-ipc-*.sock`, `VSCODE_IPC_HOOK_CLI`), Neovim
  (`$XDG_RUNTIME_DIR/nvim.*`, `NVIM`) and the Emacs server (`$XDG_RUNTIME_DIR/emacs`); gvfs, which
  mounts remote shares (`$XDG_RUNTIME_DIR/gvfsd`);
- agents that hold your keys or a connection already open: the ssh-agent `SSH_AUTH_SOCK` points at
  when the session starts (unless it is scrim's), the OpenSSH, GNOME Keyring and gcr agents
  (`$XDG_RUNTIME_DIR/openssh_agent`, `ssh-agent.socket`, `keyring`, `gcr`), your own
  `/tmp/ssh-*` agent directories, every ssh `ControlMaster` socket in `~/.ssh` and the directories
  directly below it, and gpg-agent and dirmngr (`$XDG_RUNTIME_DIR/gnupg`, and the `S.gpg-agent*`,
  `S.dirmngr` and `S.keyboxd` sockets in `GNUPGHOME` or `~/.gnupg`);
- name resolvers, since a looked-up name carries data out in its labels: the system bus
  (`/run/dbus/system_bus_socket`, through which systemd-resolved and NetworkManager answer),
  systemd-resolved's directory (`/run/systemd/resolve`, its varlink sockets and the stub
  `resolv.conf`), nscd (`/run/nscd`) and avahi (`/run/avahi-daemon`, mDNS). A lookup through the C
  library then fails at once instead of reaching a resolver. systemd's user database
  (`/run/systemd/userdb`) is left alone, so user lookups keep working;
- display servers, through which a process could type into a terminal outside: X11
  (`/tmp/.X11-unix`), every `$XDG_RUNTIME_DIR/wayland-*` present when the session starts and the
  accessibility bus (`$XDG_RUNTIME_DIR/at-spi`). `DISPLAY` and `WAYLAND_DISPLAY` are removed from
  the agent's environment.

Browsers in the session. Masking the display is deliberate, so a headed browser fails in the session
("Missing X server or $DISPLAY"). When the project's `.mcp.json` or your Claude Code configuration
(`~/.claude.json`) declares an MCP server that drives a browser (Playwright, chrome-devtools,
Puppeteer) and scrim does not broker it, `scrim run` says so before the agent starts: run it
headless (Playwright MCP `--headless`, `chrome-devtools-mcp --headless`), or declare it under
`mcp.servers` with `display: true` so scrim starts it outside the session with your display
([Brokered MCP servers](#brokered-mcp-servers)). A headless Chromium or Chrome reads its trusted roots
from the NSS database in `~/.pki/nssdb`, not from `SSL_CERT_FILE`, so `scrim run` gives the session a
database of its own: created with `certutil` in the session directory, trusting scrim's CA, and
mounted over `~/.pki/nssdb` by the namespace view or linked from the home mirror. Your own database
is never written, and the session's goes with the session. The namespace view only mounts over a
directory that exists. Without one (Chromium never ran outside), or without `certutil` (package
`libnss3-tools` or `nss-tools`), browsers in the session do not trust scrim's CA; `scrim run` says
so when a browser MCP server is configured or `~/.pki/nssdb` exists. Firefox keeps its trust in its
profile and is not covered.

scrim's own paths are not masked: its runtime directory (`$XDG_RUNTIME_DIR/scrim`, holding the
agent API), the session directory and the ssh-agent socket the session's `SSH_AUTH_SOCK` points
at. A listed path that is one of those, lies inside one or holds one is left alone. The one
exception is the daemon's admin socket, which is masked although it lives in the runtime directory:
the agent has no use for it. The masked paths are listed by `scrim run --print-env` and logged at
debug level when the session starts.

A socket is covered by `/dev/null`, a directory by an empty read-only tmpfs, in the agent's mount
namespace only, after the [filesystem view](#filesystem-view) is mounted; a path inside a
directory the view hides (for example one of [scrim's own files](#scrims-own-files)) is unreachable
already and left as it is. Abstract Unix sockets belong to the network namespace and are
unreachable already.

What fails under `proxy-only`, by design (under `scrim`, the first two work through scrim, scrim's
database proxies on Unix sockets work, and podman works as described above):

- A command that ignores `HTTPS_PROXY` (`curl --noproxy '*'`, `env -i curl ...`, a client that
  hard-codes an address): its connection fails with "connection refused" or "network unreachable",
  or its name does not resolve.
- ssh, and so git over ssh: there is no route to port 22 and no `ProxyCommand` is set up. Use HTTPS
  remotes; their credentials come from [tool profiles](#tool-profiles) and go through the forward
  proxy.
- scrim's database proxies and chained local upstreams such as caveman are not reachable from the
  session. A chained upstream is scrim's upstream, not the agent's.
- Anything that needs a display or a bus: GUI programs, the clipboard, desktop notifications, the
  Secret Service keyring, NetworkManager's CLI (`nmcli`), `resolvectl`, and tmux, screen, podman,
  docker or nerdctl commands, inside the session.
- Signing with gpg: `git commit -S` with gpg, and `gpg` itself. Your ssh keys still sign, through
  scrim's agent with `run.ssh-agent` (`git commit -S` with `gpg.format ssh` works): `scrim run`
  reaches your own agent and key files from outside the namespace
  ([ssh-agent.md](ssh-agent.md#your-own-keys)).
- Editor CLIs that talk to a running editor (`code`, `nvr`, `emacsclient`).
- Rootless podman inside the session, for the reasons in [Namespace view](#namespace-view-linux).
- Reaching a server the agent starts from outside the session: `npm run dev` listens on the
  namespace's own loopback, which your browser cannot reach, and a local database or container on
  the host is not reachable from the session. Set `run.network: open` for such sessions.

`scrim run` refuses to start the agent (status 125) when `run.network` is `scrim` or `proxy-only`
(under `auto`, the network is `open` instead, with a warning) and:

- the host cannot create the namespace (no unprivileged user namespaces, see
  [Checking the view](#checking-the-view) for the Ubuntu setting), or the helper does not run;
- a listener cannot be bound inside the namespace or a socket cannot be covered;
- the kernel does not keep the session's nftables table (a netfilter module among `nf_tables`,
  `nft_chain_nat`, `nft_redir` and `nft_reject_inet` is missing and cannot be loaded); the error
  names them;
- scrim's LLM base URL or forward proxy listens on an address that is not loopback;
- the platform is not Linux. macOS has no unprivileged network namespaces: `proxy-only` is not
  supported there, and `open` with [managed agent settings](interception.md#managed-agent-settings-enforcement-add-on)
  is the closest thing. The [Seatbelt view](#seatbelt-view-macos) could deny connections other than
  to scrim's listeners, but names would still resolve through mDNSResponder, and launchd and XPC
  services reached over Mach would still act outside the session for the agent, so it would not
  keep `proxy-only`'s promise and is not offered as it;
- scrim is unavailable, even with `run.allow-unredacted-start`: that setting would start the agent
  with no way out, or an open one, and `proxy-only` promises neither.

Not covered by `proxy-only`:

- Unix sockets of other programs running outside the session that accept commands or connections
  at paths not listed above (a daemon with a socket in a directory of its own choosing, an ssh
  `ControlMaster` socket outside `~/.ssh`), and any socket created after the session starts. Hide
  such paths with [`run.fs-view-hide`](#filesystem-view) or run the agent as its own user.
- What the forward proxy itself allows: a tunnel to a host scrim does not intercept still leaves
  through scrim, and tool policy decides what it may carry.

`scrim run --print-env` lists the network:

```text
network: proxy-only (network namespace with loopback only; 2 of scrim's listeners reachable)
  reachable  127.0.0.1:9790  (LLM base URL)
  reachable  127.0.0.1:9791  (forward proxy)
  masked     /run/user/1000/bus
  ...
```

`scrim` and `proxy-only` need the same user namespace as the [namespace view](#namespace-view-linux),
so on Ubuntu 23.10 and later they need the scrim binary's AppArmor profile too
([install.md](install.md#ubuntu-apparmor-and-the-namespace-view)); the refusal, or under `auto` the
fallback note, prints the fix.

`scrim status` shows it under "Agent network (scrim run)", with the mode `auto` resolves to, and
`scrim doctor` checks it (`run-network`): a failure when `run.network` is `scrim` or `proxy-only`
and the host cannot create the namespace, and a warning when `auto` would fall back to `open`.

When the network is `open`, `scrim run` says so before the agent starts: a program that ignores
`HTTPS_PROXY` reaches hosts directly, and a command in the session can have a service outside it (a
container engine, `systemd --user`, D-Bus) read the real project files for it.

## Failing closed

`scrim run` does not start the agent, and exits with status 125, when:

- scrim is not running and cannot be started;
- its data plane is not ready (no snapshot, a listener not bound, a store still loading);
- it has no LLM base URL listener or no local agent API;
- the session cannot be minted;
- the secret values found in project files cannot be registered for redaction;
- `scrim run` is already inside a session (`SCRIM_SESSION_TOKEN` is set);
- the preset refuses the environment (Claude Code in a cloud provider mode scrim has no route for,
  see [providers](providers/README.md#claude-code-under-scrim-run));
- the command is `caveman` (see below) or cannot be found;
- the [filesystem view](#filesystem-view) cannot be set up, `run.fs-view` is `namespace` and the
  host has no unprivileged user namespaces, or `run.fs-view` is `seatbelt` and `sandbox-exec` does
  not work;
- a `run.fs-view-hide` pattern cannot be translated into an exact [Seatbelt](#seatbelt-view-macos)
  rule, or `sandbox-exec` rejects the generated profile;
- the agent's user can read one of [scrim's own files](#scrims-own-files) that the view cannot hide,
  unless `run.fs-view-allow-readable-own-files` is set;
- `run.network` is `proxy-only` and the [agent network](#agent-network) cannot be set up;
- a seccomp filter refuses the namespaces `run.fs-view: auto` and `run.network: auto` would use (a
  container under Docker's or containerd's default profile,
  [install.md](install.md#containers-seccomp-and-the-namespace-view)), unless `run.allow-degraded`
  is set.

Status 125 is the wrapper's own failure, as with `env` and `timeout`; any other status is the
agent's. An agent killed by a signal gives 128 plus the signal number.

If scrim stops while the agent runs, the agent's requests to the loopback base URL and proxy fail
with a connection error. They do not go direct.

The weakening setting `run.allow-degraded` (flag `--run-allow-degraded`, variable
`SCRIM_RUN_ALLOW_DEGRADED`) starts a session under such a seccomp filter with the home mirror and
the open network instead, after a warning that names the filter and the fix. Elsewhere `auto` falls
back on its own, as before.

The weakening setting `run.allow-unredacted-start` (flag `--run-allow-unredacted-start`, variable
`SCRIM_RUN_ALLOW_UNREDACTED_START`) starts the agent anyway, with your environment unchanged, after
a warning. Its traffic then reaches providers unredacted. Like every weakening setting it is listed
in `scrim status`.

## Signals

`SIGTERM`, `SIGHUP`, `SIGUSR1` and `SIGUSR2` sent to `scrim run` are passed to the agent.
`SIGINT` and `SIGQUIT` are passed on too, except when the agent runs in the foreground of your
terminal: the terminal already delivers Ctrl-C and Ctrl-\ to the agent, and a second copy would make
Claude Code treat one Ctrl-C as two. `scrim run` itself never exits before the agent. On Windows no
signal is passed on.

## Chained proxies

A context-compression proxy such as caveman belongs behind scrim: agent, then scrim, then caveman,
then the provider. Configure it as the chained upstream of scrim's LLM route (llm-proxy spec,
"Upstream chaining"); caveman then receives redacted requests only. Chained upstreams on loopback
are added to the agent's `NO_PROXY`, so the forward proxy never loops through them.

`proxy.chain.url` is the chain of every session. One session can choose differently when it starts:

<!-- docs-test: skip: needs a chained upstream on 127.0.0.1:8788 that the docs sandbox does not run -->

```sh
scrim run --no-chain -- codex exec "fix the failing test"      # straight to the provider
scrim run --chain http://127.0.0.1:8788 -- claude               # another chain scrim allows
```

`--no-chain` is always allowed. `--chain URL` (or `run.chain`) takes `proxy.chain.url` or a URL
listed in `proxy.chain.allowed` in scrim's configuration; anything else is refused and the agent is
not started, so a process cannot point a session's provider traffic at a host of its choosing:

```yaml
proxy:
  chain:
    url: http://127.0.0.1:8787          # caveman, for every session by default
    allowed: [http://127.0.0.1:8788]    # a second caveman a session may pick
```

The choice is stored with the session when `scrim run` mints it, and no API changes it afterwards,
so the agent cannot switch its own chain with its session token. Redaction is before the chain and
placeholder resolution after it either way. A session's choice applies to the requests that carry
its token: Claude Code's and OpenCode's base-URL requests and everything through the forward proxy.
Codex's base-URL requests carry no session (see [Codex](#codex-codex)) and take
`proxy.chain.url`. When a reload removes a URL a live session chose from `proxy.chain.allowed`, the
session takes `proxy.chain.url`.

Running `scrim run -- caveman claude` is refused: caveman would set the agent's base URL to itself
and see every request before scrim redacts it. If your shell exports `ANTHROPIC_BASE_URL` pointing
at caveman, `scrim run` replaces it for the session and warns.

### claude-code-router

`scrim run -- ccr ...` is refused. claude-code-router (`ccr`) starts Claude Code through a wrapper
that sets `ANTHROPIC_BASE_URL` to its own gateway (`http://127.0.0.1:3456`) in the environment and in
a managed settings directory, so the router would receive every request before scrim redacts it, and
with its request logs on it stores the bodies in `~/.claude-code-router`. The router belongs behind
scrim: start it outside `scrim run` (`ccr start`), allow its gateway as a chain, and run the agent
under `scrim run` with that chain. scrim then sends the router redacted requests only, and the
router's logs hold placeholders.

```yaml
proxy:
  chain:
    allowed: [http://127.0.0.1:3456]    # claude-code-router's gateway
```

<!-- docs-test: skip: needs claude-code-router's gateway on 127.0.0.1:3456 -->
```sh
ANTHROPIC_API_KEY="$CCR_API_KEY" scrim run --chain http://127.0.0.1:3456 -- claude
```

The gateway requires its own API key (`sk-ccr-...`, generated by `ccr`): give it to the agent as
its provider key, which scrim passes through to the chain. Do not let scrim hold the Anthropic key
for that session ([Provider keys by reference](#provider-keys-by-reference)), since scrim would send
it to the router in place of the router's key. Use `--chain` per session rather than
`proxy.chain.url`: the chain applies to every built-in route of the sessions that take it. Leave the
router's own intercepting proxy and its system proxy setting off. Tested against the router's
documented paths and headers only, not a live router.

## Provider keys by reference

Without configuration the agent holds its own provider key (`ANTHROPIC_API_KEY`,
`CLAUDE_CODE_OAUTH_TOKEN`, `OPENAI_API_KEY`, ...) and scrim passes it through, so the agent can print
it or send it anywhere. scrim can hold the key instead, from a store or a file:

```yaml
proxy:
  credentials:
    anthropic-oauth: file:/home/me/.config/scrim/claude-oauth-token   # from `claude setup-token`
    openai-api-key: bao://kv/agents/openai#key
```

| Setting | The agent gets a placeholder in | scrim sends the key as |
| --- | --- | --- |
| `proxy.credentials.anthropic-api-key` | `ANTHROPIC_API_KEY` | `x-api-key` |
| `proxy.credentials.anthropic-oauth` | `CLAUDE_CODE_OAUTH_TOKEN` | `Authorization: Bearer` |
| `proxy.credentials.openai-api-key` | `OPENAI_API_KEY`, `CODEX_API_KEY` | `Authorization: Bearer` |
| `proxy.credentials.gemini-api-key` | `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `GOOGLE_GENERATIVE_AI_API_KEY` | `x-goog-api-key` |

Each takes an `env:`, `file:`, `cred:` or store reference. With one set, `scrim run` gives every
agent a placeholder in those variables: a string shaped like the provider's keys (`sk-ant-oat01-...`
for the OAuth token) derived from the session token with HMAC, so it differs per session, reveals
nothing about the token, and stops working when the session ends. The LLM proxy puts the real key in
the header in place of the placeholder after redaction and the guard, on the copy of the request that
leaves for the provider or the chained upstream; the chain receives the key, as it received the
agent's own key before. The key is in the redaction set, so it never reaches a model in a body.

`scrim run` also removes the variables the agent would send instead (`ANTHROPIC_API_KEY` and
`ANTHROPIC_AUTH_TOKEN` when scrim holds the OAuth token, the other two when it holds the API key). A
variable an `env:` reference names gets the placeholder too, so a launcher that exports
`CLAUDE_CODE_OAUTH_TOKEN` can keep doing so with `proxy.credentials.anthropic-oauth:
env:CLAUDE_CODE_OAUTH_TOKEN`, and one that copies it from a variable of its own
(`export CLAUDE_CODE_OAUTH_TOKEN="$MY_TOKEN"`, with `env:MY_TOKEN`) copies the placeholder: a scrim
that `scrim run` starts reads the value from the same environment, and the agent sees only the
placeholder. Without a session token the variable is removed. A scrim that already runs as a service
reads its own environment, so give it a `file:`, `cred:` or store reference instead. `--print-env`
lists the variables with `<anthropic-oauth placeholder>`; the placeholder itself is never printed.

A request whose key is not a live session's placeholder passes through unchanged, so an agent with a
key of its own keeps working. A placeholder whose credential scrim cannot read is refused with
`credential_unavailable`. A key rotated in its store is read again when scrim's configuration is
reloaded.

Claude Code sends `CLAUDE_CODE_OAUTH_TOKEN` as `Authorization: Bearer` with the OAuth beta header,
checks neither its format nor its validity, and never refreshes it (checked with Claude Code
2.1.335). Its subscription login in `~/.claude/.credentials.json` is different: the access token
expires within hours and Claude Code refreshes it with a refresh token that changes on every use, so
scrim would have to run the refresh itself and keep the new tokens from the agent. That is not
supported. Run `claude setup-token` once and give scrim the long-lived token it prints. Codex signed
in with ChatGPT (`~/.codex/auth.json`) refreshes the same way; give scrim an API key for it instead.
Both files stay readable by the agent unless the [filesystem view](#filesystem-view) hides them
(`run.fs-view-hide`).

## Corporate proxies

An inherited `HTTPS_PROXY` (or `HTTP_PROXY`, lowercase forms included) is not passed to the agent:
the agent's proxy variables point at scrim's forward proxy, as always. It becomes scrim's own
upstream proxy instead. A scrim that `scrim run` starts takes it, credentials and `NO_PROXY`
included, from the same environment, so provider and tool traffic leaves through your proxy after
redaction ([configuration.md](configuration.md#upstream-proxy)). The agent never sees the proxy's
credentials.

A scrim that already runs (a user or system service, or the background daemon an earlier `scrim
run` started) was started with its own environment and serves every session the same way. When its
upstream differs from your `HTTPS_PROXY`, or it has none, `scrim run` says so before the agent
starts, showing the proxy without credentials. Set
`network.upstream-proxy.url` in that scrim's configuration, or the proxy variables in its service
environment.

## Checking a session

Inside the agent (or a shell started with `scrim run -- bash`):

```sh test session
scrim api whoami        # agent dev via session (uid 1000, pid ...), session ..., expires ...
```

`scrim run --print-env -- claude` shows every variable, argument and file without starting
anything:

```text
preset   claude
command  claude --mcp-config=<session-dir>/mcp.json --settings=<session-dir>/claude-settings.json

set
  ANTHROPIC_BASE_URL=http://127.0.0.1:9790/anthropic   # Anthropic API through scrim's LLM proxy
  OPENAI_BASE_URL=http://127.0.0.1:9790/openai/v1      # OpenAI API through scrim's LLM proxy
  GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:9790/gemini  # Gemini API through scrim's LLM proxy
  SCRIM_API_SOCKET=/run/user/1000/scrim/api.sock       # local agent API for scrim mcp and scrim secret
  SCRIM_SESSION_TOKEN=<secret>                         # session token, bound to this process tree
  ...
```

## Tests

- `internal/run` unit tests cover the environment and arguments per preset, inherited variables
  being replaced or removed, placeholders, trust inputs and every refusal. `TestRunGeminiHome` starts
  an agent with the `gemini` preset and checks that it finds the session settings and the real
  transcript directory through `GEMINI_CLI_HOME`, that its writes there land in the real directory,
  and that the real files are unchanged and still there after the session.
- An integration test runs a small agent under `scrim run` against the fake provider behind a
  stand-in redactor and a CONNECT proxy with its own CA: the provider sees placeholders only, the
  tool call is tunnelled and trusts the session CA, the agent is identified by its session, the exit
  code comes back and the session ends.
- `TestClaudeCodeThroughScrimRun` runs the real Claude Code CLI with an empty `HOME`, a fake key and
  the fake model: it reads a file of seeded secrets with its Bash tool and calls `secrets_list`
  over the MCP server `scrim run` registered. The test asserts zero leaks under the leak checker,
  that the call was made as the session and that the task completes. It is skipped when `claude`
  is not installed. `TestCodexThroughScrimRun` does the same with the Codex CLI, whose tools sit
  behind one code-mode `exec` tool, so it has its own small Responses model: the script runs
  `exec_command` on the file, then `tools.mcp__scrim__secrets_list`.
- `internal/run/fsview_test.go` and `fsview_linux_test.go` plant decoys at `~/.aws/credentials`,
  `~/.ssh/id_ed25519` and doctl's config in a temporary home and run an agent that reads them under
  `scrim run`. With the namespace view it reads the placeholder file, `cat` of the key fails, the
  public key and other files are unchanged, unmounting fails (also from a namespace of its own), and
  the session still identifies it. `TestFSViewPasswdHome` starts the test again in a namespace with a
  temporary directory mounted over the password-database home, so a tool that ignores `HOME` is
  checked without reading the real home. The home mirror, the refusals (namespace required, helper
  that does not run) and `run.fs-view: off` as a control are covered too. The namespace tests skip
  without user namespaces unless `SCRIM_TEST_REQUIRE_USERNS=1`, which the `e2e-profiles` CI job sets.
  `TestStatusRunFSViewOnThisHost` runs on macOS in CI and checks that status lists the fallback.
- `test/fsview/apparmor-vm-test.sh` (`just apparmor-vm-test`, CI job `apparmor`) boots Ubuntu 24.04
  with AppArmor and `kernel.apparmor_restrict_unprivileged_userns=1` in qemu, on an Ubuntu kernel,
  with scrim in a user's `~/.local/bin`. Without a profile, `scrim run` with `run.fs-view: namespace`
  refuses and names the restriction and `sudo <path> install --apparmor`, `auto` falls back and says
  the same, and `scrim doctor` warns with that fix. After `scrim install --apparmor` a hidden ssh key
  is unreadable in the session; a copy of the binary elsewhere is refused with the path the profile
  covers, an unloaded profile is reported as such, `scrim uninstall --apparmor` brings the refusal
  back, and `scrim install --system` writes and `scrim uninstall --system` removes the profile for
  `/usr/local/bin/scrim`. `internal/apparmor` unit tests cover the profile and each diagnosis.
- `internal/run/network_linux_test.go` (`TestRunNetworkProxyOnly`) runs the small agent under
  `run.network: proxy-only`: its provider requests through the base URL and its tool call through
  the forward proxy work and reach the provider redacted, while dialling the tool server's address
  itself and fetching with the proxy switched off, by address or by name, fail. The same agent with
  `open` reaches them, so the failures come from the namespace. `TestRunNetworkRefusals` covers the
  refusals, and `TestRunNetworkMasksResolversAndDisplays` dials Wayland, podman and gpg-agent
  sockets planted in the runtime directory, an ssh-agent, docker API and session bus that
  `SSH_AUTH_SOCK`, `DOCKER_HOST` and `DBUS_SESSION_BUS_ADDRESS` point at, and the host's system
  bus, resolved, nscd, avahi and X11 sockets where they exist (they answer with `open` and fail
  with `proxy-only`), checks that a `getent hosts` lookup fails at once and that `DISPLAY` and
  `WAYLAND_DISPLAY` are removed. `TestLauncherSocketsList` and `TestLauncherSocketsKeep` check the
  mask list, the ssh `ControlMaster` sockets it finds under `~/.ssh` and that scrim's own paths are
  left out. `internal/fsview`
  (`TestNetworkNamespace`) covers the helper: the handed-over listener
  answers inside the namespace, another loopback listener of the host and the masked sockets do
  not. `SCRIM_TEST_RUN_NETWORK=proxy-only` runs `TestClaudeCodeThroughScrimRun` and
  `TestCodexThroughScrimRun` in the namespace. These skip without user namespaces unless
  `SCRIM_TEST_REQUIRE_USERNS=1`, which CI sets.
- These tests stand a verbatim redactor in for scrim's data plane: they test the wrapper, not the
  redactor. `TestRunPrintEnvWithRealDaemon` (in `internal/cli`, with `SCRIM_TEST_DATAPLANE`) runs
  `scrim run --print-env` against a daemon started in process with the real data plane, and
  `TestEndToEndRealDataPlane` (in `internal/daemon`) checks what the provider receives through it.
- `just e2e-tools`, `just e2e-chain` and `just e2e-session` (`test/e2e/`) run the real `scrim`
  binary and data plane, started as `scrim proxy` with temporary directories, memory state and a
  file store of generated values. They run inside `test/e2e/sandbox.sh`: unprivileged user,
  network and mount namespaces with loopback only (no request can reach a real provider or any
  other host) and their own `/etc/hosts`, so the test hosts `api.scrim.test`, `git.scrim.test`
  and `other.scrim.test` resolve to loopback addresses and are bound by name, on port 443.
  - `e2e-tools`: curl (a placeholder in a header and in a JSON body), `git clone` and `git push`
    with placeholder credentials in `~/.git-credentials` against `git http-backend` behind TLS and
    Basic authentication, Node.js `fetch` with `NODE_USE_ENV_PROXY=1` and Python `requests`, each
    under `scrim run` against TLS test APIs with a private CA (`dataplane.upstream-ca-file`). The
    APIs receive the real values, echoed values come back as placeholders, an unbound host gets
    `403 unbound_destination`, and after `scrim ca rotate` clients trusting only the previous CA,
    only the new CA, or a new session's bundle all keep working. CI runs it on GitHub-hosted
    Ubuntu with `SCRIM_E2E_REQUIRE_TOOLS=1`, so a missing client fails instead of skipping.
  - `e2e-chain`: scrim with caveman as its chained upstream (`proxy.chain.url`), caveman with its
    own HOME, data directory and port, pointed at the fake provider. caveman's stores hold
    placeholders only, placeholders survive its compression and are restored in the response, and
    every request reached the fake provider through caveman. Skipped without `caveman-proxy`
    (`SCRIM_E2E_CAVEMAN` names it).
  - `e2e-profiles` (see [cli-tools.md](cli-tools.md)) ends with the filesystem view: the real `aws`
    CLI, with `AWS_SHARED_CREDENTIALS_FILE` removed, reads the placeholder at `~/.aws/credentials`
    where a decoy sits, and `cat` of a decoy ssh key and doctl config fails.
  - `e2e-session`: Claude Code under `scrim run` with an empty `HOME` and a fake key reads a `.env`
    of seeded secrets, cats a config, runs `git diff` on a file with a key in it, calls a bound tool
    API through `HTTPS_PROXY` with `SCRIM_API_TOKEN`, and calls `secrets_list`. Every provider
    request and scrim's capture of it are checked with the leak suite's checker. Skipped without
    `claude`. `TestCodexSession` runs the same session with `codex exec` over the Responses API:
    the fake model calls whichever shell tool Codex offers (`exec_command`, `shell_command` or
    `shell`), then `secrets_list` in the `mcp__scrim` namespace tool. `SCRIM_E2E_CODEX` names the
    native `codex` binary (from the `@openai/codex` npm package, installed into a temporary
    directory), otherwise it is looked up on `PATH` and skipped when missing.
    `TestOpenCodeSession` runs it with `opencode run` on the anthropic provider: the same `bash`
    steps, `scrim_secrets_list` over MCP, and a `webfetch` of the tool API (OpenCode's own HTTPS
    through the forward proxy, trusting the session CA). A policy rule denies every provider request
    that does not come from the session, so the run only completes when OpenCode sends the session
    header. `TestOpenCodeSessionProviders` runs it on the openai (Responses API) and google
    (Gemini) providers too. `TestOpenCodeOutsideService` starts OpenCode 2's background service
    outside the session with a provider of its own, then runs `opencode run` under `scrim run` on
    the open network, on the scrim network with the service's port allowed by a rule or not, and
    from a shell in the session: no request reaches the outside provider, each one goes through
    scrim. `SCRIM_E2E_OPENCODE2` names an OpenCode 2 `opencode` (npm `@opencode/cli`).
    `SCRIM_E2E_OPENCODE` names the native `opencode` binary (from the `opencode-ai` npm package).
    `TestGeminiSession` runs it with `gemini -p --approval-mode yolo` on the Gemini API: the same
    steps through `run_shell_command`, then scrim's `secrets_list` over the MCP server
    the preset registers, with the same policy rule, so the run only completes when Gemini CLI
    sends the session header. Its user settings select Google account sign-in, and the test checks
    that the session used the API key and left the settings file unchanged. `SCRIM_E2E_GEMINI`
    names the `gemini` launcher (from the `@google/gemini-cli` npm package). CI installs the four
    agents at pinned versions into the runner's temporary directory and runs it with
    `SCRIM_E2E_REQUIRE_TOOLS=1`, then runs the four agent sessions again with
    `SCRIM_E2E_RUN_NETWORK=proxy-only`, which sets `run.network: proxy-only` for every `scrim run`
    of the suite.
    `TestGooseSession` (openai and anthropic providers), `TestCrushSession`, `TestKiloSession` and
    `TestAiderSession` run the presets for those agents: Goose and Kilo call scrim's `secrets_list`
    over the MCP server their preset registers, and Goose's openai provider and Kilo run under the
    same session-only policy rule; Crush and Aider get the `.env` in their prompt, and Aider's
    project `.env` points `ANTHROPIC_API_BASE` at a closed port, so the run only reaches the model
    through the preset's `--set-env`. `SCRIM_E2E_GOOSE`, `SCRIM_E2E_CRUSH`, `SCRIM_E2E_KILO` and
    `SCRIM_E2E_AIDER` name the binaries (release archives checked against their published sums,
    Aider from PyPI); CI installs them with the other agents.
    `TestSDKBaseURLForms` needs no agent: a Python client under `scrim run --agent generic` sends a
    `.env` of seeded secrets the way the Vercel AI SDK (`$ANTHROPIC_BASE_URL/messages`), the
    Anthropic SDKs, LangChain (`ANTHROPIC_API_URL`, `OPENAI_API_BASE`) and the Gen AI SDK build
    their URLs; every form must reach the fake model at the provider's real path, with no seed.
  - `e2e-tools` also runs `TestProxyOnlyNetwork`: real curl under `scrim run --run-network
    proxy-only` calls the tool API through `HTTPS_PROXY` (the API gets the real token, the session
    sees the placeholder) and the fake provider through the base URL (it gets the secret as a
    placeholder), while curl with `--noproxy '*'` by hostname, by the provider's address, and
    `env -i curl` all fail. The same script with `--run-network open` reaches both hosts directly. CI also runs
    the whole `TestTools` suite (curl, git over HTTPS, Node.js, Python) with
    `SCRIM_E2E_RUN_NETWORK=proxy-only`.

  Each needs unprivileged user namespaces; on Ubuntu 24.04 with AppArmor's restriction on, run
  `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` first.
- `just acceptance` (`test/e2e/acceptance`, workflow `acceptance.yaml`) runs scrim the way its
  owner does, in the same sandbox: no `scrim proxy` fixture and no memory state, but the daemon
  `scrim run` starts, on SQLite in `$XDG_STATE_HOME`, with a runtime directory of its own; a user
  configuration plus a project `.scrim.yaml`, committed as a symbolic link to a tracked file,
  with `run.project-files: ["all-keys:.env"]` and a sops store over a committed encrypted file;
  about 300 `.env` values of real shapes (multi-word names in both orders, emails, URLs, IBANs).
  A withheld provider request fails it like a leak. `TestGitWorkflow`: `git status --porcelain`
  stays empty in the session, `git stash`, `git pull --autostash`, `git checkout -b`, commit and
  push to a bare remote work, and the pushed tree is unchanged. `TestSSHGit`: `ssh -G` with the
  system configuration, git over ssh to a host on a public address through scrim's ssh-agent; the
  first connection asks, `scrim approve --always` answers, and a session on a new daemon connects
  without asking. `TestLongConversation` and `TestConversationPDF`: a real `claude -p`, about 30
  turns of pdftotext-style tables that repeat the names next to other people's, a screenshot and
  a PDF read, with zero leaks and every request answered. `TestTerminalFakeTUI` and
  `TestTerminalClaudeCode`: a full-screen program and an interactive Claude Code under a
  terminal; an egress approval raised while they run must not write into their terminal.
  `TestConcurrentSessions`: the second of two sessions keeps working after the first exits.
  `TestDaemonRestart`: a session survives a `scrim proxy` restart and no stale approval is listed.
  `TestUpgrade`: the latest published release (downloaded, checked against its `checksums.txt`)
  runs the daemon, then the new binary validates its configuration, runs against it, and takes
  over its `state.db`. A scenario that fails because of a known open bug names the branch that
  fixes it; `ACCEPTANCE_KNOWN_BUGS=1` skips those instead. The values are generated from a seed
  each test logs; `ACCEPTANCE_SEED=<seed>` repeats them. `just acceptance-apparmor` runs the
  git and ssh scenarios in the AppArmor VM above with the restriction on, before and after
  `scrim install --apparmor` (nightly and on the release pull request).

## Configuration per repository

One daemon serves every `scrim run` session of a user, whichever repository each one starts in.
The daemon runs on the user/global configuration only: the first file that exists of
`$XDG_CONFIG_HOME/scrim/config.yaml`, `~/.config/scrim/config.yaml` and `/etc/scrim/config.yaml`
([configuration.md](configuration.md#where-scrim-looks)). A daemon that `scrim run` starts (in the
background, or inside the run for `--print-env`) reads it too, never the files of the repository
that run was started in. It does take
the `SCRIM_*` variables of the environment that run was started from (except `SCRIM_CONFIG`), as any
`scrim` command does, so set daemon-wide variables in the environment every session starts from, or
in the user configuration. The exception
is files that point the run at another daemon (`admin.url` or `api.socket` set to another value
than the user configuration's): they are that daemon's configuration, as with `scrim --config
<file> proxy`, and a daemon the run starts uses them whole.

Each session gets its repository's configuration layered over that:

1. the files named by `--config` or `SCRIM_CONFIG`, when either is set (a file that is the
   user configuration itself is not read twice);
2. otherwise `.scrim.yaml` and then `.scrim.local.yaml` from the closest directory, from the one
   `scrim run` starts in up to the repository root (the first directory holding `.git`), that
   holds either. Neither the home directory nor a directory above it counts.

`.scrim.yaml` is meant to be tracked (it may be a symbolic link to a file elsewhere in the
repository) and `.scrim.local.yaml` to stay untracked, for one machine's paths. A session started
outside any repository with a config gets the user configuration alone.

`scrim run` sends the paths at mint, with the directory they are in (the repository root, or the
directory holding them outside a repository). Only `scrim run` itself may: the daemon refuses
config files from a session's token and from any process of a session, before it reads them. It
reads the files itself and refuses a path with `..`, one outside that directory (symbolic links
resolved), a directory that is not the user's, and a file that another user owns or that other users
can write. It builds the session's profile and caches it by the files' content: a session started
after a file changed gets a new profile, while running sessions keep theirs (included files are not
part of that check). What a profile serves per session:

| Repository setting | Effect |
| --- | --- |
| `stores.<name>` added | opened for the profile; its values are redacted for every session (redacting more is safe), and injected or restored only for the profile's sessions |
| `catalog.*` entries added | bind the profile's secrets, and the user configuration's, under the profile's names and placeholders, for its sessions only |
| `policy.rules-file`, `policy.default` | the repository's rules and default decide its sessions; the user configuration's rules (not the built-in ones) decide the others |
| `mcp.servers` | the brokered MCP servers of the profile's sessions |
| `proxy.chain.*` | the chain of the profile's sessions |
| files the configuration reads secrets from, and its config files | hidden from every session, like [scrim's own files](#scrims-own-files) (config files without a literal secret are shown read-only) |
| `run.*`, `log.*` | read by `scrim run` itself |

Everything else (listeners, ports, the state backend, the CA, notifiers, the admin API, redaction
settings) is daemon-wide. A repository that sets one to another value gets a warning when the
session starts, naming the setting, and the daemon keeps the user configuration's value: set it
there instead.

The daemon keeps a profile after its last session ends, and stores the paths of every set of
repository files a session named in its state. A restarted daemon reloads those profiles before it
serves a session, so a session in repository A hides repository B's secret files and redacts B's
values even when no B session has run since the restart. Between B's sessions its values are
redacted but bound to nothing: no session can have them injected or restored. The daemon checks the
files every 30 seconds: a changed file rebuilds the profile (running sessions keep theirs), and a set
whose files went away is forgotten and deleted from the state.

By default the repository's configuration wins over the user configuration for its sessions, policy included:
a repository's `policy.default` and rules replace the user's (only the built-in rules stay), so they
can be looser, and its `run.*` settings, `mcp.servers` and `proxy.chain.*` apply to its sessions.
An agent in a session can edit the repository's files (a `.scrim.yaml` or `.scrim.local.yaml` that
did not exist when the session started, or a tracked one it changes in another checkout), and the
next `scrim run` in that repository uses them. Review changes to them like code, or lock what a
repository must not change with `enforce` in the user (or system) file
([configuration.md](configuration.md#enforcing-settings)): `enforce: [policy]` keeps every
repository's rules and default out, and a repository file that sets a locked key gets a warning at
session start naming it. When a
repository's policy is looser than the user's (a looser default, a rule that allows, or a user rule
that stops applying), `scrim run` says so in one line at start:

```text
scrim run: session configuration: this repository's policy replaces yours for its sessions and is looser: ...
```

A repository can add stores and catalog entries but not redefine the user configuration's: a store
or catalog entry of the same name defined differently, or a placeholder another entry declares,
refuses the session with an error naming it. So do two repositories whose running sessions define
the same store or entry differently; give one of them another name. Values share one data plane
snapshot, so the references and placeholders of profiles in use must not collide; a profile without
sessions sends its values under a store name of its own and collides with nothing.

`scrim status` lists the profiles the daemon knows (Session configurations) with their files, sessions,
what each adds and its warnings. Profile rules that name the session are decided by the control
plane, which verifies the session's token: while a repository with its own rules has a session
running, every request that a rule of the user configuration decides takes that round trip.

## Which scrim serves the run

With neither `admin.url` nor `api.socket` set, `scrim run` looks for this user's daemon (its admin
socket, `admin.sock` in the [runtime directory](running.md#runtime-directory), which is
`$XDG_RUNTIME_DIR/scrim`, or `$TMPDIR/scrim-<uid>` without `$XDG_RUNTIME_DIR`), then for the
system service's agent API at `/run/scrim/api.sock`
([service.md](service.md#how-agents-find-the-service)). With either setting
given it skips the system service and asks only the daemon behind `admin.url` (by default this
user's admin socket). When one runs, the agent uses it and it keeps running after the
agent exits; a system service that does not answer or is not ready is an error.

When none runs, `scrim run` starts one in the background (`scrim proxy` on the user/global
configuration, with the run's setting flags and environment but not `--config` or `SCRIM_CONFIG`;
the repository's files reach each session at mint, see
[Configuration per repository](#configuration-per-repository)), detached from the terminal, waits
until its data plane is ready and logs it to
`$XDG_STATE_HOME/scrim/run-daemon.log`. Every later `scrim run` of the user shares it, and it keeps
running while any of their sessions is open: the run that started it returns to the shell when its
agent exits, and the other sessions carry on. Once the last session has ended it exits after
`run.daemon-idle-timeout` (30 seconds), so the next `scrim run` starts the installed version. Before
its first session the timeout counts from when its data plane is ready, so a slow start does not
stop it. Runs
started at the same moment start one daemon between them. `scrim run --print-env` mints no session:
a daemon it has to start runs in its own process and stops when it has printed the plan.
`scrim proxy` started by hand stops such a background daemon when it has no session left, or waits
for one that is already exiting, until it has exited, so its listeners and state file are free; it
refuses while the daemon still serves a session. A `scrim run` started meanwhile waits for the new
daemon instead of starting another. A `scrim run` that finds a daemon still starting waits until it
is ready, and one that finds a daemon on its way out waits for it to exit and then uses or starts the
next one. That includes a background daemon that stops after the run found it and before its
session is minted, by its idle timeout or because `scrim proxy` takes its place.

When the daemon runs another version than the `scrim` you start, `scrim run` says so before the
agent starts:

```text
scrim run: the scrim daemon (pid 4242) runs version 3.0.1 and this scrim is 3.0.2: 3.0.2 takes over once every scrim run session using that daemon has ended
```

A daemon run by `scrim proxy` or a service never exits on its own; the line then asks you to restart
it. A daemon of another major version is refused instead. While the agent runs, `scrim run` checks
the daemon every 15 seconds. When it stops answering (the agent's model and tool requests fail
until it is back) and when it answers again, `scrim run` records the time and says so with its
other held lines once the agent exits.

## Limitations

- With `run.network: open` (the default on macOS, and on Linux hosts without unprivileged user
  namespaces) the wrapper relies on the agent honouring the variables and arguments it is given. It
  does not stop an agent that ignores them; the `scrim` and `proxy-only` networks (Linux), the
  transparent, managed-settings and Kubernetes modes enforce. See [Agent network](#agent-network)
  for what they leave open.
- Claude Code on Bedrock, Mantle, Claude Platform on AWS, Foundry and Vertex needs a
  [provider route](providers/README.md); Claude on Google Cloud operated by Anthropic is refused.
- Codex with a custom `model_provider` in its configuration talks to that provider's own base URL,
  which `scrim run` does not change; it warns when the top level of the configuration or a `-c`
  option selects one, not when a `--profile` does. Codex signed in with a ChatGPT account calls the Responses
  API on `chatgpt.com` through the forward proxy, which routes it to the LLM proxy
  (`proxy.upstream.chatgpt`); other ChatGPT backend paths, and everything on `ab.chatgpt.com`
  (`proxy.upstream.chatgpt-ab`), are forwarded with the whole body redacted as generic JSON.
- Codex tries the Responses API over WebSocket first. The LLM proxy serves it and redacts every
  message ([limitations](limitations.md#how-traffic-reaches-scrim)); when the provider refuses the
  handshake, its answer reaches Codex, which falls back to HTTPS requests.
- Bulk catalog entries (`prefix` with `template`) need a store listing and are not exported as
  placeholders by `scrim run` yet; entries from configuration and catalog files are.
- The session token is added to the redaction set when it is minted, so an agent that prints its
  environment does not send it to the model. Tokens of the `scrim_st_` shape minted by another scrim
  are not matched by a pattern rule yet.
- Codex's update checks and plugin downloads (`github.com`) go through the forward proxy as tool
  traffic.
- Gemini CLI: Google account sign-in, Compute and Cloud Shell credentials and Vertex AI mode are
  not served ([Gemini CLI](#gemini-cli-gemini)); the session uses a Gemini API key, and requests in
  the other modes end at scrim. Changes Gemini CLI makes to `settings.json` during a session, and
  files it creates at the top of `~/.gemini` (a first run's `projects.json` or `installation_id`),
  stay in the session directory and are removed with it; a file it replaces by renaming over the
  link is not updated either. Entries inside the linked directories, such as transcripts under
  `tmp/`, are the real ones. On Windows the session home needs symbolic links (Developer Mode),
  and `scrim run` refuses to start Gemini CLI without them.
- Gemini CLI keeps your Google account tokens in `~/.gemini/oauth_creds.json`, or encrypted in
  `gemini-credentials.json` or the system keychain. The session does not use them, but the agent's
  own tools can read the files like any other in your home; hide the first with
  `run.fs-view-hide` (`.gemini/oauth_creds.json`) when the agent does not need it. With Gemini
  CLI's environment variable redaction on (`security.environmentVariableRedaction.enabled`), its
  shell commands lose the proxy variables, whose URL carries the session, and reach the network
  around scrim under `run.network: open`. An editor that starts Gemini CLI over the
  Agent Client Protocol (`--acp`) can give it a base URL of its own.
- OpenCode's managed configuration (`/etc/opencode` on Linux, `/Library/Application Support/opencode`
  and managed preferences on macOS) ranks above `OPENCODE_CONFIG_CONTENT`. A provider base URL or
  `enabled_providers` set there is not changed by `scrim run`.
- Brokered MCP servers are registered for Claude Code, Codex, OpenCode and Gemini CLI; another agent can run
  `scrim mcp bridge <name>` as an MCP server itself, with `SCRIM_API_SOCKET` and
  `SCRIM_SESSION_TOKEN` in its environment.
- OpenCode is limited to its `anthropic`, `openai` and `google` providers in the session.
  `enabled_providers` in a project's `opencode.json` or `.opencode/opencode.json` is not read, so the
  session's narrowed list replaces it. scrim's
  cloud provider routes (Bedrock, Vertex, Foundry) are not wired to OpenCode's providers for them.
- Runtimes with their own trust stores that read none of the variables above (Java, for one) do not
  trust scrim's CA inside the session.
- Provider keys by reference cover API keys and the token of `claude setup-token`, not Claude Code's
  subscription login or Codex's ChatGPT sign-in, which refresh their tokens. A Gemini key sent as
  the `key=` query parameter is not replaced; Gemini clients that send `x-goog-api-key` work,
  Gemini CLI's model requests among them. Gemini CLI's voice transcription sends its key as `key=`
  directly to Google and does not work with the key held by scrim.
- A session's chain choice reaches only requests that carry its token; Codex's base-URL requests
  take `proxy.chain.url`.
