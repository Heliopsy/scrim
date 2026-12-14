# Gateways and context proxies

How scrim works next to an LLM gateway or a context-compression proxy. There are two ways today:

- **scrim in front, the gateway chained behind it.** The agent talks to scrim, scrim redacts and
  sends the request to the gateway instead of the provider, and restores placeholders in the reply
  (`proxy.chain.url`, [run.md](run.md#chained-proxies)). The gateway sees placeholders in place of
  secret values; the provider key is the exception (see [Headroom](#headroom)). This needs no code
  on either side. [Headroom](#headroom) is the worked example.
- **The gateway calls scrim.** A gateway plugin sends text to scrim's `POST /v1/redact` and
  forwards the redacted copy ([Calling /v1/redact from a gateway](#calling-v1redact-from-a-gateway)).
  This needs a plugin or adapter on the gateway's side that you write and run.

scrim does not serve any gateway's guardrail or webhook protocol (LiteLLM's Generic Guardrail API,
Portkey's webhook guardrail, agentgateway's webhook), nor `/v1/redact` over plain HTTP.

## Order matters

Whatever sits between the agent and scrim sees the request before it is redacted. Put scrim first:
agent, then scrim, then the gateway, then the provider. A tool that starts the agent itself and
points its base URL at its own proxy puts itself first, ahead of scrim. scrim refuses
`scrim run -- caveman claude` for that reason, but it does not know every such launcher.

## Headroom

[Headroom](https://github.com/headroomlabs-ai/headroom) compresses agent context in a local proxy,
`headroom proxy`, on `127.0.0.1:8787` by default. Behind scrim it receives redacted requests only.

Start Headroom on its own, not through `headroom wrap`:

<!-- docs-test: skip: needs Headroom installed -->

```sh
headroom proxy
```

Point scrim's chain at it:

```yaml
proxy:
  chain:
    url: http://127.0.0.1:8787
    on-unavailable: fail     # the default: refuse requests while Headroom is down
```

Then start the agent through scrim as usual, for example `scrim run -- claude`. scrim appends the
request path to the chain URL, so Headroom gets `/v1/messages`, `/v1/chat/completions`,
`/v1/responses` and the Gemini `generateContent` paths and routes them to its own upstreams
(`--anthropic-api-url`, `--openai-api-url`, `--gemini-api-url`). Requests to the cloud provider
routes (Bedrock, Vertex, Foundry) and to self-hosted model routes are never chained
([providers/README.md](providers/README.md)). One session can skip Headroom with
`scrim run --no-chain`.

Before relying on it:

- **Do not use `headroom wrap`.** `headroom wrap claude` (and the other `wrap` targets) sets the
  agent's base URL to Headroom, so Headroom sees every request before scrim redacts it, secrets
  included. scrim does not detect this, under `scrim run` or outside it. Run `headroom proxy` and
  let scrim chain to it.
- **Compression can cut placeholders.** Lossy compression can drop or split a placeholder, for
  example the `agent-90` profile, which forces Headroom's Kompress compressor at a 10% keep ratio.
  This leaks nothing, since the value never reached Headroom, but the model loses the reference,
  and a placeholder that comes back split is not restored in the reply. Headroom's default
  `coding` profile is lossless first, with a lossy fallback; test the profile you use.
- **Headroom receives the real provider key** when scrim holds it (`proxy.credentials.*`, see
  [run.md](run.md#provider-keys-by-reference)). scrim puts the key in place of its placeholder
  before the chain, as the agent's own key would travel, because Headroom forwards it to the
  provider. Keep Headroom on loopback, its default. scrim has no setting for a header toward the
  chain, so a Headroom that requires `HEADROOM_PROXY_TOKEN` refuses scrim's requests.

To check what Headroom receives, start it with `--log-messages` and watch its live feed: secret
values appear as placeholders.

## Calling /v1/redact from a gateway

`POST /v1/redact` on the [local agent API](agent-tools.md#local-agent-api) runs text through the
same redactor and guard as a provider request:

- Body: raw bytes, `Content-Type` empty or `application/octet-stream`, up to 3 MiB. Larger text is
  refused, never passed through.
- Answer: `200` with `{"text": "...", "replacements": N}`. On any failure (no snapshot applied, a
  redactor error, a guard that withholds) it answers an error with code `unavailable` or `invalid`
  and returns none of the text.
- The caller must be a known agent; no scope is needed ([identity.md](identity.md#scopes)). A call
  that replaced values or failed is audited as `tool.redact` under the gateway's agent, not under
  the end user the gateway serves.
- Placeholders are not restored on the way back. Replies that go through the gateway keep them,
  unlike replies through scrim's own proxy.

Send the text the model will see (message contents, tool results) field by field and put each
answer back in its place, so the payload the gateway forwards keeps its shape.

A gateway can reach the route in two ways.

### Unix socket, same host

The API listens on a Unix socket only ([agent-tools.md](agent-tools.md#running-the-agent-api)).
Callers are identified by the socket's peer credentials, so a gateway process running as its own
user must be mapped to an agent, and the socket opened to its group:

```yaml
api:
  permissions: "0660"
  group: llm-gateway        # scrim's user must be a member
identity:
  peers:
    gateway: "user:litellm"
```

Without `identity.peers`, only the user scrim runs as is known ([identity.md](identity.md)). A
gateway in a container on the same host is seen with the user ID its user namespace maps it to,
usually not a mapped one, and is then refused. A request from the gateway's user:

<!-- docs-test: skip: needs a running scrim and a gateway user mapped in identity.peers -->

```sh
printf 'text with a secret value' | curl --silent --unix-socket "$XDG_RUNTIME_DIR/scrim/api.sock" \
  -H 'Content-Type: application/octet-stream' --data-binary @- http://scrim/v1/redact
```

The system service listens on `/run/scrim/api.sock` instead.

### TLS edge listener, central scrim

A central scrim (for example the Helm chart's central mode, [kubernetes.md](kubernetes.md)) serves
`/v1/redact` on its edge listener (`edge.listen`): HTTP/1.1 over TLS 1.3 with a certificate from
the edge CA. A gateway pod presents its Kubernetes service account token as
`Authorization: Bearer <token>`, or a client certificate when `identity.client-certificates` is on
([edge-forwarder.md](edge-forwarder.md#the-channel)). A static API key is not accepted.

## Fail closed

Gateway hooks let traffic through when a guardrail errors or times out, unless told otherwise. A
plugin or adapter that calls scrim must fail the request when scrim answers an error, and the
gateway must be set to stop on that failure:

| Gateway | Setting |
| --- | --- |
| [Portkey](https://portkey.ai/docs/product/guardrails/bring-your-own-guardrails) | Turn on **Fail on Error** (`failOnError: true` in an inline config) on the guardrail check, and **Deny** on the hook. Without it, a webhook that does not answer within its timeout (3000 ms by default) passes the request. A self-hosted gateway reaches a webhook on a private network only when it is listed in `TRUSTED_CUSTOM_HOSTS`. |
| [ContextForge](https://github.com/IBM/mcp-context-forge/blob/main/docs/docs/using/plugins/index.md) | Set `plugin_settings.fail_on_plugin_error: true`, and run the plugin in `mode: sequential` without `on_error: ignore`. With the default `false`, a plugin in `transform` mode lets errors through. |
| [LiteLLM](https://github.com/BerriAI/litellm-docs/blob/main/docs/proxy/guardrails/custom_guardrail.md) | A custom guardrail that calls the socket raises an exception when scrim answers an error; it must not return the original text. |

Portkey's webhook guardrail posts a JSON description of the request and expects a verdict and,
for a change, the whole replacement body. scrim does not speak that format, so the webhook has to
be an adapter you run next to scrim that calls `/v1/redact` for each text field. The same holds
for a ContextForge external plugin and a LiteLLM custom guardrail.
