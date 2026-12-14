# Gateways and context proxies

How scrim works next to an LLM gateway or a context-compression proxy. There are three ways:

- **scrim in front, the gateway chained behind it.** The agent talks to scrim, scrim redacts and
  sends the request to the gateway instead of the provider, and restores placeholders in the reply
  (`proxy.chain.url`, [run.md](run.md#chained-proxies)). The gateway sees placeholders in place of
  secret values; the provider key is the exception (see [Headroom](#headroom)). This needs no code
  on either side. [Headroom](#headroom) is the worked example.
- **The gateway calls scrim as a guardrail.** With `gateway.enabled` on, scrim serves LiteLLM's
  Generic Guardrail API, Portkey's webhook guardrail and agentgateway's guardrail webhook
  ([Guardrail endpoint](#guardrail-endpoint)). The gateway needs configuration only.
- **A gateway plugin calls scrim.** A plugin you write sends text to scrim's `POST /v1/redact` and
  forwards the redacted copy ([Calling /v1/redact from a gateway](#calling-v1redact-from-a-gateway)),
  for gateways whose format scrim does not serve.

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

## Guardrail endpoint

With `gateway.enabled` on, scrim listens on `gateway.listen` (`127.0.0.1:9799`) for the guardrail
calls of three gateways. Off, the default, nothing listens. Each string in a guardrail request
goes through the same redactor and guard as a provider request, and scrim answers with the
gateway's own payload, secret values replaced by placeholders:

| Gateway | Path | What scrim redacts | What the gateway forwards |
| --- | --- | --- | --- |
| [LiteLLM](#litellm) | `/beta/litellm_basic_guardrail_api` | `texts`, `tool_calls`, `structured_messages`, `tools` | the texts and tool calls scrim returns |
| [Portkey](#portkey) | `/portkey` | every string of `request.json` (or `response.json` on an output guardrail) | the body scrim returns, whole |
| [agentgateway](#agentgateway) | `/request`, `/response` | the `content` of each message or choice | the masked messages |

scrim does not restore placeholders on the way back: the gateway's agents see them where the value
was, and a reply that quotes a placeholder keeps it.

### Who may call it

A gateway is identified in one of three ways, and may only have text redacted:

- **A token of its own**, `gateway.callers.<name>.token`, sent as `Authorization: Bearer <token>`
  or `x-api-key: <token>`. It is a reference (env:, file:, cred: or a store reference), never a
  literal, of at least 16 bytes; scrim compares it in constant time with every caller's token, and
  it joins the redaction set like scrim's other credentials. The audit names the caller
  `gateway:<name>`.
- **A Kubernetes service account token**, as on the edge listener, with
  `identity.kubernetes.enabled` ([identity.md](identity.md#kubernetes-service-accounts)).
- **A client certificate**, when `gateway.tls.*` serves TLS and `identity.client-certificates` is
  on ([identity.md](identity.md#client-certificates)). A gateway that presents none falls back to
  its token.

There is no unauthenticated mode. scrim does not start with `gateway.enabled` on and none of the
three configured, nor with a non-loopback `gateway.listen` and no `gateway.tls.cert-file`:

```yaml
gateway:
  enabled: true
  listen: 127.0.0.1:9799
  callers:
    litellm:
      token: cred:gateway-litellm      # at least 16 bytes
```

Create the token with `openssl rand -hex 32`, store it under the reference, and give the gateway
the same value. For a gateway on another host, serve TLS with a certificate it trusts:

```yaml
gateway:
  enabled: true
  listen: 0.0.0.0:9799
  tls:
    cert-file: /etc/scrim/gateway.crt
    key: file:/etc/scrim/gateway.key
```

### Limits and failures

Every failure after the caller is identified is answered with the gateway's block answer, never
with the text: the redactor or guard refusing, a body over `gateway.max-body-size` (8 MiB), a
single text over 3 MiB, `gateway.timeout` (10 s), the per-caller rate limit
`ratelimit.gateway.*` (1200 per minute, burst 200), and a body that does not parse. A refused
caller gets `401` with the block answer in the body. The answers below block only if the gateway
is set to fail closed, which each section gives.

A guardrail call that replaced values or failed is audited as `tool.redact` under the caller, with
the number of values replaced and their references; a refused or rate-limited caller as
`tool.gateway`. No entry holds a value or a token.

Because a gateway learns whether a string it sends is a known value, the rate limit is what keeps a
caller from testing guesses quickly. Lower it for a gateway that serves few requests.

### LiteLLM

LiteLLM's [Generic Guardrail API](https://github.com/BerriAI/litellm-docs/blob/main/docs/adding_provider/generic_guardrail_api.md)
posts to `<api_base>/beta/litellm_basic_guardrail_api` and sends `api_key` as `x-api-key`:

```yaml
guardrails:
  - guardrail_name: scrim
    litellm_params:
      guardrail: generic_guardrail_api
      mode: [pre_call, post_call]
      api_base: http://127.0.0.1:9799
      api_key: os.environ/SCRIM_GATEWAY_TOKEN
      default_on: true
      unreachable_fallback: fail_closed   # the default
      fail_on_error: true                 # the default
```

To fail closed, keep `unreachable_fallback: fail_closed` and `fail_on_error: true`, both defaults.
`fail_on_error: false` lets any request through when scrim answers an error or a `401`. scrim's
`BLOCKED` answer blocks either way.

scrim returns the redacted texts, tool call arguments, structured messages and tool definitions.
With `post_call` on a streamed reply, LiteLLM drops text changes unless
`streaming_transform_mode: incremental_diff` is set; a guardrail failure still blocks. Images are
not redacted.

### Portkey

Portkey's [webhook guardrail](https://portkey.ai/docs/product/guardrails/bring-your-own-guardrails)
posts the request and takes a verdict and, when the text changed, the whole replacement body. In an
inline config:

```json
{
  "input_guardrails": [
    {
      "deny": true,
      "default.webhook": {
        "webhookURL": "http://127.0.0.1:9799/portkey",
        "headers": { "Authorization": "Bearer <the gateway's token>" },
        "failOnError": true,
        "timeout": 5000
      }
    }
  ]
}
```

In the Portkey app, turn on **Fail on Error** on the webhook check and **Deny** on the guardrail.
Without `failOnError`, a webhook that errors or does not answer within `timeout` (3000 ms by
default) passes the request; without `deny`, a failed verdict is reported and the request still
goes out. A self-hosted Portkey gateway reaches a webhook on a private address only when the host
is in `TRUSTED_CUSTOM_HOSTS` (loopback is trusted when the variable is unset). The token sits in the
config, so keep that config out of the agents' reach.

As an output guardrail (`output_guardrails`), scrim rewrites `response.json` the same way.

### agentgateway

agentgateway's [guardrail webhook](https://github.com/agentgateway/website/blob/main/content/docs/standalone/latest/documentation/llm/prompt-guards/webhooks.md)
posts the messages to `/request` and the reply's choices to `/response`, and replaces their text
with what scrim returns:

```yaml
llm:
  models:
  - name: gpt-4o
    provider:
      openAI: {}
    params:
      apiKey: "$OPENAI_API_KEY"
    guardrails:
      request:
      - webhook:
          target:
            host: 127.0.0.1:9799
            policies:
              backendAuth:
                key: "$SCRIM_GATEWAY_TOKEN"
        failureMode: failClosed   # the default
      response:
      - webhook:
          target:
            host: 127.0.0.1:9799
            policies:
              backendAuth:
                key: "$SCRIM_GATEWAY_TOKEN"
```

`backendAuth.key` sends the token as `Authorization: Bearer`. Keep `failureMode: failClosed`, the
default, and never set the webhook's `action: audit`, which only logs scrim's answer and forwards
the original text.

agentgateway's webhook carries each message's role and text, not tool call arguments or images:
a value in an earlier tool call's arguments reaches the provider. Use LiteLLM or Portkey, or scrim
in front ([run.md](run.md)), when agents send tool calls through the gateway.

### Tested versions

`TestGatewayLiteLLM`, `TestGatewayAgentgateway` and `TestGatewayPortkey` run LiteLLM v1.113.4,
agentgateway v1.8.1 and the Portkey gateway 1.15.2 in rootless podman in front of scrim's fake
provider, and check that the provider receives placeholders only, that a wrong token and a stopped
scrim block the request, and that no value reaches the gateway's logs.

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

## Fail closed with a plugin

For the [guardrail endpoint](#guardrail-endpoint), each gateway's section above gives the settings
that make it block when scrim answers a block or does not answer.

Gateway hooks let traffic through when a guardrail errors or times out, unless told otherwise. A
plugin or adapter that calls `/v1/redact` must fail the request when scrim answers an error, and the
gateway must be set to stop on that failure:

| Gateway | Setting |
| --- | --- |
| [ContextForge](https://github.com/IBM/mcp-context-forge/blob/main/docs/docs/using/plugins/index.md) | Set `plugin_settings.fail_on_plugin_error: true`, and run the plugin in `mode: sequential` without `on_error: ignore`. With the default `false`, a plugin in `transform` mode lets errors through. |
| [LiteLLM](https://github.com/BerriAI/litellm-docs/blob/main/docs/proxy/guardrails/custom_guardrail.md) | A custom guardrail that calls the socket raises an exception when scrim answers an error; it must not return the original text. |
