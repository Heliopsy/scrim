# scrim-llm

The LLM proxy of the scrim data plane (design D2 to D5, D8, D12). Agents point their provider base
URL at it, or reach it through the forward proxy. Every request body is redacted on its raw bytes
and checked by an independent guard before it leaves; responses, streamed or not, get their
placeholders resolved only where the restore policy allows. Anything that cannot be made safe is
refused with a documented error and nothing reaches the provider.

Spec: `openspec/specs/llm-proxy`, plus the base-URL and forward-proxy parts of
`specs/interception`, `specs/redaction` (restore side) and `specs/performance`.

## What it does

- **Listeners.** TCP and Unix socket (mode 0600), HTTP/1.1 and HTTP/2 prior knowledge on the same
  port, graceful shutdown. `LlmIntercept` (feature `intercept`) plugs into `scrim-toolproxy` so
  provider hosts reached through `HTTPS_PROXY` take the same path.
- **Routing.** By path prefix on whole segments or by provider host for forward-proxy traffic.
  Default routes (`config::default_routes`): `/anthropic` (`api.anthropic.com`), `/openai`
  (`api.openai.com`), `/gemini` (`generativelanguage.googleapis.com`), and `/chatgpt` and
  `/chatgpt-ab` (`chatgpt.com`, `ab.chatgpt.com`, Codex signed in with a ChatGPT account). A
  route's `provider` is `anthropic`, `openai`, `gemini`, `bedrock` or `vertex`, and the API
  follows from the method and path: Anthropic Messages (and `count_tokens`), OpenAI Chat
  Completions, OpenAI Responses (and `/responses/compact`, and the ChatGPT backend's
  `/backend-api/codex/responses`), Gemini `generateContent`, `streamGenerateContent` (SSE with
  `alt=sse`, otherwise a streamed JSON array framed element by element) and `countTokens`, Amazon
  Bedrock (Anthropic bodies on `/model/{id}/invoke`, `/invoke-with-response-stream` and
  `/count-tokens`, Converse on `/converse` and `/converse-stream`, streams in the binary event
  stream framing of `eventstream`), and Vertex AI (Anthropic bodies on `:rawPredict` and
  `:streamRawPredict`, Gemini on `publishers/google/models/*`). Other paths on a route are
  forwarded with the whole body redacted and the response passed through.
- **Upstream.** Pooled hyper client, rustls with webpki and/or native roots plus an optional extra
  CA bundle, ALPN `h2` and `http/1.1`, through the upstream proxy in force
  (`scrim-upstream-proxy`) when one is set. Without route authentication the agent's own
  `authorization`, `x-api-key` and `x-goog-api-key`, and on a Gemini route the `key` and
  `access_token` query parameters, pass through untouched; hop-by-hop headers are dropped and
  `accept-encoding` is set to `identity` so responses can be restored.
- **Cloud provider routes** (`auth`, `token`). A route with `auth` drops whatever authentication
  the agent sent and authenticates the redacted request itself, toward its own upstream only, with
  credentials named by store reference: `aws-sigv4` (Bedrock, Bedrock Mantle, Claude Platform on
  AWS), `header` (a static key such as `x-api-key` or `Authorization: Bearer`),
  `google-service-account` and `google-metadata` (Vertex AI), and `entra-client-secret`
  (Microsoft Foundry). OAuth access tokens are minted and cached until shortly before they expire.
  A reference whose value is not in the snapshot fails every request on the route with
  `credential_unavailable`.
- **Request head** (`head`). Every other header value, every path segment and every query key and
  value is redacted on its raw bytes and again percent-decoded (`+` as a space in the query), and
  re-encoded where it changed. Placeholders in header values leave in percent form
  (`%E2%9F%A6scrim:...%E2%9F%A7`), so values stay visible ASCII. The guard checks the exact request
  line and header block plus the decoded target; a value it cannot repair in place (a header
  name) refuses the request. Response headers are returned as sent, nothing restored in them.
- **Request side.** The codec parses the body with a strict span scanner (no re-serialisation) and
  lists byte-stable spans: allowlisted configuration (`model`, `max_tokens`, `stream`, ...),
  thinking text and signatures, redacted thinking, `encrypted_content`, reasoning items, and base64
  or `data:` binary parts. The redactor runs over every other byte, so unknown fields are redacted
  by default. The guard then scans the complete outgoing bytes, spans included.
- **Binary parts.** Under the snapshot's `BinaryPolicy::Scan` (the default) each binary part is
  decoded and the redactor and the guard run over its bytes and the text it carries (the `binary`
  module: image metadata, PDF streams and strings, SVG, gzip and ZIP entries). A match refuses the
  request with `secret_in_binary`; a part that cannot be decoded within the bounds refuses it with
  `unscannable_content`. Text documents (`text/plain` file parts and the like) are redacted and
  encoded again. `Block` refuses any binary part, `Pass` forwards them unscanned.
- **Remote attachments.** The codecs also list the attachments a request only references (image
  and document URLs, provider file IDs, storage locations). Under `RemoteMode::Inline` (the
  default) the `remote` module fetches each URL through the upstream proxy, from public addresses
  only unless allowed, splices it into the body in the provider's inline form and the body is
  prepared again, so the binary policy applies to it. File IDs pass only when the upload was
  scanned on the same route; anything else that cannot be fetched refuses the request with
  `remote_attachment`.
- **Response side.** SSE events are framed without copying, and each content block keeps at most
  `max_len - 1` held bytes for a placeholder split across events. Text resolves under the display
  policy, tool arguments under the per-tool policy (`ToolMode::Buffered` hands the policy complete
  arguments). Thinking, reasoning, signatures and encrypted content pass byte-identical.
  Credential-class values are never restored, whatever the policy says. `*.done` events and final
  snapshots get the same resolution as their deltas. Bedrock streams (`application/vnd.amazon.eventstream`)
  are framed by `eventstream` and each event is restored and re-framed with fresh CRCs.
- **WebSocket** (`websocket`). A WebSocket handshake on a route is served by terminating the
  socket on both sides: the handshake passes the gate, route credentials and head checks, scrim
  opens its own HTTP/1.1 WebSocket to the provider (no extensions, its own key, the agent's or
  the route's credentials) and answers `101` only after the provider did. Each client message is
  reassembled (bounded by `max-request-body`), planned per protocol (`WsApi`: OpenAI Realtime,
  also Azure OpenAI Realtime and Voice Live on a Foundry route, Responses WebSocket mode, Gemini
  Live on Gemini and Vertex routes, or generic), redacted and guarded; a message that cannot be made safe
  is never forwarded and closes the connection. Each message uses the snapshot in force, with the
  gate asked again when it changed. Provider messages go through the API's stream codec as one
  SSE event each. The forward proxy and transparent listeners hand WebSocket handshakes to
  provider hosts through with their upgrade intact.
- **Capture mode.** `<ms>-<seq>-<route>.request.{json,body}` and `.response.{json,body}` in a
  directory that must be mode 0700. Bodies are post-redaction and byte-identical to what left;
  header values outside a short allowlist are `[masked]`. Retention sweep included.
- **Chaining.** A route can send the redacted request to a chained upstream (a context-compression
  proxy such as caveman) with `on-unavailable: fail` (default) or `direct`.
- **Metrics** (`metrics`). `Proxy::with_metrics` records requests, refusals, added latency,
  redaction hits, guard repairs, restore counts and upstream status per route into an
  `LlmMetrics`, with `scrim-metrics` primitives; without it nothing is measured. Labels are route
  names, codecs, refusal codes and fixed enumerations, never request content.

## Contracts

The redaction engine sits behind traits in `engine`, delivered in a `Snapshot` that is swapped
atomically (`SnapshotCell`); a request uses one snapshot from start to end.

| Trait | Provided by | Job |
| --- | --- | --- |
| `Redactor` | `scrim-redact` | known values and variants to placeholders, on raw bytes |
| `Guard` | `scrim-redact` | independent check of the exact outgoing bytes, repair or refuse |
| `Placeholders` | `scrim-redact` | placeholder syntax (find, partial prefix) and resolution |
| `RestorePolicy` | `scrim-policy` (`LlmRestorePolicy`) | per site and tool: resolve or keep; complete tool calls restored escaped (`restore_tool_input`) |
| `RequestGate` | data plane binary | per request: forward with a restore policy for its caller, or refuse |
| `AuditSink` | data plane binary | metadata-only events, non-blocking |

`Snapshot::gate` runs before the body is read, with the route, provider, headers and request
extensions (a Unix socket listener attaches `server::UnixPeer`, the kernel's peer credentials). It
may wait (an approval). `Admission::Forward` carries the restore policy for that request's
response; `Admission::Deny` answers `policy_denied`. The `x-scrim-session` header
(`SESSION_HEADER`) is for the gate and never forwarded.

When a tool call's arguments are complete (buffered calls, `ToolMode::Buffered`, and every call of
a non-streamed response), the proxy offers them to `RestorePolicy::restore_tool_input`, which may
restore them itself with each value escaped for where it lands. The `Placeholders` it gets resolve
display values only, so a policy cannot restore a credential. Thinking and signatures are never
offered.

Feature `redact` provides the production engine: `core::CoreEngine` wraps a built
`scrim_redact::Snapshot` and hands out the `Redactor`, `Guard` and `Placeholders` adapters (the
data plane binary uses it). Its `Guard` adapter calls `scrim_redact::Guard::check`, so the core's
verdict cache (clean segments of earlier bodies, kept per snapshot) and the transform decoders the
snapshot's `TransformConfig` switches on apply to every request; see the scrim-redact README.
A `Snapshot` may carry its own `routes`, so a request takes its route and its dictionary from one
version; `SnapshotCell::from_source` lets an embedder publish one
bundle for several engines. The `test-util` feature provides fakes (`testing::Fixture`) with fault
injection, a stand-in fallback detector and a recording fake upstream.

## Errors

Generated responses carry `x-scrim-error: <code>` and a provider-shaped error body (Anthropic,
OpenAI, or a `google.rpc.Status` on Gemini routes). 422 is the redaction-failed status.

| Code | Status |
| --- | --- |
| `malformed_body`, `redactor_failed`, `guard_failed`, `guard_refused`, `unscannable_content`, `secret_in_binary`, `remote_attachment` | 422 |
| `not_ready` (with `Retry-After: 1`), `credential_unavailable` (a route's `auth` reference has no value) | 503 |
| `no_route` | 404 |
| `body_too_large` | 413 |
| `unsupported_encoding` (compressed request body) | 415 |
| `chain_unavailable`, `upstream_unavailable`, `attachment_unavailable` | 502 |
| `capture_failed` | 500 |
| `policy_denied` (the request gate refused it) | 403 |
| `upgrade_unsupported` (a protocol upgrade other than a WebSocket handshake, refused before anything else) | 501 |

On an open WebSocket a refusal is an `error` event (`{"type":"error","error":{"type":"scrim_error",
"code":...}}`) and a close frame: 1008 for every redaction, guard, binary policy and gate failure,
1009 for a message over `max-request-body`, 1013 when values or route credentials are not loaded,
1014 when the provider or the chained upstream failed, 1011 when capture failed. Gemini Live has no
error event: its client gets only the close frame.

## Use

```rust,ignore
let snapshots = Arc::new(SnapshotCell::new());       // filled from the control plane
let proxy = Arc::new(Proxy::new(ProxyConfig::default(), snapshots.clone(), audit)?);
let listener = tokio::net::TcpListener::bind("127.0.0.1:9790").await?;
scrim_llm::server::serve_tcp(listener, proxy.clone(), shutdown).await;
```

Agents then use `ANTHROPIC_BASE_URL=http://127.0.0.1:9790/anthropic`,
`OPENAI_BASE_URL=http://127.0.0.1:9790/openai/v1` or
`GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:9790/gemini`.

Configuration (`ProxyConfig`, kebab-case keys under `proxy.`): `routes` (name, prefix, upstream,
provider, strip-prefix (default true), chain, hosts, auth), `limits` (max-request-body 32 MiB,
max-response-body 32 MiB, max-event 16 MiB, max-buffered-tool-input 1 MiB, offload-threshold
1 MiB), `capture` (dir, retention-secs, default 7 days), `tls` (roots `webpki`, `native` or `both`
(default), extra-ca-file), `connect-timeout-ms` (10,000), `pool-max-idle-per-host` (32). The
upstream proxy is not a key here: the data plane sets it on every snapshot.

Memory per stream is bounded by `max-event + open blocks x (max placeholder length - 1) +
max-buffered-tool-input`, independent of stream length.

## Tests and performance

`cargo test -p scrim-llm`: unit and property tests per module (span scanner against serde_json,
SSE framing at every split, holdback at every cut), and integration tests against a recording
fake upstream: recorded Claude Code, Chat Completions, Codex-style Responses and Gemini fixtures
(`tests/fixtures`, secrets generated at run time), Bedrock routes signed after redaction and
checked by an independent SigV4 verifier, WebSocket connections, remote attachments, the request
gate, header redaction, refused upgrades, every fail-closed path, capture, chaining through a
compression stand-in, h2c, Unix socket, upstream TLS with a private CA and connection reuse, and
the forward proxy with `curl` and `HTTPS_PROXY`.

`cargo bench -p scrim-llm --bench hot_paths` runs the request path's hot paths one operation at
a time (first-sight and next-turn requests, protect, redact, streamed chunks, a WebSocket
message), counted under Cachegrind or timed; `scripts/perfgate/compare.sh` uses it to compare a
pull request with its base. `cargo bench -p scrim-llm --bench latency_report` measures the
absolute latencies each release publishes against `benches/targets.json`: proxy overhead, added
request latency for 10, 1,000 and 10,000 secrets, the `scrim-redact` core on its own, per-chunk
restore time on a 20,000-event stream and WebSocket messages. Both use the workload in
`benches/workload/`.
`cargo bench -p scrim-llm --features test-util,redact --bench binary_scan` reports, without a
target, what the `scan` binary policy adds to requests with 1, 5 and 20 MiB attachments.
[docs/performance.md](../../../docs/performance.md) describes the method and
how to read the reports.

## Limitations

- Compressed request bodies are refused, not decompressed.
- A placeholder written with JSON `\u` escapes inside streamed tool arguments is left unresolved.
- Synthesised flush events in Responses streams reuse the template's `sequence_number`.
- WebSocket provider messages are restored for OpenAI Realtime, Responses WebSocket mode and
  Gemini Live only, and capture records client messages, not provider messages.
