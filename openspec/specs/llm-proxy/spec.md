# llm-proxy Specification

## Purpose
The LLM proxy sits between agents and model providers. It accepts each supported provider API,
redacts every request before it leaves, resolves placeholders in responses, and refuses to forward
anything it cannot make safe.

## Requirements

### Requirement: Supported provider APIs

The proxy SHALL accept and forward the Anthropic Messages API, the OpenAI Chat Completions API, the
OpenAI Responses API and the Gemini generateContent API, in both non-streaming and streaming form,
with request and response semantics unchanged apart from redaction and placeholder resolution.

#### Scenario: Anthropic streaming request

- **WHEN** an agent sends a streaming Anthropic Messages request through the proxy
- **THEN** the agent receives the provider's event stream with the same event types and order
- **AND** the provider receives the request with known secret values replaced by placeholders

#### Scenario: OpenAI Responses request

- **WHEN** an agent sends an OpenAI Responses API request through the proxy
- **THEN** the request is redacted and forwarded and the response is returned to the agent

#### Scenario: Gemini streamed as a JSON array

- **WHEN** an agent calls Gemini `streamGenerateContent` without `alt=sse` and the provider streams a JSON array of chunks
- **THEN** the proxy restores placeholders element by element as the chunks arrive, including a placeholder split across chunks, without buffering the whole array
- **AND** thought parts and thought signatures reach the agent byte-identical

### Requirement: Cloud provider routes

The proxy SHALL support Claude on Amazon Bedrock (including its binary event stream), Google Vertex,
Microsoft Foundry and Claude Platform on AWS. Where a route's authentication signs the request body,
the proxy SHALL sign the request after redaction and SHALL refuse the request when it cannot sign.

#### Scenario: Bedrock request re-signed after redaction

- **WHEN** an agent sends a Bedrock InvokeModel request containing a known secret
- **THEN** the proxy redacts the body and signs the redacted body before forwarding
- **AND** the provider accepts the signature

#### Scenario: Signing credentials missing

- **WHEN** a route requires signing and no signing credentials are configured
- **THEN** the proxy refuses the request with an error naming the missing credentials
- **AND** nothing is sent to the provider

#### Scenario: Agent credentials dropped

- **WHEN** an agent sends a request with its own signature, API key or bearer token on a cloud provider route
- **THEN** the provider receives only the authentication scrim added and none of the agent's

#### Scenario: Placeholder inside an event stream frame

- **WHEN** Bedrock streams a response whose text holds a placeholder split across two event stream frames
- **THEN** the agent receives event stream frames with the placeholder resolved where the restore policy allows
- **AND** every frame scrim changed carries recomputed prelude and message CRCs, and every other frame
  is forwarded byte for byte

#### Scenario: Base64 body in count-tokens

- **WHEN** an agent sends a Bedrock count-tokens request whose embedded base64 body holds a known secret
- **THEN** the provider receives the embedded body decoded, redacted and encoded again

### Requirement: Cloud provider routes authenticate themselves

A cloud provider route SHALL authenticate every request itself, toward its own upstream only, with
credentials it reads from stores by reference, and SHALL drop the authentication the agent sent. An
`openai-compatible` route without `api-key` is the exception: the agent's own authentication passes
through. A cloud provider route SHALL NOT be chained.

#### Scenario: Vertex access token minted

- **WHEN** a Vertex route is configured with a service account key and an agent sends a
  streamRawPredict request
- **THEN** scrim mints an access token with a JWT signed by the key, sends it as a bearer token with
  the redacted request, and reuses it for later requests until shortly before it expires

#### Scenario: Token endpoint refuses

- **WHEN** the token endpoint refuses the route's credential
- **THEN** the request is refused with `credential_unavailable` naming the token endpoint's host and
  status, and nothing is sent to the provider

#### Scenario: Chain configured

- **WHEN** `proxy.chain.url` is set and a Bedrock provider route is configured
- **THEN** the built-in routes go through the chain and the Bedrock route sends its signed requests
  to Bedrock directly

### Requirement: Cloud provider credentials load with their store

Each cloud provider credential reference SHALL be a redact target of the store its scheme names,
loaded at start-up and refreshed with that store, whether or not the store's `redact` list or a
catalog entry covers it. A reference added by a reload SHALL be logged as loaded after a restart.

#### Scenario: Credential no redact target covers

- **WHEN** a Foundry route's `api-key` is `bao://kv/cloud#key` and no `redact` entry or catalog
  entry names that secret
- **THEN** the value is loaded with the `bao` store and the route authenticates with it

### Requirement: Routing by path

The proxy SHALL route each incoming request to a provider by the request path prefix and SHALL
reject a request whose path matches no configured route, without forwarding it anywhere.

#### Scenario: Unknown route

- **WHEN** a request arrives on a path that matches no configured provider route
- **THEN** the proxy answers with a not-found error and forwards nothing

### Requirement: Routing by provider host

Each route SHALL be able to name provider host names. A request for one of those hosts that
reaches scrim through the forward proxy or a transparent listener SHALL be handled by the LLM
proxy with its whole path, with the same redaction, guard, capture, chaining and restore as a
base-URL request. Two routes SHALL NOT claim the same host.

#### Scenario: Agent with HTTPS_PROXY set

- **WHEN** an agent whose `HTTPS_PROXY` points at scrim sends a Messages request to `api.anthropic.com`
- **THEN** the provider receives the request with known values replaced by placeholders
- **AND** the agent receives the response with placeholders resolved under the tool policy

### Requirement: Agent provider credentials pass through

The proxy SHALL forward the agent's own provider authentication (API key, OAuth token or session
credential) to the provider unchanged, except a live session's placeholder for a provider credential
scrim holds (see "Provider credentials by reference"), and SHALL never write it to logs, captures,
metrics or the audit log.

#### Scenario: Subscription login

- **WHEN** an agent authenticated with its own OAuth login sends a request through the proxy
- **THEN** the provider receives the same authorization header the agent sent
- **AND** the header value appears in no log line or capture file

### Requirement: Upstream chaining

The proxy SHALL support forwarding to a configured chained upstream (for example a
context-compression proxy) instead of the provider, and SHALL apply redaction before the request
reaches the chained upstream and placeholder resolution after its response returns. A provider
credential scrim holds SHALL travel to the chained upstream in place of its placeholder, as the
agent's own key does.

#### Scenario: Chained compression proxy sees only placeholders

- **WHEN** a chained upstream is configured and an agent sends a request containing a known secret
- **THEN** the chained upstream receives the request with the secret replaced by a placeholder
- **AND** the agent receives the response with placeholders resolved under the tool policy

### Requirement: Chained upstream unavailable

The proxy SHALL apply the configured `on_unavailable` behaviour when a chained upstream cannot be
reached: `fail` refuses the request, `direct` forwards the already-redacted request to the provider.
The default SHALL be `fail`.

#### Scenario: Chained upstream down with fail

- **WHEN** the chained upstream is unreachable and `on_unavailable` is `fail`
- **THEN** the agent receives an error stating the chained upstream is unavailable
- **AND** nothing is sent to the provider

#### Scenario: Chained upstream down with direct

- **WHEN** the chained upstream is unreachable and `on_unavailable` is `direct`
- **THEN** the redacted request is sent to the provider directly
- **AND** the audit log records that the chained upstream was skipped

### Requirement: Unknown request fields are redacted

The proxy SHALL treat every request field it does not positively know to be configuration as
content and redact it. Only fields on a per-API allowlist of known configuration fields SHALL be
forwarded without redaction.

#### Scenario: Undocumented field carrying a path

- **WHEN** a request contains a field not on the allowlist whose value includes a known secret
- **THEN** the forwarded request carries that field with the secret replaced by a placeholder

### Requirement: Request target and headers are redacted

The redactor SHALL run over every path segment, query key and value, and request header value the
proxy forwards, known header or not, on the raw bytes and on their percent-decoded form (in the
query also with `+` read as a space). A component changed in its decoded form SHALL be forwarded
percent-encoded, provider credentials excepted. Response headers SHALL reach the agent as sent,
with no placeholder restored.

#### Scenario: Secret in a custom header

- **WHEN** an agent's request carries a known secret in a custom header such as `X-Debug-Context`, raw, quoted or base64-encoded
- **THEN** the provider receives that header with the secret replaced by the placeholder's percent form and nothing but visible ASCII in the value

#### Scenario: Percent-encoded secret in the query string

- **WHEN** an agent's request URL carries a known secret in a query parameter, percent-encoded or form-encoded
- **THEN** the provider receives the query with the secret replaced by a percent-encoded placeholder and the other parameters unchanged

#### Scenario: Placeholder in a response header

- **WHEN** the provider's response carries a placeholder in a response header
- **THEN** the agent receives that header with the placeholder unresolved

### Requirement: Provider credentials are exempt from head redaction

Only the agent's provider credentials SHALL be exempt from redaction and the guard in the request
head: the headers `authorization`, `x-api-key` and `x-goog-api-key`, and on a Gemini route the
`key` and `access_token` query parameters.

#### Scenario: Provider credential headers pass through

- **WHEN** an agent's request carries its provider API key in `x-api-key` or `authorization`
- **THEN** the provider receives those headers byte for byte as the agent sent them

#### Scenario: Gemini API key in the query

- **WHEN** an agent sends a Gemini request with its API key in the `key` query parameter or the `x-goog-api-key` header
- **THEN** the provider receives the key as sent while every other query parameter is redacted
- **AND** a capture of the request shows the key masked

#### Scenario: Live API ephemeral token

- **WHEN** an agent opens a Gemini Live WebSocket with an ephemeral token in the `access_token` query parameter
- **THEN** the provider receives the token as sent while every other query parameter is redacted

### Requirement: Request target and headers are guarded

The guard SHALL check the exact outgoing request line and header block, credential headers
excepted, and the decoded form of every target component. It SHALL repair a component or
withhold the request, and SHALL refuse a request with a known value it cannot repair in place (in
a header name, or split across headers or components).

#### Scenario: Redactor misses a header

- **WHEN** the redactor misses a known secret in a header value or query parameter
- **THEN** the guard replaces it before the request leaves, or refuses the request with nothing forwarded

#### Scenario: Secret in a header name

- **WHEN** a known secret appears in a request header name
- **THEN** the proxy refuses the request and nothing reaches the provider

### Requirement: Raw-byte request redaction

The proxy SHALL redact the raw request bytes without re-serialising the body, parsing the body
only to locate the byte-stable spans of the next requirement. Every byte outside those spans,
including every field the proxy does not know, SHALL go through the redactor.

#### Scenario: Unchanged bytes outside secrets

- **WHEN** a recorded request containing known values is forwarded
- **THEN** the provider receives the same bytes with only the values replaced by placeholders

### Requirement: Byte-stable request spans

Values of allowlisted configuration fields, the text and signature of thinking blocks, the data of
redacted thinking blocks, encrypted reasoning and compaction content, and binary data SHALL NOT be
changed by the redactor, its fallback detectors or the guard. The guard SHALL NOT read them in the
outgoing body: binary parts are scanned decoded under the binary policy, and thinking text is
checked on its own (Thinking sent back).

#### Scenario: Detector match inside a signature

- **WHEN** a fallback detector would match bytes inside a thinking block signature that the agent sends back
- **THEN** the provider receives the signature byte-identical to what it emitted

#### Scenario: Known value inside an allowlisted field

- **WHEN** an allowlisted configuration field contains a known value
- **THEN** the redactor leaves the field alone and the guard does not repair it

#### Scenario: Short value in image base64

- **WHEN** a registered short value occurs by chance in the base64 data of an image
- **THEN** the provider receives the base64 byte-identical to what the agent sent

### Requirement: Ambiguous request structure is refused

A body that is not strictly valid JSON, or whose structure is ambiguous where the proxy needs to
read it (such as a duplicate `type` key in a content block), SHALL be refused as malformed, so the
proxy and the provider never disagree about which bytes are content.

#### Scenario: Ambiguous content block

- **WHEN** a content block carries two `type` members
- **THEN** the request is refused with the redaction-failed status and nothing is forwarded

### Requirement: Compressed request bodies

The proxy SHALL refuse a request body with a content encoding other than `identity`, because it
cannot redact bytes it does not see, and SHALL ask the provider for identity-encoded responses so
it can resolve placeholders in them. A response that still arrives encoded SHALL be forwarded with
its placeholders unresolved.

#### Scenario: Gzip request body

- **WHEN** an agent sends a request with `Content-Encoding: gzip`
- **THEN** the agent receives an unsupported-media-type error and nothing is forwarded

### Requirement: Fail closed on redaction error

The proxy SHALL refuse a request with a distinct error status when redaction or the guard fails for
any reason, including malformed input, an unknown schema shape or an internal error, and SHALL
never forward the original bytes as a fallback. A known value the guard cannot repair SHALL refuse
the request only where it cannot be withheld (see "Values left after repair are withheld").

#### Scenario: Malformed request body

- **WHEN** a request body cannot be parsed well enough to redact it
- **THEN** the agent receives an error with the redaction-failed status
- **AND** the provider receives nothing

#### Scenario: Guard finds an unrepairable leak

- **WHEN** the guard detects a known value in the outgoing bytes that it cannot repair, outside any JSON string of the body (a header name, a URL, bytes that are not a JSON document)
- **THEN** the request is refused and the audit log records which secret reference was involved

### Requirement: Proxy error responses

Every response the proxy generates itself SHALL carry an `x-scrim-error` header naming the reason
and a body in the error shape of the provider API the request used. Its message SHALL name secret
references at most and SHALL never contain a value or request content.

#### Scenario: Redaction failure seen by an OpenAI client

- **WHEN** redaction fails for an OpenAI Responses request
- **THEN** the agent receives `x-scrim-error: redactor_failed` and an OpenAI-shaped error body

### Requirement: Proxy error statuses

The proxy SHALL answer 422 (the redaction-failed status) for malformed bodies, redactor errors,
guard errors, guard refusals and unscannable content under `block`; 503 with `Retry-After` while
redaction is not ready; 404 for an unknown route; 413 for an oversized body; 415 for a compressed
body; 502 for an unreachable provider or chained upstream; 500 when capture cannot record; 403
with `policy_denied` when a rule denies the request or its approval is denied or times out.

#### Scenario: Guard refusal status

- **WHEN** the guard refuses a request
- **THEN** the agent receives status 422 and the provider receives nothing

#### Scenario: Provider request denied by a rule

- **WHEN** a deny rule matches `op == "llm.forward"` for the request's provider
- **THEN** the agent receives status 403 with `x-scrim-error: policy_denied` and the provider receives nothing

### Requirement: Protocol upgrades are refused

The LLM proxy SHALL refuse a protocol upgrade other than a WebSocket handshake it serves (a `GET`
over HTTP/1.1 with `Upgrade: websocket`, version 13 and a key) with 501 and `upgrade_unsupported`,
before reading the body, loading values or asking the gate, and SHALL send nothing upstream.

#### Scenario: Other upgrade

- **WHEN** an agent asks a provider route for an upgrade to `h2c` or any protocol other than WebSocket
- **THEN** it receives status 501 with `x-scrim-error: upgrade_unsupported` within 100 ms and the provider receives nothing

#### Scenario: Upgrade before values load

- **WHEN** an upgrade other than a WebSocket handshake arrives before the known values have loaded
- **THEN** it is refused with `upgrade_unsupported`, not `not_ready`

#### Scenario: Codex opens a Responses WebSocket

- **WHEN** Codex sends a WebSocket handshake for the Responses API to a provider route, by base URL or through the forward proxy
- **THEN** it is not refused with `upgrade_unsupported`; it is served as the "WebSocket connections" requirement says

### Requirement: Streaming without whole buffering

The proxy SHALL relay streamed responses incrementally. It SHALL hold back no more bytes than needed
to resolve a placeholder split across chunks and SHALL flush held bytes when the content block or
stream ends.

#### Scenario: Long streamed answer

- **WHEN** a provider streams a response over many seconds
- **THEN** the agent receives events as they arrive, delayed only by the bounded hold-back

### Requirement: Response restore sites

The proxy SHALL resolve placeholders only in assistant text and refusals (under the display
policy) and in tool-call arguments (under the tool policy for that tool), and SHALL forward
thinking, reasoning summaries, signatures and encrypted content byte-identical. In JSON tool
arguments a value SHALL be resolved only inside a string literal, JSON-escaped.

#### Scenario: Thinking stream with a placeholder

- **WHEN** a provider streams a thinking block containing a placeholder
- **THEN** the agent receives the thinking text and its signature byte-identical

### Requirement: Held text released in order

Text held back in a stream SHALL be released before the event that ends its content block, so no
text follows a block stop, a `finish_reason` or a `*.done` event. Where a stream repeats the full
text (done events, final response snapshots), it SHALL carry the same resolution as the deltas.

#### Scenario: Placeholder split before finish

- **WHEN** a chat completion stream ends a choice while a placeholder prefix is held back
- **THEN** the held text reaches the agent before the chunk carrying `finish_reason`

### Requirement: Capture mode

The proxy SHALL offer a capture mode that writes every request exactly as it left for the provider,
and the response as received, to a configured directory, so users can verify what the provider saw.

#### Scenario: Verifying what the provider saw

- **WHEN** capture mode is on and an agent sends a request containing a known secret
- **THEN** the capture directory contains the outgoing request with only placeholders in place of the secret

#### Scenario: Agent credentials in captures

- **WHEN** capture mode records a request carrying the agent's `authorization` or `x-api-key` header
- **THEN** the captured headers show those values as masked and the body is byte-identical to what the provider received

### Requirement: Images and binary content

The proxy SHALL apply `redaction.binary` to the binary parts of a request (images, documents,
audio): `scan` (the default), `block` or `pass`. Under `block` it SHALL refuse every request with a
binary part, naming the content types. Under `pass`, a weakening value, it SHALL forward them
unscanned and record their media types in the audit entry. Parts only referenced follow
`redaction.remote-attachments`.

#### Scenario: Screenshot with block policy

- **WHEN** a request contains an image part and the binary policy is `block`
- **THEN** the request is refused with an error naming the unscannable content type

#### Scenario: Screenshot with pass policy

- **WHEN** a request contains an image part and the binary policy is `pass`
- **THEN** the request is forwarded and the audit entry marks it as containing unscanned content

#### Scenario: Image by URL

- **WHEN** a request contains an image part that references an `https:` URL and the remote attachment policy is `inline`
- **THEN** the proxy fetches the image, applies the binary policy to it and forwards it inline in place of the URL

### Requirement: Provider connection reuse

The proxy SHALL reuse upstream connections across requests and SHALL forward provider rate-limit
and error responses to the agent unchanged apart from placeholder resolution.

#### Scenario: Provider rate limit

- **WHEN** the provider answers with a rate-limit error
- **THEN** the agent receives the same status and retry headers

### Requirement: WebSocket connections

The LLM proxy SHALL serve a WebSocket handshake on a provider route, by base URL and through the
forward proxy and transparent listeners, by terminating the WebSocket on both sides: it accepts the
agent's handshake and opens its own WebSocket to the route's upstream, through the chained upstream
first when one is configured, with the `on-unavailable` behaviour of HTTP requests.

#### Scenario: Realtime session through the base URL

- **WHEN** an agent opens `ws://127.0.0.1:<port>/openai/v1/realtime?model=...`
- **THEN** scrim opens `<upstream>/v1/realtime?model=...` and relays messages between the two sockets

### Requirement: WebSocket handshake checks

Before anything is sent upstream, a WebSocket handshake SHALL pass the checks an HTTP request passes
before its body: values loaded (`not_ready`), the request gate (`policy_denied`), the route's own
credentials (`credential_unavailable`), and the redactor and the guard over the request target and
headers. A failure SHALL be answered over HTTP and nothing SHALL be sent upstream.

#### Scenario: Handshake before values load

- **WHEN** a WebSocket handshake arrives before the known values have loaded
- **THEN** it is answered 503 with `not_ready` and the provider receives nothing

#### Scenario: Secret in a handshake header

- **WHEN** a handshake header other than the agent's provider credential carries a known value
- **THEN** the provider receives the header with a placeholder in place of the value

### Requirement: Provider WebSocket handshake

The upstream handshake SHALL be HTTP/1.1 with a key scrim generates, SHALL offer no extension, and
SHALL carry the agent's provider credentials unchanged, or on a route that authenticates itself, the
route's authentication in place of the agent's. The agent SHALL get `101` only after the provider
answered `101` with a valid accept key and no extension; any other answer from the provider SHALL be
the answer to the agent's handshake.

#### Scenario: Agent credentials pass through

- **WHEN** an agent opens a Realtime session with its own `Authorization` header
- **THEN** the provider's handshake carries that header unchanged

#### Scenario: Provider refuses the handshake

- **WHEN** the provider answers scrim's handshake with 401
- **THEN** the agent receives 401 with the provider's body, and no WebSocket is opened

#### Scenario: Compression extension

- **WHEN** an agent offers `permessage-deflate`
- **THEN** scrim does not offer it to the provider and does not accept it from the agent

### Requirement: WebSocket client messages are redacted

Every message the agent sends on a WebSocket SHALL pass the redactor and then the independent guard
over the exact bytes that leave before scrim sends it, as a request body does. A message fragmented
across frames SHALL be reassembled first, and a message larger than
`proxy.limits.max-request-body` SHALL be refused without being forwarded.

#### Scenario: Seed in a conversation item

- **WHEN** an agent sends `conversation.item.create` with a known value in an `input_text` part or a `function_call_output`
- **THEN** the provider receives the event with a placeholder in place of the value

#### Scenario: Fragmented message

- **WHEN** an agent sends one text message in several continuation frames with a known value split across two of them
- **THEN** the provider receives one message with a placeholder in place of the value

#### Scenario: Oversized message

- **WHEN** an agent sends a message larger than the request body limit, in one frame or in fragments
- **THEN** the provider receives nothing of it and the agent's connection is closed with code 1009 and reason `body_too_large`

### Requirement: WebSocket message plans

A message SHALL be planned as one JSON event of the connection's protocol, every unknown field
redacted. Realtime (`.../realtime`, and on a Foundry route `/voice-live/realtime` and under
`/openai/`) keeps the event `type`, with audio and `data:` images as binary parts. Responses mode
plans `response.create` as a create body. Gemini Live keeps the model and session settings, plans
contents as `generateContent` and blobs as binary parts. Elsewhere the whole message is redacted.

#### Scenario: Audio append

- **WHEN** an agent sends `input_audio_buffer.append` under the `pass` binary policy
- **THEN** the audio is forwarded unchanged and the connection's audit entries mark unscanned `audio` content once

#### Scenario: Encrypted reasoning in Responses mode

- **WHEN** a `response.create` event carries a reasoning item with `encrypted_content`
- **THEN** the encrypted content leaves byte-identical and the rest of the input is redacted

#### Scenario: Gemini Live audio and turns

- **WHEN** a Live agent sends `realtimeInput.audio` and a `clientContent` turn with a known value
- **THEN** the audio leaves byte-identical even where a detector would match it, and the turn carries a placeholder

### Requirement: WebSocket binary and control frames

A binary client message SHALL be planned like a text message on a Gemini Live connection, whose
protocol carries JSON in binary frames, redacted whole elsewhere when it is valid UTF-8, and
refused as `unscannable_content` otherwise. Ping and pong frames SHALL be answered locally and
never forwarded; a close frame SHALL be forwarded with its code and without its reason.

#### Scenario: Binary frame that is not text

- **WHEN** an agent sends a binary message that is not valid UTF-8
- **THEN** nothing of it is forwarded and the connection is closed with code 1008 and reason `unscannable_content`

#### Scenario: Ping with a payload

- **WHEN** an agent sends a ping carrying a known value
- **THEN** scrim answers the pong itself and the provider receives no ping

### Requirement: Unsafe WebSocket message closes the connection

When a client message cannot be made safe, scrim SHALL NOT forward any part of it. It SHALL send
one `error` event carrying nothing from the message (none on Gemini Live, which has no error
message), close the agent's connection with 1008 and the reason code as close reason, close the
provider connection and audit the refusal. Over the size limit it closes with 1009, missing values
or credentials 1013, a provider failure 1014, a capture failure 1011.

#### Scenario: Guard refuses a message

- **WHEN** the guard refuses a client message
- **THEN** the provider receives nothing of that message, the agent receives an `error` event with code `guard_refused` and then a close frame with code 1008

#### Scenario: Redactor fails during a session

- **WHEN** the redactor returns an error for a client message
- **THEN** the agent receives an `error` event with code `redactor_failed` and a close frame with code 1008, and the provider receives nothing of it

#### Scenario: Guard refuses a Gemini Live message

- **WHEN** the guard refuses a message on a Gemini Live connection
- **THEN** the agent receives a close frame with code 1008 and reason `guard_refused` and no message before it

### Requirement: WebSocket connections follow snapshot updates

Each client message SHALL be redacted with the snapshot in force when it arrives. When the snapshot
changed since the connection's last message, scrim SHALL ask the request gate again with the
handshake it received and use its answer, so a value added while a connection is open is redacted
from its next message and a rule that now denies the caller closes the connection with
`policy_denied`.

#### Scenario: Value added during a session

- **WHEN** a value is added to the redaction set while a Realtime session is open and the agent then sends it
- **THEN** the provider receives a placeholder in place of the value

### Requirement: WebSocket provider messages are restored

Provider messages SHALL be restored as streamed responses are, with a holdback per text: Realtime
assistant text, transcripts of the model's and the user's audio and function call arguments with
their done events and items; the Responses events in WebSocket mode; Gemini Live model text,
transcriptions and tool call arguments. A restored message SHALL leave in the frame type it came
in; others byte for byte; held text before a provider close.

#### Scenario: Placeholder split across delta events

- **WHEN** the provider streams a placeholder split across two `response.output_text.delta` events
- **THEN** the agent receives the restored value once, in order, and the final `response.done` carries the same text

#### Scenario: Credential stays a placeholder

- **WHEN** a provider message contains the placeholder of a credential-class value
- **THEN** the agent receives the placeholder unchanged

#### Scenario: Echo of the agent's own item

- **WHEN** the provider echoes the agent's user item in `conversation.item.done`
- **THEN** the agent receives its text parts as the provider sent them and only the transcripts of its audio restored

#### Scenario: Gemini Live text split across binary messages

- **WHEN** the Gemini API sends a placeholder split across two `serverContent.modelTurn` messages in binary frames
- **THEN** the agent receives the restored value once, in binary frames, and the tool call's `args` restored

#### Scenario: Transcript of the user's audio

- **WHEN** a Realtime provider streams a placeholder split across two `conversation.item.input_audio_transcription.delta` events
- **THEN** the agent receives the restored value once and the `completed` event carries the same text

### Requirement: Binary scan

Under `scan` the proxy SHALL decode each binary part (base64, or a `data:` URL), detect its format by
its bytes, never by the declared media type, and run the redactor and the guard over the decoded
bytes, their UTF-16 text and the text the format carries: PNG text chunks and ICC profiles, JPEG
comment and APP segments, GIF extensions, SVG and XML text, PDF streams and strings, and gzip and
ZIP entries. Pixels, audio and video samples are not interpreted.

#### Scenario: Clean screenshot under scan

- **WHEN** a request under the default policy contains a PNG image with no known value in its bytes or metadata
- **THEN** the request is forwarded with the image byte-identical and the audit entry lists no unscanned content

#### Scenario: Secret in a PDF

- **WHEN** a request under `scan` contains a PDF whose Flate-compressed content stream shows a known value split over a `TJ` array
- **THEN** the request is refused with `secret_in_binary`

### Requirement: Binary scan refusals

When a known value or a fallback detector matches in a part under `scan`, the proxy SHALL refuse the
request with `secret_in_binary`, naming the part and the references, never the value. When a part
cannot be decoded, or decoding it would exceed the bounds on size, inflated bytes, objects, nesting
depth or time, the proxy SHALL refuse with `unscannable_content` and the reason. Nothing SHALL be
forwarded unscanned under `scan`.

#### Scenario: Secret in image metadata

- **WHEN** a request under `scan` contains a PNG whose compressed zTXt chunk holds a known value
- **THEN** the request is refused with `secret_in_binary`, the error names the part and the value's reference, and neither the error nor the audit entry contains the value

#### Scenario: Guard catches what the redactor misses in a part

- **WHEN** the redactor misses a known value in the metadata of an image part under `scan`
- **THEN** the guard finds it in the same view and the request is refused with `secret_in_binary`

#### Scenario: Part that cannot be decoded

- **WHEN** a request under `scan` contains an encrypted PDF, a part that is not valid base64, or a compressed stream that inflates past the bound
- **THEN** the request is refused with `unscannable_content` naming the part and the reason, and nothing is forwarded

### Requirement: Text documents under scan

Under `scan`, a part declared as text (`text/*`, JSON, XML, YAML and similar) whose bytes are UTF-8
text SHALL be redacted like any other text and encoded again in its original form instead of
refused.

#### Scenario: Text document

- **WHEN** a request under `scan` attaches a `text/plain` file part holding a known value
- **THEN** the provider receives the file with the value replaced by its placeholder, still base64 encoded with its `data:` URL prefix

### Requirement: WebSocket audio passes unchanged

Audio in provider messages SHALL pass byte for byte, so a placeholder the model speaks stays in
the audio; its transcript is restored. scrim SHALL NOT add instructions to a session.

#### Scenario: Model reads a placeholder aloud

- **WHEN** a Realtime provider sends `response.output_audio.delta` events and a transcript containing a placeholder
- **THEN** the audio events reach the agent byte for byte and the transcript carries the restored value

### Requirement: Attachments referenced by URL or file ID

The proxy SHALL apply `redaction.remote-attachments` to references: `inline` (default) fetches each
URL, scans the content under the binary policy and sends it in the provider's inline form in place
of the reference; `refuse` refuses a request with a URL; `pass`, weakening, forwards references and
audits them as unscanned. Under `inline` and `refuse`, references scrim cannot fetch SHALL refuse the
request.

#### Scenario: Image URL with a secret in its metadata

- **WHEN** an Anthropic image block references a URL whose PNG carries a known value in a text chunk and the policy is `inline`
- **THEN** the request is refused with `secret_in_binary` and nothing reaches the provider

#### Scenario: Document URL inlined

- **WHEN** an OpenAI Responses `input_file` has a `file_url` to a clean PDF and the policy is `inline`
- **THEN** the provider receives the part with `file_data` holding the PDF as a base64 `data:` URL and no `file_url`

#### Scenario: Refuse policy

- **WHEN** a request references an image URL and the policy is `refuse`
- **THEN** the request is refused with `remote_attachment` and the error does not contain the URL

#### Scenario: Pass policy

- **WHEN** a request references an image URL and the policy is `pass`
- **THEN** the request is forwarded with the URL and the audit entry lists `remote:url` as unscanned

#### Scenario: Storage location

- **WHEN** a Gemini part references a `gs://` URI or a Bedrock block an `s3Location` under `inline` or `refuse`
- **THEN** the request is refused with `remote_attachment`

#### Scenario: WebSocket message with a URL

- **WHEN** a Realtime or Responses WebSocket message references an image URL under `inline`
- **THEN** the message is refused, since the relay cannot fetch

### Requirement: Fetching remote attachments

A fetch SHALL go through the upstream proxy in force, carry no header of the agent's request, and
connect only to public addresses unless `redaction.remote-attachments-allowed-networks` names the
network, resolving the host once and connecting to the checked addresses. Each redirect SHALL be
checked the same way, at most 5. All fetches of a request share 64 MiB and 18 s.

#### Scenario: Loopback and metadata addresses

- **WHEN** a request references `http://127.0.0.1/...`, `http://169.254.169.254/...` or a name that resolves to a private address, and no allowed network covers it
- **THEN** nothing is fetched and the request is refused with `remote_attachment`

#### Scenario: Redirect to a refused address

- **WHEN** an allowed server answers with a redirect to `127.0.0.1` that no allowed network covers
- **THEN** the redirect is not followed and the request is refused

#### Scenario: URL carrying a secret

- **WHEN** a referenced URL contains a known secret value
- **THEN** it is not fetched and the request is refused with `remote_attachment`, naming the reference

#### Scenario: Through the upstream proxy

- **WHEN** an upstream proxy applies to the attachment's host
- **THEN** the fetch goes through a `CONNECT` tunnel to it

#### Scenario: Unavailable or oversized

- **WHEN** the server answers an error status, or the content exceeds the bound
- **THEN** the request is refused with `attachment_unavailable` or `unscannable_content` and nothing reaches the provider

### Requirement: File IDs of scanned uploads

Under `inline` and `refuse` a provider file ID SHALL pass only when scrim scanned its upload on the
same route: the file part of an Anthropic or OpenAI `POST .../files`, or of a Gemini upload sent in
one request, is scanned under the binary policy, and the ID in a successful answer is remembered in
memory, bounded per route. Any other file ID SHALL refuse the request.

#### Scenario: Upload then reference

- **WHEN** an agent uploads a clean PDF through scrim on the OpenAI route and then references the returned `file_id`
- **THEN** the request is forwarded with the file ID

#### Scenario: Unknown file ID

- **WHEN** a request references a file ID that was not uploaded through scrim on that route
- **THEN** the request is refused with `remote_attachment`

#### Scenario: Upload with a secret

- **WHEN** an uploaded PDF carries a known value
- **THEN** the upload is refused with `secret_in_binary` and its ID is never remembered

### Requirement: Per-session chain

The proxy SHALL send a provider request through the chained upstream its session chose when it was
minted: none, the configured chain, or one URL of `proxy.chain.url` and `proxy.chain.allowed`.
Redaction SHALL stay before the chain and placeholder resolution after it, and a route that
authenticates itself SHALL never be chained.

#### Scenario: Two sessions on one daemon

- **WHEN** a daemon chains to a compression proxy, one session was started with `scrim run --no-chain`
  and another with plain `scrim run`, and both send a request holding a known secret
- **THEN** the first request reaches the provider directly and the second through the compression
  proxy, both with the secret replaced by a placeholder

### Requirement: Session chain needs the session's token

A request SHALL get its session's chain only when it carries that session's token; any other request
SHALL take the route's chain.

#### Scenario: Session chain without the session's token

- **WHEN** a request names a session that chose no chain by its bare id, or carries another session's
  token
- **THEN** it takes the route's chain

### Requirement: Session chain fixed at mint

Minting a session with a chain URL that is neither `proxy.chain.url` nor in `proxy.chain.allowed`
SHALL be refused, and no API SHALL change a session's chain after it is minted.

#### Scenario: Chain not allowed

- **WHEN** `scrim run --chain http://attacker.example` is started and the URL is not allowed
- **THEN** the session is not minted and the agent is not started

### Requirement: Provider credentials by reference

The proxy SHALL put the value of a provider credential scrim holds (`proxy.credentials.<kind>`) in
the credential's header in place of the placeholder a live session derives from its token for that
kind, after redaction and the guard, on the copy that leaves for the provider or the chained
upstream. Any other value of the header SHALL pass through unchanged.

#### Scenario: Claude OAuth token held by scrim

- **WHEN** `proxy.credentials.anthropic-oauth` names a file holding a token from
  `claude setup-token`, and Claude Code under `scrim run` sends `Authorization: Bearer` with the
  placeholder it was given
- **THEN** the provider receives the real token as the bearer token, and the token appears in no
  log, capture or agent environment

#### Scenario: The agent's own key

- **WHEN** a request carries a key that is not a live session's placeholder
- **THEN** the provider receives that key unchanged

#### Scenario: Ended session

- **WHEN** a session has ended and a request carries its placeholder
- **THEN** the placeholder is forwarded unchanged and the provider refuses it

### Requirement: Unloaded provider credential is refused

A request that carries a live session's placeholder for a provider credential whose value is not
loaded SHALL be refused with `credential_unavailable`, naming the reference, before its body is read.

#### Scenario: Store not loaded

- **WHEN** the data plane's snapshot holds no value for the reference of a route's credential and an
  agent sends its placeholder
- **THEN** the agent gets `credential_unavailable` and nothing reaches the provider

### Requirement: Self-hosted OpenAI-compatible routes

A `providers` instance of kind `openai-compatible` SHALL be served at `/<name>` with OpenAI's wire
handling toward its required `upstream` origin, which SHALL use https unless its host is
`localhost` or a loopback, private or link-local address. With `api-key` the route SHALL send it as
a bearer token and drop the agent's authentication. The route SHALL claim no forward-proxy host and
SHALL NOT be chained, not even through a chain a session chose.

#### Scenario: Local server without a key

- **WHEN** `providers.taichi` has kind `openai-compatible` and upstream `http://127.0.0.1:11435`, and
  an agent sends a chat completion with a known secret to `/taichi/v1/chat/completions`
- **THEN** the server receives the redacted request at `/v1/chat/completions` with the agent's own
  `Authorization` header

#### Scenario: Plain http to a public host

- **WHEN** an `openai-compatible` instance names `http://models.example:8080` as its upstream
- **THEN** the configuration is refused, naming the `upstream` setting

#### Scenario: Session chose a chain

- **WHEN** a session started with `--chain` sends a request to an `openai-compatible` route
- **THEN** the request goes to the route's upstream directly, not to the chain

### Requirement: Values left after repair are withheld

When a known value is still present after the guard's last repair round, the proxy SHALL replace
the whole JSON string that holds it with the JSON string `[scrim: withheld <reference>]` (each
reference once), run the guard over the result again, and forward it only when the guard finds it
clean or repairs it fully. The proxy SHALL add nothing to the request it forwards to say so; the
request is reported as degraded in the audit log.

#### Scenario: Value left inside a tool result

- **WHEN** a value survives every repair round inside the content string of a tool result
- **THEN** the provider receives the request with that string replaced by `[scrim: withheld <reference>]`, the rest of the body unchanged, valid JSON, and no form of the value
- **AND** a degraded event records one value withheld

#### Scenario: Value left where nothing can be withheld

- **WHEN** a value survives every repair round across the quotes of a key, in a header or in the request URL
- **THEN** the request is refused with `guard_refused` naming the reference, and nothing is forwarded

### Requirement: Protocol tokens stay verbatim

The redactor and the guard SHALL leave the protocol tokens of a request body unchanged on every
API with a codec: protocol keys, the values of identifier keys (roles, types, ids, tool names,
model, media types), JSON numbers and literals, and tool definitions but their descriptions.
Content objects, identifiers a client picks for its user and unknown fields SHALL be redacted and
guarded as before. When the tokens cannot be kept apart, the body SHALL be redacted whole.

#### Scenario: Registered value equal to a role

- **WHEN** `user` is registered and a request carries `"role":"user"` and the text `hi user`
- **THEN** the role leaves unchanged and the text carries a placeholder

#### Scenario: Registered value inside tool call ids

- **WHEN** a short registered value occurs inside the ids of a thousand `tool_use` blocks and their `tool_result` references
- **THEN** every id and reference leaves unchanged and the body is valid JSON

#### Scenario: Registered value equal to a number

- **WHEN** `3000` is registered and a request carries `"max_tokens":3000`
- **THEN** the number leaves unchanged and the body is valid JSON

### Requirement: Protocol headers

The request headers `user-agent`, `x-app` and those starting with `anthropic-` or `x-stainless-`
SHALL be forwarded byte for byte when they hold no long value and no detector match, and redacted
like any header otherwise. The guard SHALL read the other header values, and header names for long
values only.

#### Scenario: Client name holding a short value

- **WHEN** `cli` is registered and the agent sends `user-agent: claude-cli/2.1.0 (external, cli)`
- **THEN** the provider receives the header as sent

### Requirement: Binary parts give way to text

Under the `scan` binary policy, a binary part with a long value or a detector match, or that cannot
be decoded, SHALL be replaced by a text block in place of its content block instead of refusing the
request: a PDF by its extracted text, redacted and guarded; any other part by a note saying it was
held back and why, with no value in it. A part no text block may replace SHALL be refused as
before. Clean parts SHALL leave unchanged, and the same request SHALL give the same bytes.

#### Scenario: PDF naming a registered person

- **WHEN** an agent attaches a PDF whose text holds a registered name
- **THEN** the provider receives a text block with the PDF's text and the name replaced by a placeholder in place of the document

#### Scenario: Screenshot with a value in its metadata

- **WHEN** an agent attaches a PNG whose text chunk holds a registered value
- **THEN** the provider receives a text block saying scrim held back an image and why, and no image

#### Scenario: Image that cannot be decoded

- **WHEN** an agent attaches an image whose data is not valid base64
- **THEN** the provider receives a text block saying scrim could not scan the image and held it back

### Requirement: Thinking sent back

The model's thinking text the agent sends back SHALL NOT be edited. It SHALL be checked on its own
for long values: a block holding one SHALL be dropped from an older assistant turn and SHALL refuse
the request when it is in the current assistant turn (the assistant messages after the last user
message holding anything but tool results). Short values SHALL NOT be looked for in thinking.

#### Scenario: Older thinking left empty

- **WHEN** the dropped thinking block was the only block of its message
- **THEN** a text note stands in its place

#### Scenario: Value in older thinking

- **WHEN** a thinking block of an earlier turn holds a registered value of 8 bytes or more
- **THEN** the provider receives the conversation without that block and every other byte as sent

#### Scenario: Value in current thinking

- **WHEN** a thinking block of the current assistant turn holds a registered value of 8 bytes or more
- **THEN** the request is refused with nothing forwarded and the message says the block is dropped once the user writes again

### Requirement: Binary and thinking verdict cache

The verdicts on binary parts and thinking blocks SHALL be cached for the life of a snapshot, keyed
by the BLAKE3 hash of their bytes (with the media type and text block shape for a part), holding
no value: clean, found, or the text block that replaced the part.

#### Scenario: Next turn with the same PDF

- **WHEN** the next turn of a conversation carries the same PDF
- **THEN** it is not decoded again and the provider receives the same bytes as on the previous turn
