# Limitations

What scrim does not protect against, what it protects only partly, and what its tests do not
cover. Each entry says what happens and what you can do about it. The redaction limits that the
bypass matrix can express also have matrix rows; [leak-assurance.md](leak-assurance.md#known-limitations)
lists them, and every release's results list the ones that leaked in that run
([Published results](leak-assurance.md#published-results)).

Report a gap that is not here as described in [SECURITY.md](../SECURITY.md).

## What scrim trusts

- **The machine and the account that run scrim.** Root, or anyone who can read scrim's memory or
  its state directory, can read every value in the redaction set, the placeholder key and the CA
  key. scrim locks and wipes its own copies, but that does not stop a debugger. Give scrim a
  dedicated user (`scrim install --system`) and a dedicated store identity that only holds agent
  secrets.
- **The agent's user, when scrim runs as that user.** A user-level scrim (`scrim install --user`,
  or the daemon `scrim run` starts) keeps its secrets in files that user can read: the targets of
  `file:` references (a Vaultwarden `unlock:` master password, client secrets, tokens), its CA and
  placeholder keys, its state database. `scrim run` hides them from the session
  ([run.md](run.md#scrims-own-files)), but only in the namespace view (Linux) and the Seatbelt view
  (macOS); the home mirror hides them only from tools that go through `HOME`, and an agent started
  outside `scrim run`, or any other process of that user, reads them. `scrim doctor` warns about
  them (`own-files`). Run scrim as its own user: `sudo scrim install --system --agent-user $USER`
  ([service.md](service.md)), or give secrets as systemd credentials (`cred:`).
- **Brokered MCP servers that run as the agent's user.** A server under `mcp.servers` with `as:
  scrim`, with scrim running as the agent's user, holds its secrets in its environment, which
  `/proc/<pid>/environ` shows to processes of that user in the same user namespace. The namespace
  view and the `scrim` and `proxy-only` networks put the session in a user namespace of its own, where the
  kernel refuses the read; with the home mirror or `run.fs-view: off` the session can read it, and
  `scrim run` warns. The Seatbelt view (macOS) does not separate processes either: `ps eww` shows
  the server's environment to the session. There is no PID namespace: the session sees the
  server's process and can signal it. Its arguments are in `/proc/<pid>/cmdline`, which every user
  can read, so keep secrets in `env`. Set `as: exec-user` with `exec.user` to run servers as another user
  ([agent-tools.md](agent-tools.md#who-can-read-the-servers-environment)).
- **What a brokered MCP server does with its secrets.** scrim starts the configured command with the
  configured arguments only, but the program itself runs with the values: one that sends them where
  a tool argument points, writes them to a file the agent reads or draws them into a screenshot
  hands them over. The bridge redacts the values it knows and withholds binary parts that hold the
  server's own values, but text in pixels is not read. `network: direct` takes the server's traffic
  out of scrim's view. Placeholders in tool arguments reach the server as they are.
- **The agent's own provider key.** By default the agent holds its key (`ANTHROPIC_API_KEY`,
  `CLAUDE_CODE_OAUTH_TOKEN`, `OPENAI_API_KEY`, `GEMINI_API_KEY`) and scrim passes it through, so the
  agent can print it or send it to any host it reaches. `proxy.credentials.<kind>` moves an API key
  or the token of `claude setup-token` into scrim: the agent gets a per-session placeholder and the
  LLM proxy sends the real key ([run.md](run.md#provider-keys-by-reference)). Claude Code's
  subscription login (`~/.claude/.credentials.json`) and Codex's ChatGPT sign-in
  (`~/.codex/auth.json`) refresh their tokens and cannot be held this way; their files stay readable
  by the agent unless the filesystem view hides them. A placeholder works through this scrim while
  its session lives, so a process that copies it can spend the key through scrim until then.
- **Approvals, when scrim runs as the agent's user.** With a user-level scrim, approval rules, and a
  session that has the home mirror, no view, or `run.network: open`, the agent can reach processes
  outside its session, such as a user service or a container engine, and get approvals decided
  there. `scrim run` prints this as a warning when it starts such a session, and `scrim doctor` as
  `approvals-reach`. For approvals that hold, use `run.fs-view: namespace` with the `scrim` or
  `proxy-only` network (Linux; the default where the host allows them), or run scrim as its own
  user: `sudo scrim install --system --agent-user $USER`.

  The admin API refuses processes of a `scrim run` session: the session's root and its
  descendants, matched by process ID and start time, with or without the session token
  ([approvals.md](approvals.md#admin-api)). It recognises them by their process tree only, so it
  does not recognise a process of that user that left the tree: one a user service or container
  engine starts for the agent (`systemd-run --user`, ssh to localhost), one that outlives its parent
  and is adopted outside the session, or one still running after its session ended. The namespace
  view and the `scrim` and `proxy-only` networks keep the admin socket out of the agent's mount
  namespace, which every process the agent starts stays in; both networks also mask the user's
  service manager and container engine sockets, and ssh to localhost reaches only the session's own
  loopback unless you approve the host's ssh port. The Seatbelt view (macOS)
  denies the admin socket to the session, but not to a process the agent has a service of that user
  start (`launchctl`). On Windows only the process tree check applies.
- **The agent's own disk.** Transcripts, memory and history files hold whatever the agent read, in
  clear. Under `scrim run` on Linux with the namespace view, the agent reads project files with
  placeholders and other projects' `.env` files are hidden ([run.md](run.md#the-overlay)), so a
  `cat .env` shows placeholders. Not covered: an agent started outside `scrim run`; macOS, Windows
  and Linux hosts without unprivileged user namespaces, where project files stay readable and are
  only redacted on the wire; values the project scan does not find (a key whose name does not say
  secret, unless its file is listed with `all-keys:` in `run.project-files`); files other than
  those the scan, `run.project-files` and `run.fs-view-hide` name; with `run.network: open`, a
  service outside the session (a container engine, `systemd --user`) reading the files for a
  command in it;
  a project file in the short time between its creation or replacement outside the session and the
  next check; and anything the agent gets another way (a command's output, a file it is shown).
  Keep agent state on an encrypted disk.
- **Values a program in the session uses itself.** The overlay gives programs the agent starts a
  placeholder in place of each project value, and scrim injects the value only on HTTPS requests
  to its bound hosts. A value used inside the program (a JWT signing secret, an encryption key) or
  over another protocol (a database password) stays a placeholder and does not work; a value with
  no catalog entry and no inferred host is refused everywhere. `scrim run` lists each value's
  hosts, or "unbound", before the agent starts ([run.md](run.md#injection-toward-bound-hosts)).
- **Secrets in the environment under other names.** `scrim run` gives the agent placeholders only
  for inherited variables whose name says they hold a secret (`GITHUB_TOKEN`, `DB_PASSWORD`); a
  token in `MY_GH` or `STRIPE` reaches the agent as it is. The provider key variables an agent sends
  its own key in are passed through unless `proxy.credentials.<kind>` holds that key. A value such a
  placeholder stands for that a program uses itself (a database password, a signing key) does not
  work in the session ([run.md](run.md#secrets-in-the-environment)).
- **An agent that can ptrace `scrim run`.** Registering project values is refused to every process
  but the `scrim run` that started the session. Without the namespace view and with
  `kernel.yama.ptrace_scope=0`, an agent of the same user can attach to `scrim run` and act as it,
  for this as for everything else `scrim run` holds. In the namespace view it cannot.
- **setuid programs and sockets not on the list.** In the namespace view setuid programs gain no
  privileges, and the network masks cover Unix sockets by a list: a service listening at a path
  not on it, or started after the session, can still read files for the agent outside the view.
- **Every data plane replica and sidecar holds the whole redaction set.** In Kubernetes sidecar
  mode, every agent pod has every value in memory. Prefer the central deployment
  ([kubernetes.md](kubernetes.md)).

## Redaction

- **Hex digits inside a JSON `\uXXXX` escape.** JSON may write any character outside ASCII as
  `\u` and four hex digits (`\u0441` is the Cyrillic letter `с`, `\u00e9` is `é`, in every
  language). A value made of hex digits (a PIN such as `0441`) is not replaced where its digits
  are part of such an escape: the escape is one letter, not the value, and replacing the digits
  would leave JSON the provider refuses (`400 invalid unicode code point`). The value written out
  anywhere else is replaced as usual.
- **Secrets scrim does not know.** Redaction matches the values your stores hold. A secret in no
  configured store is caught only if a fallback detector recognises its format: the detectors
  cover cloud keys, API tokens of common services and AI providers, private keys, JWTs and
  database URL passwords ([configuration.md](configuration.md#redactiondetectorsdisable) lists
  them). By default they match the value as written and leave passwords and random keys with no
  known prefix or key name alone. Three opt-in settings widen them, each off by default for its
  cost or its false positives ([configuration.md](configuration.md#fallback-detectors)): the
  generic `password = ...` rule (`redaction.detectors.enable`), base64, hex and percent-encoded
  forms of a known format (`redaction.detectors.encoded`, not encodings of encodings or base64
  wrapped across lines), and an entropy check on values after a key name that says secret
  (`redaction.detectors.entropy.enabled`). A random value under a neutral name (`config.json`
  holding `"value": "..."`) is not detected even then. Point a store at every secret source the
  agent can reach.
- **Transforms the guard does not read.** By default the guard reads look-alike Unicode
  (confusables, fullwidth and mathematical letters, tag and invisible characters), values spelled
  out as NATO, digit and symbol words, and short fragments of a value spread over one request
  ([configuration.md](configuration.md#redactionguarddisable)). Not matched: spelling in other
  languages or alphabets, look-alikes outside Unicode's Cyrillic, Greek, Armenian and Latin
  confusables, fragments shorter than the minimum length (8 bytes by default), and encodings of
  encodings beyond those listed in [leak-assurance.md](leak-assurance.md#what-the-guard-decodes).
  Compressed documents in base64 (gzip, zlib, zstd, brotli, deflate) and the base85 family are
  read only with `redaction.guard.enable` naming `compressed` or `base85`: they cost a third more
  guard time on requests with base64 data, and with ten thousand values, respectively.
- **Values split across requests.** A value the agent splits across requests, including through
  server-side state such as `previous_response_id` or a WebSocket session, arrives in pieces that
  are each checked alone: only a piece of at least half the value (at least the minimum length, at
  most 24 bytes) is caught. Within one request, pieces of at least the minimum length that
  together cover the value are caught wherever they sit (`split-fragments`).
- **Short values.** Values shorter than the minimum length (8 bytes by default,
  `redaction.min-value-length`) are replaced only where they stand as a whole word: `main` in
  `git checkout main` or `/srv/main/`, not inside `domain`, `toolu_01mainX` or `130005` for
  `3000`. A letter or digit at an edge of the value needs a byte that is not one next to it, so
  `dev` is still found in `/dev/null`. They are matched raw, JSON-escaped and percent-encoded, in
  any case, and in the text an attachment carries (a PDF's text, image comments and metadata),
  never in base64 or hex, in an attachment's bytes, in the model's thinking or in protocol
  headers, and never as fragments. The guard checks values of four to seven bytes by the same rule;
  values of one to three bytes only the redactor replaces. scrim does not name short values: `scrim
  status` and the admin API's `GET /v1/daemon` report only how many there are
  (`data_plane.short_values`).
- **Protocol tokens are never replaced.** Keys, roles, block types, tool call ids, tool names, the
  model name, media types, numbers and tool schemas of a provider request leave as the agent sent
  them, and so do the `user-agent`, `x-app`, `anthropic-*` and `x-stainless-*` headers unless a
  value of the minimum length or more is in them. A value registered as `3000` therefore still
  reaches the provider as `"max_tokens":3000`; it is replaced in text, tool input and tool output.
- **Thinking with a value in it.** The model's thinking sent back is signed, so scrim never edits
  it. A thinking block of an earlier turn that holds a value of the minimum length or more is
  dropped from the request. One in the current turn (since you last wrote) refuses the request
  with `guard_refused`; write a new message and the block is dropped from then on.
- **Runs of values.** The redactor replaces runs of at least half a value (the first name and the
  space after it, for a name) only for values of several words of up to 64 bytes. A run of another
  value (half a token the agent truncated, a reversed line) is left to the guard, which repairs it
  and counts it against `redaction.guard.max-repairs`.
- **Case.** Values are replaced in any ASCII case (`POSTGRES` and `PostgreSQL` for `postgres`),
  inside longer words too, and the placeholder records the case so restoring it gives back the
  same bytes. The case is lost only for a value with letters flipped past its 64th letter and
  not all in one case, and where the guard (not the redactor) replaced a value: those restore to
  the value as stored. The `scrim exec` broker does not read the case suffix and refuses a
  command that holds one.
- **Text in image pixels is not read.** Under the default `redaction.binary: scan`, scrim decodes
  images, PDFs and other attachments and scans their bytes, metadata and document text. A PDF
  holding a secret is sent as its text with the secret replaced; any other attachment holding one
  is replaced by a note saying scrim held it back, so the model does not see it. It does not
  recognise text rendered into pixels (no
  OCR), audio or video content, or PDF text drawn with fonts whose encoding needs a ToUnicode map to
  read. A screenshot of a terminal showing a secret reaches the provider. Keep secrets off screen
  when the agent takes screenshots.
- **Attachments referenced by URL are fetched by scrim, other references are refused.** Under the
  default `redaction.remote-attachments: inline`, scrim fetches an image or document URL itself,
  scans it and sends it inline. It sends no credentials, so a URL that needs the agent's own
  authentication fails (presigned URLs work), and it fetches only from public addresses unless
  `redaction.remote-attachments-allowed-networks` names the network. Through an upstream proxy, the
  proxy resolves names scrim cannot. A provider file ID passes only when its upload went through
  scrim on the same route and replica since the last restart, among the last 4,096 uploads of
  that route; Cloud Storage and S3 locations,
  YouTube URIs and other file IDs are refused, and so is any reference in a WebSocket message.
  `pass` forwards references unfetched (weakening, reported by `scrim status` and `scrim doctor`).
- **Attachments scrim cannot decode are held back.** Encrypted PDFs, archives other than gzip and
  ZIP with deflate, and parts past the scan bounds (64 MiB decoded or inflated, 100,000 objects,
  nesting depth 4, 2 seconds plus 250 ms per MiB) are replaced by a note under `scan`, or refused
  with `unscannable_content` where the API has no text block to put there (realtime audio, Gemini
  Live). Set `redaction.binary: pass` to forward them unscanned; that is weakening and reported by
  `scrim status` and `scrim doctor`.
- **Large attachments add latency under `scan`.** Each part is decoded and every view of it goes
  through the redactor and the guard: about 55 ms per MiB for an image and 250 ms per MiB for a
  text-heavy PDF on the reference machine (design.md of the `binary-parts-policy` change).
- **Clients that pin certificates** fail to connect under TLS interception. That fails closed, but
  such a client cannot be used through the forward proxy, transparent or DNS modes, except from a
  `scrim run` session, where scrim relays it unread after an `egress.raw` decision.

## How traffic reaches scrim

- **The wrapper, base URL and forward proxy modes rely on the agent using the settings it is
  given.** They stop accidents, not an agent or a prompt-injected command that sets out to reach
  the provider directly. `scrim run` with the `scrim` or `proxy-only` network (Linux, no root), transparent
  mode, Kubernetes injection with a NetworkPolicy and managed agent settings enforce; DNS override
  is bypassed by connecting to an address; hooks see tool results and prompts, never the model
  traffic. [interception.md](interception.md) has the table.
- **The `scrim` and `proxy-only` networks are Linux only, and mask Unix sockets by list.** They
  need unprivileged user namespaces; where there are none, and on macOS and Windows, the default
  `auto` is `open`, which keeps the gap above. They are not available on macOS or Windows. The
  macOS Seatbelt view hides files, not the network: a Seatbelt
  rule set that only lets scrim's listeners through would still leave name resolution and XPC
  services reachable ([run.md](run.md#agent-network)). Inside it, the well-known sockets of programs that would act
  outside the session are masked (buses, name resolvers, displays, container engines, tmux and
  screen, editor servers, ssh and gpg agents, ssh `ControlMaster` sockets under `~/.ssh`), but a
  socket at a path not on the list, or one created after the session starts, is still reachable.
  Because of the masks, tools that talk over the buses (`nmcli`, `resolvectl`, `timedatectl`,
  desktop notifications, the Secret Service keyring), GUI programs, the clipboard, and signing
  with gpg do not work inside the session (ssh keys sign through scrim's agent). ssh and git over
  under `proxy-only` ssh and git over ssh cannot connect, and scrim's database proxies and chained
  upstreams are not reachable from the session ([run.md](run.md#agent-network)).
- **`scrim run` hides scrim's own files from the whole session.** A file or sops store's `root` (or
  the listed `files` of a sops `files` store), the target of every `file:` reference and scrim's key
  and state directories are covered for the agent and every process it starts, so a tool that reads
  the same files (`sops`, a deploy script that decrypts a project's secrets) fails inside the
  session. Keep a store's `root` apart from files the project needs
  ([sops.md](stores/sops.md#inside-scrim-run-sessions)).
- **Connections scrim cannot intercept are relayed unread once allowed.** In a `scrim run` session,
  a `CONNECT` tunnel to a host with its own CA or that asks for a client certificate (`kubectl`,
  `talosctl`, `helm`, `flux`), and a WebSocket upgrade through the tool proxy, pass byte for byte
  after an `egress.raw` decision: no credential injection, no response redaction and no value scan
  on them ([interception.md](interception.md#connections-scrim-cannot-intercept)). Without a session
  they fail as before.
- **Browsers in the `scrim` and `proxy-only` networks run headless.** The display is masked on
  purpose. Chromium in the session trusts scrim's CA through a session NSS database only when
  `certutil` is installed and `~/.pki/nssdb` exists (namespace view); Firefox profiles are not
  covered ([run.md](run.md#proxy-only-and-the-masked-sockets)).
- **MCP-only use intercepts nothing.** The agent's model requests go straight to the provider.
- **WebSocket restore covers the Realtime and Gemini Live protocols.** Client messages on every
  provider route are redacted and guarded like request bodies. Placeholders in provider messages
  are restored for the OpenAI Realtime API (`/v1/realtime`; on a Foundry route also Azure
  OpenAI Realtime under `/openai/` and Azure Voice Live at `/voice-live/realtime`), the Responses API WebSocket mode
  (`/v1/responses`) and the Gemini Live API (`BidiGenerateContent` on the Gemini API and Vertex
  AI). Elsewhere the agent sees placeholders: OpenAI's GPT-Live sessions (`/v1/live/sessions`)
  and any other WebSocket on a provider route. Azure OpenAI's own host
  (`<resource>.openai.azure.com`) has no route. Server messages are not written by capture mode.
  Other upgrades than WebSocket are refused (`501 upgrade_unsupported`).
- **Audio is not restored, transcripts are.** A model that reads a placeholder aloud says the
  placeholder, not the value, and scrim cannot change audio. The transcripts the provider sends
  with it (Realtime `response.output_audio_transcript.*`, Live `outputTranscription`) carry the
  placeholder as text and are restored, so the value is in the transcript and not in the sound;
  likewise the provider's transcripts of the user's audio. Audio the agent sends is a binary part
  ([Redaction](#redaction)): a value spoken by the user reaches the provider. scrim adds no
  instruction telling the model to avoid saying placeholders (see the
  [design note](../openspec/changes/archive/2026-12-14-websocket-provider-restore/design.md)).
- **Amazon Nova Sonic's bidirectional stream does not work through scrim.**
  `InvokeModelWithBidirectionalStream` is an HTTP/2 event stream whose request body stays open for
  the whole session; scrim reads a request body whole before forwarding it, so the session never
  starts.
- **A running scrim keeps its own upstream proxy.** `scrim run` chains an inherited `HTTPS_PROXY`
  behind scrim only when it starts scrim itself; a scrim already running (a service, or the
  background daemon an earlier `scrim run` started) uses the upstream proxy it was configured with
  for every session, and `scrim run` only warns when yours
  differs ([run.md](run.md#corporate-proxies)). Runtimes with their own trust store (Java, for one)
  do not trust scrim's CA inside the session ([run.md](run.md#limitations)).
- **Plugins do not use the upstream proxy.** A plugin's own outbound connections follow the
  environment its `env` map gives it; set `HTTPS_PROXY` there for a plugin that needs the proxy
  ([configuration.md](configuration.md#upstream-proxy)). Connections already open when the proxy
  changes keep their route until they close.

## Implementation

- **A few copies on the boundary between the control plane and the data plane are not zeroed.**
  The snapshot carries every value to the data plane over gRPC, and asks and captures carry
  Kubernetes tokens and captured values back. Both sides zero the buffers they encode a message
  into, the buffers they receive DATA frames into and the bytes they decode from (design.md of the
  `transport-copy-zeroing` change). These copies are not:
  - In the data plane, h2's read buffer when it is reallocated while it holds part of a frame: the
    part already read stays in the old buffer, which is freed without zeroing.
  - In the data plane, DATA frames shorter than 256 bytes (1 KiB under `--stdio`), which h2 copies
    into its reused write buffer: a small ask or capture, or the tail of a longer message.
  - Under `--stdio` (Windows), tokio's stdin and stdout buffers, which every byte passes through.
  - The kernel's socket or pipe buffers.

  Plugin connections do not zero gRPC's transport buffers ([plugins.md](plugins.md#secret-handling)).
- **Credentials that SDKs and HTTP clients take as strings are copied out of scrim's secret
  type.** Go strings cannot be wiped; scrim builds them as late as it can and keeps none for
  longer than one request, except where a library keeps its own:
  - Bearer tokens of stores, notifiers and audit sinks are one header string per request. Go's
    HTTP client copies them into its reused per-connection write and TLS buffers, where they stay
    until later writes overwrite them. HTTP/2 header compression is off, so no header stays in a
    connection's compression table.
  - The upstream proxy password is one `Proxy-Authorization` string per CONNECT. For a plain
    `http://` destination reached through an authenticating proxy, Go only authenticates from the
    proxy URL's user info, so the password is in that URL as a string, and Go keeps it with the
    pooled connection while the connection stays open (90 seconds when idle).
  - AWS static keys are new strings for each signature. The SDK's SigV4 signer builds
    `AWS4` plus the secret key once a day per region and service and keeps the derived signing key
    until the next day; the session token is a header string per request. Credentials from the
    default chain (environment, shared files, instance metadata, web identity) and assumed roles
    are kept as strings in the SDK's cache until they expire, which for environment and file
    credentials is the adapter's lifetime.
  - Google's x/oauth2 keeps the current access token as a string until it expires (about an hour)
    and a service account's parsed private key for the adapter's lifetime. Azure's azidentity keeps
    the client secret for the adapter's lifetime and access tokens until they expire.
  - Vaultwarden's login form values are strings for the length of the login.
- **Short credentials of scrim's own are not redacted.** scrim's own credentials (notifier
  tokens, the admin and metrics tokens, audit sink, Valkey, NATS and Postgres passwords, signing
  keys, store credentials) are in the redaction set, but a value shorter than 8 bytes is left out
  and named in a warning at start-up and on reload, because redacting it would rewrite unrelated text. Per-agent
  store tokens (`identity.store-credentials`) and the edge forwarder's token file are not in the
  set either: scrim does not keep the first in memory, and the second lives in the agent pod.
- **The chart's generated edge CA is not name-constrained.** The edge listener has a CA of its own,
  trusted only by the edge forwarders, and a CA scrim generates is constrained to the edge names.
  Helm cannot add name constraints, so the edge CA the chart generates can sign for any name; only
  the forwarders trust it, but its key should be protected like the interception CA's. Supply a
  constrained one with `edge.ca.existingSecret` ([edge-forwarder.md](edge-forwarder.md#the-edge-ca)).
  While `edge.legacy-interception-certificate` is on during an upgrade, forwarders from 1.0 still
  trust the interception CA for the edge listener.
- **Added request latency is above the performance spec's 5 ms target on the reference runner.**
  The target (5 ms on a 1 MB body with 1,000 secrets, 10 ms with 10,000) is measured on an agent's
  next turn, where the guard's verdict cache, the redactor's segment cache and the codec plan cache
  skip what one request earlier already went through. On a loaded ho-z10 that took 6.9 to 8.4 ms
  at p99 in #194's runs (7.0 ms with 1,000 secrets); a Xeon W-2295 takes 2.1 to 3.2 ms. A segment
  holding a replaced value is redacted again on every turn (only its detector scan is skipped), so
  a conversation full of values costs more than one without. The plan cache covers Anthropic
  Messages only; other APIs are parsed whole on every request. The redactor's cache is off for a
  set with the entropy detector, encoded forms, format-preserving placeholders, nested values or a
  value containing `,{`. A 1 MB body seen for the first time, any body with `redaction.guard-cache`
  and `redaction.redactor-cache` off, a body under 32 KiB (always checked whole), and the first
  request after a snapshot push (which starts empty caches) go through every decoder: 9.8 to
  27 ms at p99 on ho-z10 before #188 turned on the default guard transforms, and 48.9 ms with
  10,000 secrets after (target 60 ms). Each release reports these against the targets; a miss
  does not fail it ([performance.md](performance.md#latency-report)).
- **The performance gate compares work and relative time, not absolute latency.** A pull request
  fails when its hot paths execute more instructions or allocate more than its base (1% and 2%),
  or run slower than the base by more than 10% with 95% confidence, both measured in the same job.
  Smaller changes pass one at a time and add up; the release's work trend against the previous
  release shows the drift. Instruction counts do not see cache misses, memory layout or how the
  guard's worker threads spread over cores, which only the timing comparison and the release's
  latency report measure, on a shared machine. Paths outside the gate's rows (sockets, TLS, the
  tool proxy's HTTP path) are not compared at all
  ([performance.md](performance.md#what-the-gate-does-not-catch)).

## Identity and per-agent settings

- **Same-user processes share an identity.** Peer credentials identify the Unix user, so your
  shell and editor are that user's identity too. An agent that runs as root or can `ptrace` another
  agent can act as it. Run agents as separate users or in containers when they must not
  impersonate each other.
- **Session tokens and Kubernetes tokens are bearer credentials toward scrim.** On the agent API
  and Unix sockets a session token only works inside the session's process tree, but on the TCP
  base URL and forward proxy listeners, which cannot see the client's process, any same-user
  process that holds the token is that session. Any process in a pod that can read the projected
  service account token is that agent ([identity.md](identity.md#what-this-does-not-protect-against)).
- **`identity.kubernetes.unmapped: derive` makes every pod that can mint a token for scrim's
  audience an agent** named `NAMESPACE/NAME`. It is off by default; with it on, keep that audience
  to your agent pods ([identity.md](identity.md#kubernetes-service-accounts)).
- **`redaction.limit-to-agent-identity` is a weakening setting.** With it on, a session's provider
  requests are not redacted for values its store credential cannot read. The data plane checks the
  session token, not the process tree it was minted for, so a process that steals a session token
  gets that session's narrower redaction. It applies only to agents with a static credential in
  `identity.store-credentials`: Kubernetes passthrough agents and agents that log in by token
  exchange are never narrowed (they keep the whole redaction set). [identity.md](identity.md#redaction-identity)
- **OCSP for client certificates is checked by the control plane, not stapled.** With
  `identity.client-certificates.ocsp.enabled`, the first connection of each certificate waits for
  its responder, the responder learns which certificates connect, and with the default `fail-closed`
  a responder outage refuses every certificate no current CRL covers. Without CRLs or OCSP, a stolen
  client certificate and key work until the certificate expires; use short-lived certificates
  ([identity.md](identity.md#revocation)).
- **Per-agent store identity is not available for every store.** `openbao`, `vault`, `gcpsm`,
  `azkv`, `infisical`, `doppler`, `onepassword`, `bws` and `vaultwarden` take per-agent
  credentials, and `awssm` and `ssm` take a per-agent identity by token exchange only
  (`identity.store-login` with `aws-web-identity`), so `redaction.limit-to-agent-identity` never
  narrows them; a store configured for one that does not (`env`, `file`, `sops`,
  `keyring`, `kubernetes`, plugins) refuses every use. 1Password takes Connect tokens only, not
  service account tokens. Vaultwarden needs an account per agent (a seat each on bitwarden.com).
  [identity.md](identity.md#stores-without-a-token-exchange)
- **Agents cannot write to some stores as themselves.** AWS, Azure Key Vault, Infisical, Doppler and
  1Password Connect cannot say whether an identity may write without writing, so agents' writes to
  them are refused by default; a store left out of `identity.refuse-unchecked-writes` takes them
  with scrim's own identity, unchecked. Where the check runs, the value is still written by scrim's
  identity after the agent's said it may. [identity.md](identity.md#what-is-checked)
- **Some per-agent checks read the value as the agent.** AWS, Azure Key Vault, Infisical and Doppler
  have no call that says whether an identity may read a secret, so the check reads it with the
  agent's credential and wipes it unread.

## Several replicas

- **The state database and the placeholder key together reveal every live scrim token.** Replicas
  share session, service account and identity tokens through PostgreSQL, sealed under a key derived
  from the placeholder key, so every replica redacts them. Whoever holds both the database (or a
  backup of it) and the placeholder key can open them until they expire. Someone who can write the
  database can delete the rows, and a token is then redacted only by the replica that minted or
  verified it.
- **Decision links need a shared key outside the Helm chart.** Without `approvals.signing-key`,
  each process signs with a random key, and links stop working on restart and on other replicas
  ([approvals.md](approvals.md)). The chart generates and keeps one, except when it is rendered
  with `helm template` (Argo CD): there it needs `secrets.existing.approvals`
  ([kubernetes.md](kubernetes.md#approvals-signing-key)).

## What the tests do not cover

- **Hosted stores without an emulator are not in the end-to-end matrix**: Google Secret Manager,
  Azure Key Vault, 1Password, Doppler and Bitwarden Secrets Manager. SSM, Kubernetes, SOPS, the
  keyring, `env` and plugins are not in it either. Their adapters pass the store conformance suite
  against fakes or containers, and they feed the same redaction set as the stores in the matrix.
  The matrix covers the file store, OpenBao, Vault, AWS Secrets Manager (LocalStack), Vaultwarden
  and self-hosted Infisical.
- **Google and Azure token exchange are tested against in-process fakes only**, as is an agent's
  own Vault JWT login (`TestAgentCanJWT`). An agent's OpenBao JWT login, and the Vault store's own
  JWT login, are tested against real servers.
- **AWS per-agent identity is tested against LocalStack, which does not verify the web identity
  token or enforce IAM.** The assume-role flow and the session name CloudTrail records are tested;
  the refusals are not, against real IAM.
- **The Kubernetes cell of the matrix and the load tests run in CI, not in the release
  workflow**, so their results are not among a release's files. The Kubernetes cell
  (`e2e-matrix-kubernetes`) and the in-process multi-replica test (`TestReplicasLoad` in the
  `scale` job) run on every change. The proxy-level load test (`load.yaml`: three replicas in
  podman) runs its 60-stream smoke profile only on changes to the request path, and the
  1,000-stream full profile weekly, on demand, or on a pull request labelled `load-test:full`.
- **The agent drivers of the leak suite cover one provider API each and pinned releases.** `scrim
  audit run --driver` plays the agent sessions with Claude Code and OpenCode on the Anthropic
  Messages API and with Codex on the Responses API over WebSocket, at the versions CI pins
  ([leak-assurance.md](leak-assurance.md#agent-drivers)). OpenCode on OpenAI or Gemini, other
  agents, and other releases are covered by the built-in synthetic agent and the bypass matrix,
  not by the real CLIs.
- **Fuzzing for a release is 45 minutes per target.** The targets run in parallel, so this adds
  about 25 minutes to a release. It starts from the corpus the nightly runs (1 hour per target)
  keep on the `fuzz-corpus` branch, so its coverage depends on those runs having happened; the
  release results give the hours behind the corpus and name any target whose corpus no nightly
  run had updated for 48 hours, without failing the release. Each target fuzzes in one process on
  a 4-core GitHub-hosted runner (Go fuzzing uses every core, libFuzzer one). The Go
  corpora are not minimised, Go having no minimiser, so they only grow. The scrim-llm stream
  parsers and codecs have no fuzz target of their own; their recorded streams seed the redaction
  targets ([leak-assurance.md](leak-assurance.md#fuzzing)).

## Real values in the session

Programs in a `scrim run` session read the real values of the project's files and the environment
by default ([run.md](run.md#real-values-and-egress)). The model never sees them, but the programs
can send them anywhere they can reach, and under the [scrim network](run.md#the-scrim-network)
every connection and DNS query of the
session goes through scrim. What it does not cover:

- **Where the host cannot give the scrim network, only traffic through the forward proxy is
  checked.** On macOS, Windows and Linux without unprivileged user namespaces (containers under
  Docker's default seccomp profile among them, see [Platforms](#platforms)) `run.network: auto` is
  `open`: a program that ignores `HTTPS_PROXY` (most Go and Rust binaries built without proxy
  support, `nc`, a raw socket), a protocol other than HTTP, DNS queries and UDP go out directly, and
  the session can start processes outside it (`systemd-run --user`, a D-Bus activated service, a
  container through the podman or docker socket) that read the files as you do and are not watched.
  `scrim run` says so when it starts such a session.
- **A connection scrim cannot read is decided by address, not by content.** TLS without a server
  name, ssh, a database protocol or any other protocol that is not HTTP or TLS: to a private
  address it goes through unchecked, to a public address it is asked about once per address
  (an "always" answer lets every later connection to it through). A value carried that way, or to a
  private address (a host on your LAN, a VPN peer in a private range), is not seen. A client that
  pins its own certificate fails its first connection to a host; later connections to that host are
  treated as unreadable and decided by address.
- **UDP other than DNS and ICMP do not leave the session.** QUIC falls back to TCP in most clients;
  a program that needs another UDP protocol (WireGuard, a game, mDNS) does not work in the session.
- **DNS answers are checked by name only.** A queried name is refused when it carries a watched
  value as written; a value split over labels, encoded (hex, base32) or spread across queries is not
  recognised.
- **What stays outside the session.** Files the session writes for something outside to run later
  (shell rc files, systemd user units, autostart entries, git hooks of other repositories) carry a
  value out once the session is over; a Unix socket at a path not on the mask list, or one created
  after the session starts, still reaches a service outside it. A server the session starts listens
  on its own loopback, which the host cannot reach. A service on the host's loopback is reached after
  an approval of its port; once approved "always", what goes to it is not read by scrim, and a port
  that runs commands (sshd, a container engine's TCP socket) lets the session act outside it.
- **Podman in the session pulls its images again.** Its store is the session's own and is removed
  when the session ends; a container cannot reach the podman socket of the host, and docker is not
  available in the session.
- **A value split across requests, or encoded in a way the guard does not read** (encrypted,
  compressed unless `redaction.guard.enable` names it, spelled out), leaves unnoticed, as for
  provider traffic ([Redaction](#redaction)).
- **Short values are not watched.** Values shorter than 8 bytes, and words of letters only shorter
  than 12 bytes, are redacted from provider traffic but not checked on egress: they appear in
  ordinary requests and would ask on each one.
- **A request body larger than 32 MiB** that carries a watched value is cut off
  mid-stream rather than held for an approval, so part of it may have been sent before the value
  was found; the part with the value is not sent.
- **"Always" grants follow the value, not the file.** They stop matching when the value changes or
  the placeholder key rotates, and they keep matching the same value in another project.
- **An approval is only as strong as the approver's channel.** Approve from a terminal outside the
  session ([approvals.md](approvals.md#admin-api)). Desktop notifications get buttons only for
  sessions on the `scrim` or `proxy-only` network, which cannot reach the session bus; for any
  other session they show the commands instead ([approvals.md](approvals.md#desktop)). Another
  program of your user outside the session that can talk to the notification server can still
  dismiss a notification, but cannot press its buttons.

The stricter mode, `run.project-overlay: true` and `run.environment-placeholders: true`, keeps the
values out of the session altogether on Linux with the namespace view, at the price of programs
that use a value themselves.

## Limits of particular features

These pages list their own limits in more detail:

- [run.md](run.md#limitations): `scrim run` with Codex, OpenCode and Gemini CLI (Google account
  sign-in and Vertex AI are not served), custom model providers and trust stores.
- [interception.md](interception.md#what-it-does-not-protect): what hooks-only mode leaves uncovered.
- [approvals.md](approvals.md#tool-call-approvals): tool-call approvals rely on the agent running
  its tool-call hook. Claude Code, Codex and Gemini CLI do; OpenCode has no command hooks. An
  agent that can edit its own settings file can remove the hook (managed settings can keep hooks in
  place, but `scrim install --managed-settings` does not write them yet). Rules match the redacted
  command as text, so a command built to look different (encoded, split across files, run through a
  script the agent wrote) gets past a rule on its text. Codex and Gemini CLI run the tool when their
  hook cannot start or times out, even with `--fail-closed`.
- [ssh-agent.md](ssh-agent.md#limitations): `IdentityAgent` in `~/.ssh/config`, RSA and ECDSA keys
  that cannot be wiped, encrypted and security keys (your own work only through your own agent),
  key files created after the session started, and, on macOS with the Seatbelt view, `ssh -i` or
  `IdentitiesOnly` without a `.pub` next to a hidden key (Seatbelt cannot show the key's public half
  in place of the file, as the namespace view and the home mirror do).
- The store guides, each under "Limitations": for example [openbao.md](stores/openbao.md#limitations),
  [infisical.md](stores/infisical.md#limitations), [gcp.md](stores/gcp.md#limitations),
  [doppler.md](stores/doppler.md#limitations) and [local.md](stores/local.md#limitations).
- [stores/sops.md](stores/sops.md#limitations): a writable sops store encrypts only to its
  configured recipients, but a session that can write a store file (a listed file that did not
  exist when it started) can replace or delete it; and a write made while a `sops edit` of the same
  file is open is lost when that edit is saved.

## Platforms

- **On Ubuntu 23.10 and later the namespace view needs an AppArmor profile for scrim.** With
  `kernel.apparmor_restrict_unprivileged_userns=1` (the default there) and no profile, `scrim run`
  falls back to the home mirror, which a tool that opens a credential file by its real path gets
  around, and the `scrim` and `proxy-only` networks are not available (`auto` is `open`). `scrim
  run` and `scrim doctor` name the
  cause and the fix, `sudo <path of scrim> install --apparmor`
  ([install.md](install.md#ubuntu-apparmor-and-the-namespace-view)); `scrim install --system` writes
  it for `/usr/local/bin/scrim`. The profile is bound to one path: a binary moved elsewhere has none
  until the command runs again for it, and a profile on a path your user can write (`~/.local/bin`)
  lets anything that replaces the binary there create user namespaces. No deb or rpm package
  installs the profile, since the release ships none.
- **Inside a container, the namespace view and the `scrim` network depend on its seccomp profile.**
  Under podman's default profile `scrim run` gets both, also with `--cap-drop=all` and
  `no-new-privileges`. Docker's default profile, used by Docker Engine, Docker Desktop and dev
  containers on Docker, refuses every new namespace to a container without `CAP_SYS_ADMIN`, and no
  order of the calls gets around it: `scrim run` can only fall back to the home mirror and the open network,
  as on a host without user namespaces, but only with `run.allow-degraded` set; without it, the
  default, `scrim run` refuses to start the agent. containerd's default profile (Kubernetes
  `RuntimeDefault`) is derived from Docker's and should be expected to do the same; it, gVisor, Kata
  and Codespaces are not tested. `scrim run` and `scrim doctor` name the seccomp filter as the cause
  and give the fix: a profile that allows the namespace calls, or podman
  ([install.md](install.md#containers-seccomp-and-the-namespace-view)).
- **The macOS session view is a Seatbelt profile, not a mount.** `scrim run` hides files from the
  agent with `sandbox-exec` ([run.md](run.md#seatbelt-view-macos)). Seatbelt cannot show another file
  at a path, so a credential file a tool profile replaces with placeholders is hidden instead, and a
  tool that reads it at its fixed path, ignoring the profile's variable, fails rather than reading
  placeholders; project files a hide pattern matches are unreadable rather than shown with
  placeholders. Apple marks `sandbox-exec` deprecated; where it is missing or cannot apply a profile
  (inside another Seatbelt sandbox), `scrim run` falls back to the home mirror with a warning, and
  hidden files are then readable by their absolute paths.
  Seatbelt does not nest, so an agent cannot use its own Seatbelt sandbox (Codex's `--sandbox`,
  Claude Code's sandbox mode) inside the session: run Codex with `--sandbox danger-full-access`
  and Claude Code with its sandbox off, or set `run.fs-view: home` and give up the protection of
  absolute paths ([run.md](run.md#seatbelt-view-macos)).

- **The macOS binaries are not notarised.** The release workflow signs and notarises them only
  when Apple's signing credentials are set as repository secrets, and they are not set yet
  ([install.md](install.md#for-maintainers-macos-signing-and-notarisation)). The release notes say
  so, and a browser download has to have its quarantine attribute cleared after you verify it. The
  checksums are signed and every archive has provenance either way.
- **Windows runs a subset of scrim** ([install.md](install.md#windows)). scrim refuses to start on
  Windows, naming the setting, when any of these is configured: `proxy.socket` (Unix socket LLM
  listeners), `proxy.transparent-listen` and `interception.ebpf.cgroups` (transparent and eBPF
  interception), `exec.commands` (brokered commands, `secret_exec`), `databases` (the database
  proxies), `api.permissions` other than `0600` and `api.group`, `identity.peers` selectors by
  `uid:`, `gid:` or `group:`, and `dataplane.memory-lock: require`.
- **On Windows, other accounts are not told apart.** A caller on scrim's sockets is either the
  account scrim runs as or unknown; `identity.peers` can name only that account. Separate agents
  with `scrim run` session tokens. A peer is identified by the process ID Windows records when it
  connects; if that process exits and the ID is reused before scrim looks it up, the new process's
  account is the one checked.
- **Read-only directories for brokered commands need Linux.** `exec.commands.<name>.read-only-dirs`
  is enforced with a mount namespace; configuration validation refuses it on macOS
  ([exec-broker.md](exec-broker.md#read-only-directories)).
- **Not on Windows:** plugins, the ssh-agent in `scrim run` (`SSH_AUTH_SOCK` is left as it is, so
  the session can use your own agent's keys), the session filesystem view (credential files in your
  profile stay readable from the session), the docker credential helper when neither a symbolic nor a
  hard link to `scrim.exe` can be made, `scrim install`, the Windows certificate store (`scrim ca install`
  writes the bundle files only; import the CA with `certutil -user -addstore Root`), configuration reload on
  `SIGHUP` and the CA directory lock between two processes. The configuration reloads only when a
  watched file changes (`config.watch`, on by default); with `config.watch: false` a change needs a
  restart. The admin API has no reload call on any platform.
- **The Windows data plane does not lock its memory or suppress crash dumps.** Values can be paged
  to disk and end up in a Windows Error Reporting dump. Keep the page file and dumps on an encrypted
  disk (BitLocker).
- **Windows binaries are not Authenticode-signed**, so SmartScreen may warn about a browser
  download. Verify them with the signed checksums and provenance.
- **On Windows the capture directory's check skips ACEs that apply only to what is created
  inside it.** Both planes refuse a `proxy.capture.dir` owned by another account or whose DACL
  grants another account access, and the data plane refuses a symbolic link or junction, but an
  inherit-only ACE is not read and the capture files inherit it. Let scrim create the directory,
  or keep it under your profile.
- **Windows has no race detector run in CI.** The Go tests run there without `-race` (it needs cgo);
  Linux CI runs every package with it. Packages and tests that cannot run on Windows are listed with
  their reason in `scripts/test-windows.sh` and in `//go:build unix` constraints.
