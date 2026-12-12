## Why

Under `scrim run`, every `CONNECT` through the forward proxy is TLS-intercepted. That breaks the
clients that bring their own trust: `kubectl`, `helm`, `flux` and `talosctl` trust their cluster's
CA from the kubeconfig or talosconfig (never the system store scrim's CA is added to) and present a
client certificate the server checks. They fail with `x509: certificate signed by unknown
authority`, and an intercepted tunnel would drop the client certificate anyway. The fallback for
clients that refuse scrim's certificate exists only on redirected connections. The tool proxy also
refuses every protocol upgrade, so `kubectl exec`, `port-forward` and `cp`, MCP over WebSocket and
dev server hot reload fail with `upgrade_unsupported`. Headless Chromium in a session fails every
HTTPS page with `ERR_CERT_AUTHORITY_INVALID` because it reads its roots from the NSS database in
`~/.pki/nssdb`, not from `SSL_CERT_FILE`, and headed browsers fail because the session has no
display.

## What Changes

- Changed: for a client that proves a `scrim run` session, a `CONNECT` tunnel scrim cannot
  intercept is relayed byte for byte after the same `egress.raw` decision as a redirected connection
  scrim cannot read (`connection://host:port`; private addresses other than loopback relay without a
  decision). A tunnel cannot be intercepted when the client refused scrim's certificate for that
  destination before, or when a probe (one TLS handshake, cached 10 minutes) finds that scrim does
  not trust the server's certificate or that the server asks for a client certificate. A denied
  relay answers the `CONNECT` with 403 `egress_denied`. Hosts scrim routes (model providers,
  credential bindings, capture rules) are always intercepted. Clients without a session keep
  today's behaviour.
- Changed: a protocol upgrade (WebSocket) through the tool proxy from a session's client is decided
  as `egress.raw` and then relayed unread: the handshake goes upstream without the proxy
  credentials, and after the `101` the bytes pass untouched. Messages are not redacted (the LLM
  proxy's WebSocket path is bound to provider routes and codecs). Without a session the upgrade is
  still refused with `upgrade_unsupported`.
- New: `scrim run` gives the session a browser trust store of its own: an NSS database in the
  session directory that trusts scrim's CA, mounted over `~/.pki/nssdb` (namespace view, only when
  that directory exists) or linked from the home mirror. The user's database is never written. A
  warning says why when it cannot (no `certutil`, no `~/.pki/nssdb`) and a browser is likely.
- New: in the `scrim` and `proxy-only` networks, where X11 and Wayland are masked on purpose, `scrim
  run` warns before the agent starts when a browser MCP server (Playwright, chrome-devtools,
  Puppeteer) is configured in the session, and says to run it headless or broker it with
  `display: true`. The display stays masked.

## Impact

- Specs: interception (forward proxy mode, new "Connections that cannot be intercepted are relayed
  after a decision", "Session browser trust store", "Browser MCP servers in a session without a
  display"), credential-injection ("Protocol upgrades are refused" becomes "Protocol upgrades are
  relayed after a decision").
- Code: `dataplane/crates/scrim-toolproxy` (`relay.rs`, `proxy.rs`, `upstream.rs`,
  `transparent.rs`), `internal/ca` (`NewNSSDB`), `internal/run` (`browser.go`, `run.go`).
- Security trade-off: a relayed connection is not read by scrim at all, no credential injection,
  no response redaction, no value scan. It is the same trade-off `egress.raw` already makes for
  ssh and database connections, and it is only taken after that decision.
