## Why

The scrim session network redirected every TCP connection, loopback included, to `scrim run`'s
egress listener. That broke localhost development and opened a way to the host:

- A dev server on `127.0.0.1` looked like it listened on `::1` as well, because the check for a
  listening port matched the port only. `curl localhost:8000` tried `::1` first, connected to the
  egress listener, and got a reset. Every closed loopback port looked open, so `wait-on`,
  Playwright's `webServer` and `nc -z` saw every port as ready.
- A loopback port nobody in the session listened on was relayed, raw and without a decision, to the
  host's own `127.0.0.1` services, through the forward proxy as scrim's user. Any program holding
  the session's proxy credentials could ask for the same relay itself.
- Each connection to a server in the session went through the single-threaded keeper with a
  blocking `connect()`. One hung listener stalled all loopback traffic, and after the keeper's
  deadline a late reply was read by the next request: a re-cover of a hidden file could take a
  stale empty reply as success.
- An IPv6 default route was always added in the namespace. On a host without IPv6 to the internet,
  IPv6 connections were accepted by the egress listener and then failed, instead of failing at once,
  so clients that try IPv6 first did not fall back to IPv4 (`ssh -6`, and on some hosts plain
  `git fetch` over ssh: "Connection closed by ... port 22").
- `/tmp` was shared with the host: a daemon started in the session (`gopls -remote=auto`, whose
  socket is `/tmp/gopls-*-daemon.<user>`) kept the session's network and view after the session,
  and editors outside used it.
- The session's podman store was removed only when `scrim run` ended normally; after a crash it
  stayed, often gigabytes.
- Failed connections out of the session were logged at debug level only.

## What Changes

- Loopback is the session's own: the namespace's nftables table no longer redirects connections to
  `127.0.0.0/8` or `::1`. Servers the session starts are reached directly, and a port neither the
  session nor the host listens on refuses the connection. DNS to any address, a loopback stub
  included, still goes to scrim's resolver.
- Host loopback services are asked about per port (owner decision): a prerouting chain lets the
  kernel look up the destination's socket; a SYN that no socket of the session takes, to a port in
  the set of ports the host listens on, is steered by TPROXY to the egress listener with its
  destination unchanged. `scrim run` passes the host's listening ports at start and every half
  second through the keeper. Where the kernel lacks the socket or TPROXY expressions, the table is
  installed without the chain and the host's loopback is unreachable.
- The forward proxy decides a redirected connection to a loopback or unspecified address as
  `egress.raw`, always as a raw connection and under the name `localhost`
  (`connection://localhost:<port>`, both families, whatever name the client sent), instead of
  relaying it without a decision. "Always" leaves a grant per port.
- The keeper no longer dials loopback for `scrim run` (the dial request, its socket mark and the
  redirect exception go). Its replies carry the request's ID, and a reply to an earlier request
  that timed out is dropped.
- The namespace gets an IPv6 default route only when the host has an IPv6 route to the internet. A
  redirected raw connection to an IPv6 address the host cannot reach is retried on the IPv4
  addresses of the same name, of the same kind (public or private), never loopback.
- A session in namespaces of its own gets `TMPDIR` under its cache directory,
  `$XDG_CACHE_HOME/scrim/sessions/<id>/tmp`, removed with it (not when `XDG_RUNTIME_DIR` is unset,
  since scrim's runtime directory then lives under the temporary directory).
- `scrim run` holds a lock on the session's cache directory while the session runs. At the start of
  a session it removes the cache directories of sessions whose lock is free, and those without a
  lock file (from older versions) once they are a day old, podman stores included.
- Connections out of the session that scrim could not carry are logged at warning level, to
  `run-daemon.log` rather than the agent's terminal; the data plane logs a raw connection it cannot
  connect at warning level.

## Impact

- Affected specs: interception (session loopback, IPv6, temporary directory, cache sweep, failure
  logging); the "Connections scrim cannot read" requirement of `run-real-values` no longer relays
  loopback.
- Behaviour change: a service on the host's loopback (a database a container publishes on
  `127.0.0.1`, for example) is reached after an approval of its port, no longer without one.
- Code: `internal/fsview` (redirect, keeper), `internal/run` (session network, TMPDIR, cache),
  `internal/cli` (log file), `dataplane/crates/scrim-toolproxy` (raw relay).
