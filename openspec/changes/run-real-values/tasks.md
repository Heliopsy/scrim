## 1. Specification

- [x] 1.1 proposal.md, design.md (decisions D1 to D10, threats), spec deltas for credential-injection, policy-approvals and interception

## 2. Boundary and policy

- [x] 2.1 proto: `ValueEntry.egress_watch`; regenerate Go and Rust (`just proto`)
- [x] 2.2 policy (Go and scrim-policy): operation `egress`; default ask whatever `policy.default`; break-glass denies
- [x] 2.4 policy: operation `egress.raw` (`secret.ref` `connection://<host>:<port>`), with the session network
- [x] 2.3 gate: `egress` asks checked against grants on `value://<fingerprint>`; `egress.raw` on `connection://<host>:<port>`; tests

## 3. Data plane

- [x] 3.1 scrim-toolproxy: `EgressScanner` and `EgressPolicy` seams; scan path, query, headers, Basic credentials and decoded body; bound hosts pass; `egress_denied`; streamed bodies cut off; tests per location and encoding
- [x] 3.2 scrim-dataplane: scanner over a guard built from the watched entries; egress policy from the table and the ask broker; snapshot tests
- [x] 3.3 scrim-toolproxy: `CONNECT` with `X-Scrim-Egress: redirected` from a proven session: TLS by server name, HTTP by `Host`, raw otherwise; private addresses relayed, public ones decided as `egress.raw`; hosts whose clients refused the certificate go raw; tests

## 4. Control plane

- [x] 4.1 daemon: watched values (`egress_watch`) for project and environment values the session sees in clear, length and letters-only rules
- [x] 4.2 daemon: value fingerprints (HMAC with the placeholder key) for egress asks
- [x] 4.3 approvals and grants: approve with `always` (admin API, `scrim approve --always`); grants without expiry for `egress` and `egress.raw`; `grants.max-ttl` not applied to them
- [x] 4.4 notify/desktop: freedesktop notifications with actions, `notify.desktop.enabled` (auto, on, off); tests against a fake notification server on a private bus
- [x] 4.5 localapi: `GET /v1/sessions/self/approvals` (session root only, polled)
- [x] 4.6 localapi: `POST /v1/sessions/self/egress/name`, with the session DNS

## 5. scrim run

- [x] 5.1 defaults: `run.project-overlay` and `run.environment-placeholders` off; protections lines and listings say the session reads real values
- [x] 5.2 `run.network` `auto` and `scrim`; fallback to `open` under `auto` with a protections line
- [x] 5.3 fsview helper: default routes over loopback, nftables redirect table over netlink, egress and DNS listeners, keeper dial with the bypass mark
- [x] 5.3b fsview helper: the nftables table is read back before the routes are added; a batch the kernel aborted (a module it cannot load, reported as success by the netlink library) fails the setup instead of leaving connections hanging; test
- [x] 5.4 egress acceptor: original destination, `CONNECT` with the session and the name hint, in-session loopback through the keeper
- [x] 5.5 DNS forwarder: host resolvers, name check, answers remembered for name hints
- [x] 5.6 rootless podman: subordinate ID maps with `newuidmap`/`newgidmap`, `newuidmap`/`newgidmap` shims served by the keeper, containers.conf and storage.conf overrides, per-session store removed at the end
- [x] 5.7 terminal prompt: pending approvals of the session printed with their commands
- [x] 5.8a unit tests: prompts, defaults, environment registration
- [x] 5.8b unit tests: network plan, nftables rules, acceptor, DNS check, podman configuration

## 6. End to end

- [x] 6.1 test/e2e/session (TestRealValuesInTheSession): a psql-like program reads the real `.env` value; the provider never receives it; a request with it to an allowed host passes; to a new host it asks and is refused when denied; scrim run prints the prompt
- [x] 6.2 test/e2e/session: `systemd-run --user` from the session fails, a program ignoring `HTTPS_PROXY` is redirected, a raw connection to a public address is asked about, a DNS name carrying a value is refused (rootless podman in the session is checked by hand: the e2e sandbox has no subordinate IDs)

## 7. Docs

- [x] 7.1 run.md, README.md (Good to know, Platforms), security-model.md, limitations.md, upgrading.md, approvals.md, policy.md, configuration.md and CLI reference (generated)
- [x] 7.2 docs for the session network, podman in the session and the desktop notifier

## Delivery

The first pull request carries sections 1 to 4.5, 5.1, 5.7, 6.1 and 7.1: egress scanning and
asking, "always" grants, real values by default and the terminal prompt. The session network
(3.3, 4.4, 4.6, 5.2 to 5.6, 6.2, 7.2: redirect, DNS, raw connections, escape closing, podman in the
session, desktop notifier) follows in its own pull request. The desktop notifier waits for it on
purpose: a notification server whose actions a session can invoke over the session bus would let
the agent approve its own egress, and only the session network masks that bus by default.
