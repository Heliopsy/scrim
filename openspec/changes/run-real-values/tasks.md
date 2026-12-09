## 1. Specification

- [x] 1.1 proposal.md, design.md (decisions D1 to D10, threats), spec deltas for credential-injection, policy-approvals and interception

## 2. Boundary and policy

- [ ] 2.1 proto: `ValueEntry.egress_watch`; regenerate Go and Rust (`just proto`)
- [ ] 2.2 policy (Go and scrim-policy): operations `egress` and `egress.raw`, `dest.port`; default ask whatever `policy.default`; break-glass denies
- [ ] 2.3 gate: `egress` asks checked against grants on `value:<fingerprint>`; `egress.raw` on `connection:<host>:<port>`; tests

## 3. Data plane

- [ ] 3.1 scrim-toolproxy: `EgressScanner` and `EgressPolicy` seams; scan path, query, headers, Basic credentials and decoded body; bound hosts pass; `egress_denied`; streamed bodies cut off; tests per location and encoding
- [ ] 3.2 scrim-dataplane: scanner over a guard built from the watched entries; egress policy from the table and the ask broker; snapshot tests
- [ ] 3.3 scrim-toolproxy: `CONNECT` with `X-Scrim-Egress: redirected` from a proven session: TLS by server name, HTTP by `Host`, raw otherwise; private addresses relayed, public ones decided as `egress.raw`; hosts whose clients refused the certificate go raw; tests

## 4. Control plane

- [ ] 4.1 daemon: watched values (`egress_watch`) for project and environment values the session sees in clear, length and letters-only rules, `run.egress-min-length`
- [ ] 4.2 daemon: value fingerprints (HMAC with the placeholder key) for egress asks
- [ ] 4.3 approvals and grants: approve with `always` (admin API, `scrim approve --always`); grants without expiry for `egress` and `egress.raw`; `grants.max-ttl` not applied to them
- [ ] 4.4 notify/desktop: freedesktop notifications with actions, `notify.desktop.enabled` (auto, on, off); tests against a fake notification server on a private bus
- [ ] 4.5 localapi: `GET /v1/sessions/self/approvals` (session root only, long poll) and `POST /v1/sessions/self/egress/name`

## 5. scrim run

- [ ] 5.1 defaults: `run.project-overlay` and `run.environment-placeholders` off; protections lines and listings say the session reads real values
- [ ] 5.2 `run.network` `auto` and `scrim`; fallback to `open` under `auto` with a protections line
- [ ] 5.3 fsview helper: default routes over loopback, nftables redirect table over netlink, egress and DNS listeners, keeper dial with the bypass mark
- [ ] 5.4 egress acceptor: original destination, `CONNECT` with the session and the name hint, in-session loopback through the keeper
- [ ] 5.5 DNS forwarder: host resolvers, name check, answers remembered for name hints
- [ ] 5.6 rootless podman: subordinate ID maps with `newuidmap`/`newgidmap`, `newuidmap`/`newgidmap` shims served by the keeper, containers.conf and storage.conf overrides, per-session store removed at the end
- [ ] 5.7 terminal prompt: pending approvals of the session printed with their commands
- [ ] 5.8 unit tests: network plan, nftables rules, acceptor, DNS check, podman configuration, prompts

## 6. End to end

- [ ] 6.1 test/e2e/session: a psql-like program reads the real `.env` value; the provider never receives it; a request with it to an allowed host passes; to a new host it asks and is refused when denied; `systemd-run --user` from the session fails

## 7. Docs

- [ ] 7.1 run.md, README.md (Good to know, Platforms), security-model.md, limitations.md, upgrading.md, approvals.md, policy.md, configuration.md (generated)
