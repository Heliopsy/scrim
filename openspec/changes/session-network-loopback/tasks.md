## 1. Session network

- [x] 1.1 nftables: DNS to any address first, then loopback accepted, then TCP to the egress listener; no socket-mark exception, no kept ports; `TestNetworkRedirect` checks a closed loopback port refuses and a loopback DNS stub is answered
- [x] 1.2 IPv6 default route only when the host routes IPv6 to the internet (`fsview.Redirect.IPv6`); `TestNetworkRedirect` with and without IPv6
- [x] 1.3 `scrim run` egress: loopback refused, no keeper dial, no `listens` check
- [x] 1.4 scrim-toolproxy: loopback and unspecified addresses decided as `egress.raw` under the name `localhost`, always raw; IPv6 to IPv4 fallback by name, same kind, never loopback; tests
- [x] 1.5 Host loopback ports: prerouting socket lookup and TPROXY to a transparent egress listener for ports in the host sets; host ports in the namespace spec and kept up to date through the keeper (`Launch.SetHostPorts`); `TestNetworkRedirect`, `TestHostLoopbackPorts`

## 2. Keeper

- [x] 2.1 Request IDs on keeper requests and replies; late replies dropped; `TestKeeperExchangeDropsLateReplies`

## 3. Session cache

- [x] 3.1 Session cache directory with a lock held for the session; podman store moved under it
- [x] 3.2 `TMPDIR` under the session cache directory for namespaced sessions; `TestRunSessionTmpDir`
- [x] 3.3 Sweep of cache directories of sessions that are gone; `TestSweepSessionCaches`

## 4. Logging

- [x] 4.1 Session network failures at warning level to `run-daemon.log`; data plane raw connect failure at warning level

## 5. Tests and docs

- [x] 5.1 e2e `TestSessionNetwork`: host loopback asked about and denied, session servers on IPv4 and IPv6 reached (also on a port the host listens on), a hung listener stalls nothing, a closed port refuses
- [x] 5.3 e2e `TestSessionHostLoopbackAlways` (SQLite state): ask, "Always", a later session connects without asking; a port closed on the host refuses
- [x] 5.2 docs/run.md, docs/limitations.md, docs/approvals.md, docs/policy.md, docs/upgrading.md
