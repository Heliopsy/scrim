# Tasks

## 1. CONNECT tunnels scrim cannot intercept

- [x] 1.1 `scrim-toolproxy`: probe the upstream (scrim's trust, client certificate request), cached by `host:port`; consult the map of clients that refused scrim's certificate; decide as `egress.raw` for a session's client; relay before the `200`, refuse with 403 `egress_denied`; never for routed hosts; verify: `tests/relay.rs` (`a_private_ca_upstream_with_a_client_certificate_is_relayed_after_approval`, `a_denied_relay_is_refused_before_the_tunnel_opens`, `a_public_ca_upstream_asking_for_a_client_certificate_is_relayed`, `a_client_that_refused_the_interception_certificate_is_relayed_next_time`, `an_unproven_client_is_intercepted_as_before`, `a_host_with_a_bound_credential_is_never_relayed`, `an_upstream_scrim_can_read_is_still_intercepted`), watched failing before the change and with the routed-host and loopback guards removed

## 2. Protocol upgrades

- [x] 2.1 `scrim-toolproxy`: relay an upgrade from a session's client after `egress.raw`, without the proxy credentials, over TLS to an `https` destination; still refuse without a session; verify: `a_websocket_in_an_intercepted_tunnel_is_relayed_after_approval`, `a_plain_websocket_through_the_proxy_is_relayed_without_proxy_credentials`, `a_denied_websocket_is_refused`, `a_websocket_from_an_unproven_client_is_still_refused`, `tests/proxy.rs` `upgrades_are_refused`

## 3. Browsers

- [x] 3.1 `internal/ca`: `NewNSSDB` with the certutil calls of `scrim ca install`; verify: `TestNewNSSDB`
- [x] 3.2 `internal/run`: session NSS database over `~/.pki/nssdb` (namespace view, existing directory only) or in the home mirror, warning without certutil or the directory; verify: `TestSessionNSSDBMountsOverTheUsersDatabase`, `TestSessionNSSDBNeverCreatesTheUsersDirectory`, `TestSessionNSSDBInTheHomeMirror`, `TestSessionNSSDBWithoutCertutilOrView`, `TestSessionNSSDBIsQuietWithoutBrowsers`
- [x] 3.3 `internal/run`: pre-start warning for browser MCP servers in a session without a display; verify: `TestBrowserMCPServers`

## 4. Docs

- [x] 4.1 docs/interception.md, docs/run.md, docs/limitations.md
