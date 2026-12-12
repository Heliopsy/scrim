//! Connections scrim relays without reading them (interception spec, "Connections that cannot
//! be intercepted are relayed after a decision").
//!
//! Interception needs two things: the client trusts scrim's CA, and nothing in the TLS
//! handshake belongs to the client alone. Some clients break both on purpose: `kubectl`,
//! `talosctl`, `helm` and `flux` trust their cluster's own CA from their configuration (never
//! the system store scrim's CA is added to) and present a client certificate the server checks.
//! An intercepted tunnel can only fail for them. So can a protocol upgrade (WebSocket): after
//! the `101`, the bytes are no longer HTTP requests the tool proxy reads.
//!
//! For a client that proves a `scrim run` session, such a connection is treated like one scrim
//! cannot read on a redirected connection ([`crate::Redirected::decide_raw`]): decided as
//! `egress.raw` (`connection://host:port`), then relayed byte for byte. A private address other
//! than loopback is relayed without a decision, as on the redirected path. A client that proves
//! no session keeps the old behaviour (interception, or `upgrade_unsupported`), since there is
//! nobody to ask. A host scrim routes (a model provider, a credential binding or a capture
//! rule) is never relayed: what it needs from scrim only works intercepted.
//!
//! A `CONNECT` tunnel is relayed when the client already refused scrim's certificate for that
//! destination, or when a probe (one TLS handshake by scrim, cached for [`PROBE_TTL`]) finds
//! that scrim does not trust the server's certificate or that the server asks for a client
//! certificate.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Request, Response, StatusCode};
use http_body::Body;
use http_body_util::BodyExt;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;

use crate::body::{BoxError, ProxyBody};
use crate::decide::{ClientInfo, InjectionDecision};
use crate::egress::{RawConnection, Redirected, private_address};
use crate::engine::Engine;
use crate::error::{ErrorCode, Refusal};
use crate::host::{Destination, Scheme};
use crate::proxy::ToolProxy;
use crate::upstream::{RawStream, TlsProbe};

/// How long a probe's finding is kept.
pub(crate) const PROBE_TTL: Duration = Duration::from_secs(600);
/// Most probe findings kept; past it the cache starts over.
const MAX_PROBES: usize = 4096;

/// Probe findings by `host:port`: why a tunnel there cannot be intercepted, or `None`.
#[derive(Default)]
pub(crate) struct Probes(Mutex<HashMap<String, (Instant, TlsProbe)>>);

impl Probes {
    fn get(&self, key: &str) -> Option<TlsProbe> {
        let map = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(key)
            .filter(|(at, _)| at.elapsed() < PROBE_TTL)
            .map(|(_, found)| found.clone())
    }

    fn put(&self, key: String, found: TlsProbe) {
        let mut map = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= MAX_PROBES {
            map.clear();
        }
        map.insert(key, (Instant::now(), found));
    }
}

/// What to do with a `CONNECT` tunnel.
pub(crate) enum ConnectPlan {
    /// Terminate TLS with a leaf for the destination (the usual case).
    Intercept,
    /// Relay the tunnel to this upstream connection untouched.
    Relay(RawStream),
    /// Answer the `CONNECT` with this refusal.
    Refuse(Refusal),
}

impl ToolProxy {
    /// Decides how to serve a `CONNECT` to `dest` (see the module documentation).
    pub(crate) async fn plan_connect(
        &self,
        engine: &Engine,
        dest: &Destination,
        client: &ClientInfo,
    ) -> ConnectPlan {
        let Some(decider) = Self::unread_decider(engine, client) else {
            return ConnectPlan::Intercept;
        };
        if self.routes(dest) {
            return ConnectPlan::Intercept;
        }
        let why = match self.refused_interception(dest) {
            Some(why) => why,
            None => match self.probe(dest).await {
                Some(why) => why,
                None => return ConnectPlan::Intercept,
            },
        };
        match self.open_unread(&decider, dest, client, &why).await {
            Ok(io) => ConnectPlan::Relay(io),
            Err(r) => ConnectPlan::Refuse(r),
        }
    }

    /// The decider for a connection scrim would relay unread for `client`: the snapshot's, when
    /// the client proves a session.
    pub(crate) fn unread_decider(
        engine: &Engine,
        client: &ClientInfo,
    ) -> Option<Arc<dyn Redirected>> {
        engine
            .redirected
            .as_ref()
            .filter(|d| d.proves(client))
            .cloned()
    }

    /// Why a client refused scrim's certificate for `dest` before, if it did.
    fn refused_interception(&self, dest: &Destination) -> Option<String> {
        self.shared
            .unsupported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&dest.authority())
            .map(|tls| format!("the client refused scrim's certificate before ({tls})"))
    }

    /// Why a tunnel to `dest` cannot be intercepted, from a cached or fresh probe.
    async fn probe(&self, dest: &Destination) -> Option<String> {
        let key = dest.authority();
        let found = if let Some(found) = self.shared.probes.get(&key) {
            found
        } else {
            let found = self.shared.upstreams.probe_tls(&dest.host, dest.port).await;
            if found != TlsProbe::Unknown {
                self.shared.probes.put(key, found.clone());
            }
            found
        };
        match found {
            TlsProbe::Unreadable(why) => Some(why),
            TlsProbe::Readable | TlsProbe::Unknown => None,
        }
    }

    /// Decides a connection to `dest` scrim will not read (`why`) as `egress.raw`, and opens it.
    pub(crate) async fn open_unread(
        &self,
        decider: &Arc<dyn Redirected>,
        dest: &Destination,
        client: &ClientInfo,
        why: &str,
    ) -> Result<RawStream, Refusal> {
        let upstreams = &self.shared.upstreams;
        let via_proxy = upstreams.proxy_for(&dest.host, dest.port).is_some();
        let addrs: Vec<SocketAddr> = match upstreams.resolve(&dest.host).await {
            Ok(a) => a
                .into_iter()
                .map(|a| SocketAddr::new(a.ip(), dest.port))
                .collect(),
            // The upstream proxy resolves names this host may not.
            Err(_) if via_proxy => Vec::new(),
            Err(e) => {
                return Err(Refusal::new(
                    ErrorCode::UpstreamUnavailable,
                    format!("could not resolve {dest}: {e}"),
                ));
            }
        };
        let bare = dest.host.trim_start_matches('[').trim_end_matches(']');
        let ip = bare.parse::<IpAddr>().ok();
        let raw = RawConnection {
            address: ip
                .or_else(|| addrs.first().map(SocketAddr::ip))
                .map_or_else(
                    || SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), dest.port),
                    |ip| SocketAddr::new(ip, dest.port),
                ),
            name: ip.is_none().then(|| bare.to_ascii_lowercase()),
        };
        // Private addresses are relayed without a decision, as on the redirected path; loopback
        // is decided, since a relay there reaches this host's own services as scrim.
        let free = !via_proxy
            && !addrs.is_empty()
            && addrs.iter().all(|a| {
                private_address(a.ip()) && !a.ip().is_loopback() && !a.ip().is_unspecified()
            });
        if !free && let InjectionDecision::Deny(denied) = decider.decide_raw(&raw, client).await {
            self.interception_refused(
                dest,
                format!(
                    "a connection scrim cannot read was refused: {}{}",
                    denied.reason,
                    denied.approval_suffix()
                ),
                false,
            );
            return Err(Refusal::new(
                ErrorCode::EgressDenied,
                format!(
                    "scrim cannot read {} ({why}), and relaying it unread was refused: {}{}",
                    raw.reference(),
                    denied.reason,
                    denied.approval_suffix()
                ),
            )
            .with_approval(denied.approval_id, denied.hint));
        }
        let io = upstreams
            .connect_tcp(&dest.host, dest.port, &addrs)
            .await
            .map_err(|e| {
                Refusal::new(
                    ErrorCode::UpstreamUnavailable,
                    format!("could not reach {dest}: {e}"),
                )
            })?;
        tracing::info!(
            destination = %dest,
            reason = why,
            "relaying a connection scrim cannot read, after its egress.raw decision"
        );
        Ok(io)
    }
}

/// Why an upgraded connection is relayed unread.
const UPGRADE_REASON: &str = "the connection upgrades to another protocol (WebSocket), whose messages the tool proxy does not read";

impl ToolProxy {
    /// Serves a request that asks for a protocol upgrade (see the module documentation): decided
    /// as `egress.raw`, sent upstream as it came (without the client's proxy credentials), and
    /// after a `101` relayed both ways untouched.
    pub(crate) async fn relay_upgrade<B>(
        &self,
        decider: &Arc<dyn Redirected>,
        dest: Destination,
        req: Request<B>,
        client: &ClientInfo,
    ) -> Result<Response<ProxyBody>, Refusal>
    where
        B: Body<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<BoxError>,
    {
        let (mut parts, body) = req.into_parts();
        crate::request::check_authority(&parts, &dest)?;
        let Some(client_upgrade) = parts.extensions.remove::<OnUpgrade>() else {
            return Err(Refusal::new(
                ErrorCode::UpgradeUnsupported,
                "this connection cannot be upgraded (only HTTP/1.1 upgrades are relayed)",
            ));
        };
        let io = self
            .open_unread(decider, &dest, client, UPGRADE_REASON)
            .await?;
        let unreachable = |e: &dyn std::fmt::Display| {
            Refusal::new(
                ErrorCode::UpstreamUnavailable,
                format!("could not reach {dest}: {e}"),
            )
        };
        let io = match dest.scheme {
            Scheme::Https => self
                .shared
                .upstreams
                .tls_http1(io, &dest.host)
                .await
                .map_err(|e| unreachable(&e))?,
            Scheme::Http => io,
        };
        let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|e| unreachable(&e))?;
        tokio::spawn(async move {
            if let Err(e) = conn.with_upgrades().await {
                tracing::debug!(error = %e, "relayed upgrade connection ended with an error");
            }
        });
        // Origin form toward the server; the proxy's own headers stay here.
        let path = parts
            .uri
            .path_and_query()
            .map_or_else(|| "/".to_owned(), |p| p.as_str().to_owned());
        parts.uri = path.parse().map_err(|_| {
            Refusal::new(
                ErrorCode::BadRequest,
                "the request target is not a valid path",
            )
        })?;
        if !parts.headers.contains_key(header::HOST) {
            let host = HeaderValue::from_str(&host_header(&dest))
                .map_err(|_| Refusal::new(ErrorCode::BadRequest, "invalid host"))?;
            parts.headers.insert(header::HOST, host);
        }
        parts.headers.remove(header::PROXY_AUTHORIZATION);
        parts.headers.remove("proxy-connection");
        parts.version = http::Version::HTTP_11;
        let out = Request::from_parts(parts, body.map_err(Into::into).boxed_unsync());
        let mut resp = send.send_request(out).await.map_err(|e| unreachable(&e))?;
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
            let server_upgrade = hyper::upgrade::on(&mut resp);
            let relayed = dest.clone();
            tokio::spawn(async move {
                match (client_upgrade.await, server_upgrade.await) {
                    (Ok(c), Ok(s)) => {
                        let mut c = TokioIo::new(c);
                        let mut s = TokioIo::new(s);
                        if let Err(e) = tokio::io::copy_bidirectional(&mut c, &mut s).await {
                            tracing::debug!(destination = %relayed, error = %e, "relayed upgrade ended with an error");
                        }
                    }
                    (c, s) => tracing::debug!(
                        destination = %relayed,
                        client = c.is_ok(),
                        server = s.is_ok(),
                        "an upgrade side failed"
                    ),
                }
            });
        }
        Ok(resp.map(|b| b.map_err(Into::into).boxed_unsync()))
    }
}

/// The `Host` header for `dest`: the port only when it is not the scheme's.
fn host_header(dest: &Destination) -> String {
    let host = if dest.host.contains(':') && !dest.host.starts_with('[') {
        format!("[{}]", dest.host)
    } else {
        dest.host.clone()
    };
    if dest.port == dest.scheme.default_port() {
        host
    } else {
        format!("{host}:{}", dest.port)
    }
}
