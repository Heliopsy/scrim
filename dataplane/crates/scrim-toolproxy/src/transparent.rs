//! Connections that reach scrim without asking for it: the transparent listener (connections
//! redirected by nftables, task 13.3) and the SNI listener (names resolved to scrim, task 15.2).
//!
//! Neither kind of client says where it wants to go, so the destination comes from the
//! connection itself: the TLS server name (SNI) of the client hello, or the `Host` header of a
//! plain HTTP request, with the port of the original destination. Then:
//!
//! - a host scrim routes (a provider host of the LLM proxy, or a host a credential binding or
//!   capture rule names) is intercepted exactly like a `CONNECT` tunnel to it;
//! - any other host is passed through untouched, connecting to the name the client asked for
//!   (never to the address it dialled, so a connection by address cannot reach a provider under
//!   a borrowed name), or closed when the listener blocks unrouted hosts;
//! - a TLS connection without a server name cannot be routed and is always closed: passing it
//!   through would let a client reach a provider by address.
//!
//! Plain HTTP requests are proxied through the tool proxy (response redaction applies), or
//! refused when the listener blocks unrouted hosts.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::Request;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::server::Acceptor;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::body::full;
use crate::decide::{ClientInfo, InjectionDecision};
use crate::egress::{
    REDIRECTED_HEADER, REDIRECTED_NAME_HEADER, RawConnection, Redirected, private_address,
};
use crate::engine::Engine;
use crate::error::{ErrorCode, Refusal};
use crate::host::{Destination, Scheme};
use crate::proxy::ToolProxy;

/// How long a client may take to send its TLS client hello or first request line.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest client hello read before giving up.
const MAX_HELLO: usize = 64 << 10;
/// Connect timeout of a passed-through connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a redirected connection may stay silent before it counts as one where the server
/// speaks first (interception spec, "Session egress through scrim").
const PEEK_TIMEOUT: Duration = Duration::from_millis(300);
/// How long a redirected connection that starts like an HTTP request may take to finish its
/// request line.
const LINE_TIMEOUT: Duration = Duration::from_secs(2);
/// Longest request line read to tell HTTP from other protocols.
const MAX_LINE: usize = 8 << 10;

/// A connection `scrim run` redirected out of a session's network: what the `CONNECT` said, and
/// who decides it when scrim cannot read it.
pub(crate) struct RedirectedConn {
    raw: RawConnection,
    decider: Arc<dyn Redirected>,
}

/// The redirected connection a `CONNECT` announces: `X-Scrim-Egress: redirected` toward an
/// address, from a client that proved a live session. `None` when the `CONNECT` carries no such
/// header: an ordinary `CONNECT`. A `CONNECT` that carries it but proves no session this snapshot
/// lists, or names no address, is refused: served as an ordinary `CONNECT`, its TLS interception
/// would answer a protocol where the server speaks first (ssh) with a TLS alert, and no
/// `egress.raw` decision would be taken.
pub(crate) fn redirected<B>(
    engine: &Engine,
    req: &Request<B>,
    client: &ClientInfo,
) -> Option<Result<RedirectedConn, Refusal>> {
    let h = req.headers().get(REDIRECTED_HEADER)?;
    if !h
        .to_str()
        .is_ok_and(|h| h.trim().eq_ignore_ascii_case("redirected"))
    {
        return None;
    }
    let unproven = || {
        Refusal::new(
            ErrorCode::EgressDenied,
            "a connection redirected out of a session's network proves no live scrim run session \
             this data plane knows; it was refused, not served as an ordinary CONNECT",
        )
    };
    let Some(decider) = engine.redirected.as_ref() else {
        return Some(Err(unproven()));
    };
    if !decider.proves(client) {
        return Some(Err(unproven()));
    }
    let Some(address) = req
        .uri()
        .authority()
        .and_then(|a| a.as_str().parse::<SocketAddr>().ok())
    else {
        return Some(Err(Refusal::new(
            ErrorCode::BadRequest,
            "a redirected CONNECT names an address and port",
        )));
    };
    // This host's loopback is named `localhost` whatever the header says: one name for both
    // address families, so a grant covers a port, and no other host's grant applies to it.
    let name = if this_host(address.ip()) {
        Some(LOCALHOST.to_owned())
    } else {
        req.headers()
            .get(REDIRECTED_NAME_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(|n| n.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|n| dns_name(n))
    };
    Some(Ok(RedirectedConn {
        raw: RawConnection { address, name },
        decider: Arc::clone(decider),
    }))
}

/// The name a redirected connection to this host's loopback is decided under.
const LOCALHOST: &str = "localhost";

/// Whether `ip` is this host's: loopback or unspecified, IPv4-mapped forms included.
fn this_host(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    };
    ip.is_loopback() || ip.is_unspecified()
}

/// Whether `n` is a DNS name (letters, digits, hyphens and dots; not an address).
fn dns_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 253
        && n.parse::<IpAddr>().is_err()
        && n.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// One accepted connection of a transparent or SNI listener.
#[derive(Clone, Copy, Debug)]
pub struct TransparentConn {
    /// The client's address.
    pub peer: Option<SocketAddr>,
    /// The port the client dialled: the original destination's port for a redirected connection,
    /// 443 for the SNI listener.
    pub port: u16,
    /// Where the client connected to, for audit entries: the original destination, or the
    /// listener address.
    pub dialled: Option<SocketAddr>,
    /// Close connections to hosts scrim does not route instead of passing them through.
    pub block_unrouted: bool,
    /// Only TLS is served (the SNI listener); plain HTTP is closed.
    pub tls_only: bool,
}

impl ToolProxy {
    /// Whether scrim intercepts connections to `dest`: a host another engine claims (a model
    /// provider) or a host a credential binding or capture rule names.
    pub fn routes(&self, dest: &Destination) -> bool {
        if let Some(h) = &self.shared.intercept
            && h.claims(dest)
        {
            return true;
        }
        let Some(engine) = self.shared.current() else {
            return false;
        };
        engine.credentials.credentials().iter().any(|c| {
            c.binding
                .as_ref()
                .is_some_and(|b| b.covers_destination(dest))
        }) || engine.capture_rules.iter().any(|r| r.matches_host(dest))
    }

    /// Serves one connection of a transparent or SNI listener (see the module documentation).
    pub async fn serve_transparent<IO>(&self, mut io: IO, conn: TransparentConn)
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let mut first = [0u8; 1];
        match tokio::time::timeout(HELLO_TIMEOUT, io.read(&mut first)).await {
            Ok(Ok(1)) => {}
            _ => return,
        }
        if first[0] == 0x16 {
            self.serve_tls(io, first[0], conn).await;
        } else if conn.tls_only {
            self.refused(&conn, None, "not TLS: this listener serves TLS only");
        } else {
            self.serve_http(Prefixed::new(Bytes::copy_from_slice(&first), io), conn)
                .await;
        }
    }

    async fn serve_tls<IO>(&self, mut io: IO, first: u8, conn: TransparentConn)
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (sni, seen) = match read_hello(&mut io, vec![first]).await {
            Ok(h) => h,
            Err(Some(why)) => {
                self.refused(&conn, None, &why);
                return;
            }
            Err(None) => return,
        };
        let Some(sni) = sni.filter(|s| !s.is_empty() && s.parse::<IpAddr>().is_err()) else {
            self.refused(
                &conn,
                None,
                "TLS without a server name cannot be routed; connections by address are not passed through",
            );
            return;
        };
        let dest = Destination::new(Scheme::Https, &sni, conn.port);
        let io = Prefixed::new(Bytes::from(seen), io);
        if self.routes(&dest) {
            if self.shared.current().is_none() {
                self.refused(&conn, Some(&dest), "scrim has not loaded its snapshot yet");
                return;
            }
            let client = ClientInfo {
                peer: conn.peer,
                ..ClientInfo::default()
            };
            self.tunnel(dest, io, client).await;
        } else if conn.block_unrouted {
            self.refused(
                &conn,
                Some(&dest),
                "scrim has no route for this host and blocks unrouted hosts",
            );
        } else {
            self.pass_through(io, &dest, &conn).await;
        }
    }

    async fn serve_http<IO>(&self, io: Prefixed<IO>, conn: TransparentConn)
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let this = self.clone();
        let svc = service_fn(move |mut req: Request<Incoming>| {
            let this = this.clone();
            async move {
                let host = req
                    .headers()
                    .get(http::header::HOST)
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_owned)
                    .or_else(|| req.uri().authority().map(|a| a.as_str().to_owned()));
                let dest = host.as_deref().and_then(|h| {
                    let mut d = Destination::from_authority(Scheme::Http, h)?;
                    if !h.contains(':') || h.ends_with(']') {
                        d.port = conn.port;
                    }
                    Some(d)
                });
                let Some(dest) = dest.filter(|d| d.host.parse::<IpAddr>().is_err()) else {
                    let r = Refusal::new(
                        ErrorCode::BadRequest,
                        "a request without a Host name cannot be routed",
                    );
                    return Ok::<_, Infallible>(r.to_response().map(full));
                };
                req.extensions_mut().insert(ClientInfo {
                    peer: conn.peer,
                    ..ClientInfo::default()
                });
                if this.routes(&dest) {
                    return Ok(this.route(dest, req, false).await);
                }
                if conn.block_unrouted {
                    this.refused(
                        &conn,
                        Some(&dest),
                        "scrim has no route for this host and blocks unrouted hosts",
                    );
                    let r = Refusal::new(
                        ErrorCode::PolicyDenied,
                        format!("scrim blocks {dest}: it has no route for this host"),
                    );
                    return Ok(r.to_response().map(full));
                }
                if resolves_here(&dest).await {
                    this.refused(
                        &conn,
                        Some(&dest),
                        "the name resolves to this host; not passed through",
                    );
                    let r = Refusal::new(
                        ErrorCode::PolicyDenied,
                        format!("scrim does not relay {dest}: the name resolves to this host"),
                    );
                    return Ok(r.to_response().map(full));
                }
                Ok(this.handle(dest, req).await)
            }
        });
        if let Err(e) = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(io), svc)
            .with_upgrades()
            .await
        {
            tracing::debug!(error = %e, "transparent HTTP connection ended with an error");
        }
    }

    /// Connects to the name the client asked for and relays bytes both ways, untouched.
    async fn pass_through<IO>(&self, io: Prefixed<IO>, dest: &Destination, conn: &TransparentConn)
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        // Through the upstream proxy: the proxy resolves the name (networks that only reach out
        // through it may have no outside DNS), and it is not this host, so the loop check below
        // does not apply.
        if let Some((proxy, tls, timeout)) = self.shared.upstreams.proxy_for(&dest.host, dest.port)
        {
            match scrim_upstream_proxy::connect(&proxy, &tls, &dest.host, dest.port, timeout).await
            {
                Ok(upstream) => relay(io, upstream, dest).await,
                Err(e) => {
                    tracing::debug!(destination = %dest, error = %e, "pass-through: upstream proxy");
                }
            }
            return;
        }
        let addrs = match tokio::net::lookup_host((dest.host.as_str(), dest.port)).await {
            Ok(a) => a.collect::<Vec<_>>(),
            Err(e) => {
                tracing::debug!(destination = %dest, error = %e, "pass-through: name does not resolve");
                return;
            }
        };
        // A name resolving to this host would come back to scrim (a DNS override, or a loop).
        if addrs.is_empty()
            || addrs
                .iter()
                .any(|a| a.ip().is_loopback() || a.ip().is_unspecified())
        {
            self.refused(
                conn,
                Some(dest),
                "the name resolves to this host; not passed through",
            );
            return;
        }
        let mut upstream = None;
        for a in &addrs {
            if let Ok(Ok(s)) =
                tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(a)).await
            {
                upstream = Some(s);
                break;
            }
        }
        let Some(upstream) = upstream else {
            tracing::debug!(destination = %dest, "pass-through: cannot connect");
            return;
        };
        let _ = upstream.set_nodelay(true);
        relay(io, upstream, dest).await;
    }

    /// Serves a connection `scrim run` redirected out of a session's network (see
    /// [`redirected`]): TLS with a server name is intercepted like a `CONNECT` to that name,
    /// an HTTP request is served by its `Host`, and anything else is a connection scrim cannot
    /// read, relayed to a private address or decided toward a public one. A connection to this
    /// host's loopback is always decided as one scrim cannot read, under the name `localhost`.
    pub(crate) async fn serve_redirected<IO>(
        &self,
        mut io: IO,
        conn: RedirectedConn,
        client: ClientInfo,
    ) where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let port = conn.raw.address.port();
        // A service on this host's loopback is reached only by a decision on its port, whatever
        // it speaks: scrim's routing by name would refuse a name that resolves here.
        if this_host(conn.raw.address.ip()) {
            self.serve_raw(Prefixed::new(Bytes::new(), io), &conn, &client)
                .await;
            return;
        }
        let mut first = [0u8; 1];
        let seen = match tokio::time::timeout(PEEK_TIMEOUT, io.read(&mut first)).await {
            Ok(Ok(1)) => vec![first[0]],
            Ok(_) => return,
            // Nothing yet: a protocol where the server speaks first.
            Err(_) => Vec::new(),
        };
        if seen.first() == Some(&0x16) {
            let (sni, seen) = match read_hello(&mut io, seen).await {
                Ok(h) => h,
                Err(Some(why)) => {
                    self.interception_refused(&raw_destination(&conn.raw), why, false);
                    return;
                }
                Err(None) => return,
            };
            let io = Prefixed::new(Bytes::from(seen), io);
            match sni.filter(|s| dns_name(s)) {
                Some(sni)
                    if !self.rejects_certificate(&Destination::new(Scheme::Https, &sni, port)) =>
                {
                    let dest = Destination::new(Scheme::Https, &sni, port);
                    self.tunnel(dest, io, client).await;
                }
                _ => self.serve_raw(io, &conn, &client).await,
            }
            return;
        }
        if seen.first().is_some_and(u8::is_ascii_uppercase) {
            let seen = read_line(&mut io, seen).await;
            let io = Prefixed::new(Bytes::from(seen), io);
            if http_request_line(&io.prefix) {
                self.serve_redirected_http(io, port, client).await;
            } else {
                self.serve_raw(io, &conn, &client).await;
            }
            return;
        }
        self.serve_raw(Prefixed::new(Bytes::from(seen), io), &conn, &client)
            .await;
    }

    /// Whether a client already refused scrim's certificate for `dest` (it pins its own).
    fn rejects_certificate(&self, dest: &Destination) -> bool {
        self.shared
            .unsupported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&dest.authority())
    }

    /// Plain HTTP on a redirected connection: every request is routed by its `Host` (the
    /// original port when it names none), so it is scanned like a forward proxy request.
    async fn serve_redirected_http<IO>(&self, io: Prefixed<IO>, port: u16, client: ClientInfo)
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let this = self.clone();
        let svc = service_fn(move |mut req: Request<Incoming>| {
            let this = this.clone();
            let client = client.clone();
            async move {
                let host = req
                    .headers()
                    .get(http::header::HOST)
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_owned)
                    .or_else(|| req.uri().authority().map(|a| a.as_str().to_owned()));
                let dest = host.as_deref().and_then(|h| {
                    let mut d = Destination::from_authority(Scheme::Http, h)?;
                    if !h.contains(':') || h.ends_with(']') {
                        d.port = port;
                    }
                    Some(d)
                });
                let Some(dest) = dest else {
                    let r = Refusal::new(
                        ErrorCode::BadRequest,
                        "a request without a Host cannot be routed",
                    );
                    return Ok::<_, Infallible>(r.to_response().map(full));
                };
                req.extensions_mut().insert(client);
                Ok(this.route(dest, req, false).await)
            }
        });
        if let Err(e) = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(io), svc)
            .with_upgrades()
            .await
        {
            tracing::debug!(error = %e, "redirected HTTP connection ended with an error");
        }
    }

    /// A redirected connection scrim cannot read: relayed to a private address, decided toward
    /// a public one (policy-approvals spec, "Connections scrim cannot read").
    async fn serve_raw<IO>(&self, io: Prefixed<IO>, conn: &RedirectedConn, client: &ClientInfo)
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let addr = conn.raw.address;
        let dest = raw_destination(&conn.raw);
        let io = if private_address(addr.ip()) {
            io
        } else {
            match decide_watching(io, conn.decider.decide_raw(&conn.raw, client)).await {
                Waited::Decided(InjectionDecision::Allow, io) => io,
                Waited::Decided(InjectionDecision::Deny(why), _) => {
                    self.interception_refused(
                        &dest,
                        format!(
                            "a connection scrim cannot read was refused: {}{}",
                            why.reason,
                            why.approval_suffix()
                        ),
                        false,
                    );
                    return;
                }
                Waited::ClientGone(how) => {
                    self.interception_refused(
                        &dest,
                        format!("the client {how} while it waited for approval"),
                        false,
                    );
                    return;
                }
            }
        };
        let ip = addr.ip().to_string();
        if let Some((proxy, tls, timeout)) = self.shared.upstreams.proxy_for(&ip, addr.port()) {
            match scrim_upstream_proxy::connect(&proxy, &tls, &ip, addr.port(), timeout).await {
                Ok(upstream) => relay(io, upstream, &dest).await,
                Err(e) => tracing::debug!(destination = %dest, error = %e, "raw: upstream proxy"),
            }
            return;
        }
        let mut upstream =
            tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr))
                .await
                .ok()
                .and_then(Result::ok);
        // An IPv6 address this host cannot reach: the program would have fallen back to the
        // name's IPv4 addresses had its own connection failed, so scrim does it for it.
        if upstream.is_none()
            && let Some(name) = conn.raw.name.as_deref()
            && addr.is_ipv6()
        {
            let resolved = tokio::net::lookup_host((name, addr.port()))
                .await
                .map_or_else(|_| Vec::new(), Iterator::collect::<Vec<_>>);
            for a in ipv4_fallback(addr, &resolved) {
                if let Ok(Ok(s)) =
                    tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(a)).await
                {
                    tracing::debug!(destination = %dest, address = %a, "raw: reached over IPv4");
                    upstream = Some(s);
                    break;
                }
            }
        }
        if let Some(upstream) = upstream {
            let _ = upstream.set_nodelay(true);
            relay(io, upstream, &dest).await;
        } else {
            tracing::warn!(destination = %dest, address = %addr, "raw: cannot connect");
        }
    }

    fn refused(&self, conn: &TransparentConn, dest: Option<&Destination>, reason: &str) {
        let destination = match (dest, conn.dialled) {
            (Some(d), _) => d.clone(),
            (None, Some(a)) => Destination::new(Scheme::Https, &a.ip().to_string(), a.port()),
            (None, None) => Destination::new(Scheme::Https, "unknown", conn.port),
        };
        self.interception_refused(&destination, reason.to_owned(), false);
    }
}

/// How much a raw connection's client may send while its decision is pending. Past it scrim
/// stops reading and the rest waits in the client's stream.
const MAX_RAW_BUFFER: usize = 64 << 10;

/// How waiting for a raw connection's decision ended.
enum Waited<IO> {
    /// The decision came; the stream replays what the client sent meanwhile.
    Decided(InjectionDecision, Prefixed<IO>),
    /// The client closed the connection or it failed first; the decision was dropped.
    ClientGone(&'static str),
}

/// Waits for `decision` while reading what the client sends into a buffer of at most
/// [`MAX_RAW_BUFFER`] bytes, so a client that leaves is noticed: then the decision future is
/// dropped, which withdraws its approval. Nothing read is lost: an allowed stream replays it.
async fn decide_watching<IO, F>(io: Prefixed<IO>, decision: F) -> Waited<IO>
where
    IO: AsyncRead + Unpin,
    F: Future<Output = InjectionDecision>,
{
    let Prefixed { prefix, mut inner } = io;
    let mut seen = prefix.to_vec();
    let mut chunk = vec![0u8; 16 << 10];
    tokio::pin!(decision);
    loop {
        let room = MAX_RAW_BUFFER.saturating_sub(seen.len()).min(chunk.len());
        if room == 0 {
            let d = decision.await;
            return Waited::Decided(d, Prefixed::new(Bytes::from(seen), inner));
        }
        tokio::select! {
            biased;
            d = &mut decision => {
                return Waited::Decided(d, Prefixed::new(Bytes::from(seen), inner));
            }
            // `read` is cancel safe: when the decision wins, no byte was taken.
            r = inner.read(&mut chunk[..room]) => match r {
                Ok(0) => return Waited::ClientGone("closed the connection"),
                Ok(n) => seen.extend_from_slice(&chunk[..n]),
                Err(_) => return Waited::ClientGone("connection failed"),
            },
        }
    }
}

/// The IPv4 addresses among `resolved` (the name's addresses) to try when `dialled`, an IPv6
/// address of that name, cannot be reached: of the same kind as `dialled` (private or public),
/// since the decision was taken for that kind, and never this host's own.
fn ipv4_fallback(dialled: SocketAddr, resolved: &[SocketAddr]) -> Vec<SocketAddr> {
    let private = private_address(dialled.ip());
    resolved
        .iter()
        .filter(|a| {
            let ip = a.ip();
            a.is_ipv4()
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && private_address(ip) == private
        })
        .map(|a| SocketAddr::new(a.ip(), dialled.port()))
        .collect()
}

/// The destination a raw connection is audited under: its name or address and port.
fn raw_destination(c: &RawConnection) -> Destination {
    Destination::new(Scheme::Https, &c.host(), c.address.port())
}

/// Reads on until `seen` holds a whole line, [`MAX_LINE`] bytes, or the client pauses.
async fn read_line<IO>(io: &mut IO, mut seen: Vec<u8>) -> Vec<u8>
where
    IO: AsyncRead + Unpin,
{
    while !seen.contains(&b'\n') && seen.len() < MAX_LINE {
        let mut chunk = [0u8; 1024];
        match tokio::time::timeout(LINE_TIMEOUT, io.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => seen.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    seen
}

/// Whether `b` starts with an HTTP/1 request line: `METHOD target HTTP/1.x`.
fn http_request_line(b: &[u8]) -> bool {
    let Some(end) = b.iter().position(|&c| c == b'\n') else {
        return false;
    };
    let line = b[..end].strip_suffix(b"\r").unwrap_or(&b[..end]);
    let mut parts = line.split(|&c| c == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !method.is_empty()
        && method.iter().all(u8::is_ascii_uppercase)
        && !target.is_empty()
        && (version == b"HTTP/1.1" || version == b"HTTP/1.0")
}

/// Reads a TLS client hello that starts with `seen`, and returns its server name (lower case,
/// without a trailing dot) with every byte read. `Err(Some(why))` for no or a malformed hello,
/// `Err(None)` when the client went away.
async fn read_hello<IO>(
    io: &mut IO,
    mut seen: Vec<u8>,
) -> Result<(Option<String>, Vec<u8>), Option<String>>
where
    IO: AsyncRead + Unpin,
{
    let mut acceptor = Acceptor::default();
    let mut feed: &[u8] = &seen[..];
    let _ = acceptor.read_tls(&mut feed);
    loop {
        match acceptor.accept() {
            Ok(Some(accepted)) => {
                let sni = accepted
                    .client_hello()
                    .server_name()
                    .map(|s| s.trim_end_matches('.').to_ascii_lowercase());
                return Ok((sni, seen));
            }
            Ok(None) => {}
            Err((e, _)) => return Err(Some(format!("no TLS client hello: {e}"))),
        }
        if seen.len() > MAX_HELLO {
            return Err(Some("TLS client hello too large".into()));
        }
        let mut chunk = [0u8; 4096];
        let n = match tokio::time::timeout(HELLO_TIMEOUT, io.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return Err(None),
        };
        seen.extend_from_slice(&chunk[..n]);
        let mut feed: &[u8] = &chunk[..n];
        let _ = acceptor.read_tls(&mut feed);
    }
}

/// Relays bytes both ways, untouched, starting with what was already read from the client.
async fn relay<IO, U>(mut io: Prefixed<IO>, mut upstream: U, dest: &Destination)
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let prefix = std::mem::take(&mut io.prefix);
    if upstream.write_all(&prefix).await.is_err() {
        return;
    }
    let mut inner = io.inner;
    if let Err(e) = tokio::io::copy_bidirectional(&mut inner, &mut upstream).await {
        tracing::debug!(destination = %dest, error = %e, "pass-through ended with an error");
    }
}

/// Relays bytes both ways between a client stream and an upstream connection, untouched.
pub(crate) async fn relay_raw<IO, U>(io: IO, upstream: U, dest: &Destination)
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    U: AsyncRead + AsyncWrite + Unpin,
{
    relay(Prefixed::new(Bytes::new(), io), upstream, dest).await;
}

/// Whether `dest`'s name resolves to a loopback or unspecified address: relaying there would reach
/// this host's services as scrim, or come back to scrim. Names that do not resolve count as not.
async fn resolves_here(dest: &Destination) -> bool {
    tokio::net::lookup_host((dest.host.as_str(), dest.port))
        .await
        .is_ok_and(|mut a| a.any(|a| a.ip().is_loopback() || a.ip().is_unspecified()))
}

/// A stream with bytes already read from it put back in front.
pub(crate) struct Prefixed<IO> {
    pub(crate) prefix: Bytes,
    inner: IO,
}

impl<IO> Prefixed<IO> {
    fn new(prefix: Bytes, inner: IO) -> Self {
        Self { prefix, inner }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for Prefixed<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            let head = self.prefix.split_to(n);
            buf.put_slice(&head);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Prefixed<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn bytes_sent_while_waiting_are_relayed_after_an_allow() {
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let io = Prefixed::new(Bytes::from_static(b"seen-"), server);
        let waiting = tokio::spawn(decide_watching(io, async move {
            let _ = rx.await;
            InjectionDecision::Allow
        }));
        client.write_all(b"while-waiting-").await.unwrap();
        // More than the buffer holds: the rest stays in the client's stream until the relay.
        let big = vec![b'x'; MAX_RAW_BUFFER + 4096];
        client.write_all(&big).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waiting.is_finished(), "a full buffer keeps waiting");
        tx.send(()).unwrap();
        let Waited::Decided(InjectionDecision::Allow, mut io) = waiting.await.unwrap() else {
            panic!("not allowed");
        };
        assert!(io.prefix.len() <= MAX_RAW_BUFFER);
        client.write_all(b"-after").await.unwrap();
        drop(client);
        let mut got = Vec::new();
        io.read_to_end(&mut got).await.unwrap();
        let mut want = b"seen-while-waiting-".to_vec();
        want.extend_from_slice(&big);
        want.extend_from_slice(b"-after");
        assert_eq!(got.len(), want.len());
        assert!(got == want, "every byte arrives once, in order");
    }

    #[tokio::test]
    async fn a_short_write_while_waiting_is_replayed() {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let waiting = tokio::spawn(decide_watching(
            Prefixed::new(Bytes::from_static(b"seen-"), server),
            async move {
                let _ = rx.await;
                InjectionDecision::Allow
            },
        ));
        client.write_all(b"while-waiting").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        tx.send(()).unwrap();
        let Waited::Decided(InjectionDecision::Allow, mut io) = waiting.await.unwrap() else {
            panic!("not allowed");
        };
        drop(client);
        let mut got = Vec::new();
        io.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"seen-while-waiting");
    }

    #[tokio::test]
    async fn a_closed_client_stops_the_wait_and_drops_the_decision() {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let dropped = Arc::new(AtomicBool::new(false));
        let flag = DropFlag(Arc::clone(&dropped));
        let waiting = tokio::spawn(decide_watching(
            Prefixed::new(Bytes::new(), server),
            async move {
                let _flag = flag;
                std::future::pending::<()>().await;
                InjectionDecision::Allow
            },
        ));
        client.write_all(b"hello").await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!dropped.load(Ordering::SeqCst));
        drop(client);
        let got = tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(got, Waited::ClientGone(_)));
        assert!(
            dropped.load(Ordering::SeqCst),
            "the decision future was dropped"
        );
    }

    fn addrs(list: &[&str]) -> Vec<SocketAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    #[test]
    fn ipv4_fallback_keeps_the_kind_and_never_this_host() {
        let resolved = addrs(&[
            "[2606:4700:90::1]:0",
            "172.65.251.78:0",
            "10.0.0.5:0",
            "127.0.0.1:0",
            "0.0.0.0:0",
        ]);
        assert_eq!(
            ipv4_fallback("[2606:4700:90::1]:22".parse().unwrap(), &resolved),
            addrs(&["172.65.251.78:22"])
        );
        assert_eq!(
            ipv4_fallback("[fd00::5]:5432".parse().unwrap(), &resolved),
            addrs(&["10.0.0.5:5432"])
        );
        let none: Vec<SocketAddr> = Vec::new();
        assert_eq!(
            ipv4_fallback("[2001:db8::1]:22".parse().unwrap(), &addrs(&["[::1]:0"])),
            none
        );
    }
}
