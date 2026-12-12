//! Connections scrim relays without reading them (interception spec, "Connections that cannot
//! be intercepted are relayed after a decision"): `CONNECT` tunnels whose client brings its own
//! trust or certificate (mTLS, a pinned CA), and protocol upgrades (WebSocket). Both are decided
//! as `egress.raw` for a session's client; anything else keeps today's behaviour.
#![allow(
    clippy::pedantic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    missing_docs,
    unreachable_pub
)]

mod common;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use scrim_toolproxy::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct FakeRedirected {
    proven: bool,
    allow: bool,
    asked: Mutex<Vec<String>>,
}

impl Redirected for FakeRedirected {
    fn proves(&self, _client: &ClientInfo) -> bool {
        self.proven
    }

    fn decide_raw<'a>(
        &'a self,
        conn: &'a RawConnection,
        _client: &'a ClientInfo,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = InjectionDecision> + Send + 'a>> {
        self.asked.lock().unwrap().push(conn.reference());
        Box::pin(async move {
            if self.allow {
                InjectionDecision::Allow
            } else {
                InjectionDecision::Deny("approval denied".into())
            }
        })
    }
}

/// An upstream on 127.0.0.1 serving `cfg` and answering every request with `200 ok`, counting
/// the TLS handshakes it completed.
async fn tls_server(cfg: rustls::ServerConfig) -> (SocketAddr, Arc<Mutex<usize>>) {
    let (addr, served, _) = tls_server_counting(cfg).await;
    (addr, served)
}

/// [`tls_server`], also counting the connections it accepted.
async fn tls_server_counting(
    cfg: rustls::ServerConfig,
) -> (SocketAddr, Arc<Mutex<usize>>, Arc<Mutex<usize>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let served = Arc::new(Mutex::new(0usize));
    let accepted = Arc::new(Mutex::new(0usize));
    let count = served.clone();
    let accepts = accepted.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            *accepts.lock().unwrap() += 1;
            let acceptor = acceptor.clone();
            let count = count.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                let client_cert = tls.get_ref().1.peer_certificates().is_some();
                *count.lock().unwrap() += 1;
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    serve_upgrade_or_ok(req, client_cert).await
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection_with_upgrades(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (addr, served, accepted)
}

/// A plain HTTP upstream on 127.0.0.1 that accepts upgrades and echoes the upgraded bytes.
async fn plain_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| serve_upgrade_or_ok(req, false));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

async fn serve_upgrade_or_ok(
    mut req: Request<Incoming>,
    client_cert: bool,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if req.headers().contains_key("upgrade") {
        let saw_auth = req.headers().contains_key("proxy-authorization");
        let on = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            let Ok(up) = on.await else { return };
            let mut io = TokioIo::new(up);
            let mut buf = [0u8; 1024];
            while let Ok(n) = io.read(&mut buf).await {
                if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        return Ok(Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("x-saw-proxy-authorization", saw_auth.to_string())
            .body(Full::new(Bytes::new()))
            .unwrap());
    }
    Ok(Response::new(Full::new(Bytes::from(format!(
        "ok client-cert={client_cert}"
    )))))
}

struct World {
    proxy: Proxy,
    redirected: Arc<FakeRedirected>,
}

async fn world(
    hosts: &[(&str, SocketAddr)],
    roots: Vec<CertificateDer<'static>>,
    proven: bool,
    allow: bool,
    yaml: &str,
) -> World {
    let mut opts = ProxyOptions {
        roots,
        ..Default::default()
    };
    for (h, a) in hosts {
        opts.hosts.push(((*h).to_owned(), *a));
    }
    let proxy = start_proxy(opts).await;
    let redirected = Arc::new(FakeRedirected {
        proven,
        allow,
        asked: Mutex::new(Vec::new()),
    });
    let mut snap = snapshot(yaml, &[("env://ACME", ACME_VALUE)]);
    snap.redirected = Some(redirected.clone());
    proxy.proxy.apply(snap).unwrap();
    World { proxy, redirected }
}

/// Sends `CONNECT authority` with session credentials and returns the status line and the
/// stream.
async fn connect(proxy: SocketAddr, authority: &str) -> (String, TcpStream) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    let head = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic c2Vzc2lvbjE6dG9rZW4=\r\n\r\n"
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let head = read_head(&mut s).await;
    (head, s)
}

async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> String {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if s.read(&mut b).await.unwrap() == 0 {
            break;
        }
        buf.push(b[0]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn client_config(
    roots: &[CertificateDer<'static>],
    identity: Option<&str>,
) -> Arc<rustls::ClientConfig> {
    let mut store = rustls::RootCertStore::empty();
    for r in roots {
        store.add(r.clone()).unwrap();
    }
    let b = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(store);
    let mut cfg = match identity {
        None => b.with_no_client_auth(),
        Some(pem) => {
            let chain = pem_certs(pem);
            let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut pem.as_bytes())
                .unwrap()
                .unwrap();
            b.with_client_auth_cert(chain, key).unwrap()
        }
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

/// A GET over TLS on `s` to `host`, trusting `roots`, presenting `identity`.
async fn https_get<S>(
    s: S,
    host: &str,
    port: u16,
    roots: &[CertificateDer<'static>],
    identity: Option<&str>,
) -> Result<(StatusCode, String), String>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let tls = tokio_rustls::TlsConnector::from(client_config(roots, identity))
        .connect(ServerName::try_from(host.to_owned()).unwrap(), s)
        .await
        .map_err(|e| e.to_string())?;
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(conn);
    let r = Request::get("/")
        .header("host", format!("{host}:{port}"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = send.send_request(r).await.map_err(|e| e.to_string())?;
    let status = resp.status();
    let text = resp.into_body().collect().await.unwrap().to_bytes();
    Ok((status, String::from_utf8_lossy(&text).into_owned()))
}

const NO_CREDENTIALS: &str = "credentials: []\n";

#[tokio::test]
async fn a_private_ca_upstream_with_a_client_certificate_is_relayed_after_approval() {
    // kubectl, talosctl: the client trusts the cluster's own CA and presents its own
    // certificate. scrim does not trust that CA, so it could not intercept anyway.
    let cluster = UpstreamCa::new();
    let clients = UpstreamCa::new();
    let (addr, served) = tls_server(cluster.server_config_mtls(&["kube.test"], &clients)).await;
    let identity = clients.client_identity_pem("admin");
    let w = world(
        &[("kube.test", addr)],
        Vec::new(),
        true,
        true,
        NO_CREDENTIALS,
    )
    .await;

    let authority = format!("kube.test:{}", addr.port());
    let (head, s) = connect(w.proxy.addr, &authority).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let (status, text) = https_get(
        s,
        "kube.test",
        addr.port(),
        &[cluster.der()],
        Some(&identity),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        text, "ok client-cert=true",
        "the client certificate reached the server"
    );
    assert_eq!(
        *w.redirected.asked.lock().unwrap(),
        [format!("connection://kube.test:{}", addr.port())],
        "decided as egress.raw"
    );
    assert!(*served.lock().unwrap() >= 1);
}

#[tokio::test]
async fn a_denied_relay_is_refused_before_the_tunnel_opens() {
    let cluster = UpstreamCa::new();
    let (addr, _) = tls_server(cluster.server_config(&["kube.test"])).await;
    let w = world(
        &[("kube.test", addr)],
        Vec::new(),
        true,
        false,
        NO_CREDENTIALS,
    )
    .await;
    let (head, _s) = connect(w.proxy.addr, &format!("kube.test:{}", addr.port())).await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    assert!(head.contains("egress_denied"), "{head}");
    assert_eq!(w.redirected.asked.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_public_ca_upstream_asking_for_a_client_certificate_is_relayed() {
    // scrim trusts the server, but the server wants the client's own certificate: an
    // intercepted tunnel would lose it.
    let ca = UpstreamCa::new();
    let clients = UpstreamCa::new();
    let (addr, _, accepted) =
        tls_server_counting(ca.server_config_mtls(&["mtls.test"], &clients)).await;
    let identity = clients.client_identity_pem("svc");
    let w = world(
        &[("mtls.test", addr)],
        vec![ca.der()],
        true,
        true,
        NO_CREDENTIALS,
    )
    .await;
    for _ in 0..2 {
        let (head, s) = connect(w.proxy.addr, &format!("mtls.test:{}", addr.port())).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let (status, text) = https_get(s, "mtls.test", addr.port(), &[ca.der()], Some(&identity))
            .await
            .unwrap();
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_eq!(text, "ok client-cert=true");
    }
    assert_eq!(w.redirected.asked.lock().unwrap().len(), 2);
    assert_eq!(
        *accepted.lock().unwrap(),
        3,
        "one probe, cached for the second tunnel, and two relays"
    );
}

#[tokio::test]
async fn an_upstream_scrim_can_read_is_still_intercepted() {
    let ca = UpstreamCa::new();
    let (addr, _) = tls_server(ca.server_config(&["api.test"])).await;
    let w = world(
        &[("api.test", addr)],
        vec![ca.der()],
        true,
        true,
        NO_CREDENTIALS,
    )
    .await;
    let (head, s) = connect(w.proxy.addr, &format!("api.test:{}", addr.port())).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let scrim_ca = pem_certs(&w.proxy.proxy.ca().trust_bundle_pem());
    let (status, text) = https_get(s, "api.test", addr.port(), &scrim_ca, None)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(
        w.redirected.asked.lock().unwrap().is_empty(),
        "nothing to decide"
    );
}

#[tokio::test]
async fn a_client_that_refused_the_interception_certificate_is_relayed_next_time() {
    // The client pins its own CA, which here is also one scrim trusts: the probe finds nothing,
    // the first tunnel is intercepted and the client rejects scrim's leaf.
    let ca = UpstreamCa::new();
    let (addr, _) = tls_server(ca.server_config(&["pinned.test"])).await;
    let w = world(
        &[("pinned.test", addr)],
        vec![ca.der()],
        true,
        true,
        NO_CREDENTIALS,
    )
    .await;
    let authority = format!("pinned.test:{}", addr.port());
    let (head, s) = connect(w.proxy.addr, &authority).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let first = https_get(s, "pinned.test", addr.port(), &[ca.der()], None).await;
    assert!(first.is_err(), "{first:?}");
    // Give the proxy a moment to record the refusal.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        w.proxy
            .proxy
            .status()
            .unsupported_destinations
            .contains_key(&authority)
    );
    let (head, s) = connect(w.proxy.addr, &authority).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let (status, text) = https_get(s, "pinned.test", addr.port(), &[ca.der()], None)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(w.redirected.asked.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn an_unproven_client_is_intercepted_as_before() {
    let cluster = UpstreamCa::new();
    let (addr, served) = tls_server(cluster.server_config(&["kube.test"])).await;
    let w = world(
        &[("kube.test", addr)],
        Vec::new(),
        false,
        true,
        NO_CREDENTIALS,
    )
    .await;
    let (head, s) = connect(w.proxy.addr, &format!("kube.test:{}", addr.port())).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let got = https_get(s, "kube.test", addr.port(), &[cluster.der()], None).await;
    assert!(got.is_err(), "scrim's leaf is not the cluster's: {got:?}");
    assert!(w.redirected.asked.lock().unwrap().is_empty());
    assert_eq!(*served.lock().unwrap(), 0, "nothing reached the server");
}

#[tokio::test]
async fn a_host_with_a_bound_credential_is_never_relayed() {
    let cluster = UpstreamCa::new();
    let (addr, served) = tls_server(cluster.server_config(&["api.acme.test"])).await;
    let yaml = format!(
        "
credentials:
  - name: acme
    reference: env://ACME
    placeholders: [SCRIM_ACME_KEY]
    binding: {{ hosts: ['api.acme.test:{p}'] }}
",
        p = addr.port()
    );
    let w = world(&[("api.acme.test", addr)], Vec::new(), true, true, &yaml).await;
    let (head, s) = connect(w.proxy.addr, &format!("api.acme.test:{}", addr.port())).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let got = https_get(s, "api.acme.test", addr.port(), &[cluster.der()], None).await;
    assert!(got.is_err(), "{got:?}");
    assert!(w.redirected.asked.lock().unwrap().is_empty());
    assert_eq!(*served.lock().unwrap(), 0);
}

/// Sends a WebSocket handshake on `io`, expects `101`, and checks the upgraded stream echoes.
async fn upgrade_and_echo<S>(mut io: S, host: &str, target: &str) -> String
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = format!(
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nProxy-Authorization: Basic c2Vzc2lvbjE6dG9rZW4=\r\n\r\n"
    );
    io.write_all(req.as_bytes()).await.unwrap();
    let head = read_head(&mut io).await;
    if !head.starts_with("HTTP/1.1 101") {
        return head;
    }
    io.write_all(b"\x81\x05hello").await.unwrap();
    let mut buf = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(5), io.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"\x81\x05hello");
    head
}

#[tokio::test]
async fn a_websocket_in_an_intercepted_tunnel_is_relayed_after_approval() {
    let ca = UpstreamCa::new();
    let (addr, _) = tls_server(ca.server_config(&["ws.test"])).await;
    let w = world(
        &[("ws.test", addr)],
        vec![ca.der()],
        true,
        true,
        NO_CREDENTIALS,
    )
    .await;
    let (head, s) = connect(w.proxy.addr, &format!("ws.test:{}", addr.port())).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let scrim_ca = pem_certs(&w.proxy.proxy.ca().trust_bundle_pem());
    let tls = tokio_rustls::TlsConnector::from(client_config(&scrim_ca, None))
        .connect(ServerName::try_from("ws.test").unwrap(), s)
        .await
        .unwrap();
    let head = upgrade_and_echo(tls, &format!("ws.test:{}", addr.port()), "/socket").await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert_eq!(
        *w.redirected.asked.lock().unwrap(),
        [format!("connection://ws.test:{}", addr.port())]
    );
}

#[tokio::test]
async fn a_plain_websocket_through_the_proxy_is_relayed_without_proxy_credentials() {
    let addr = plain_server().await;
    let w = world(&[("ws.test", addr)], Vec::new(), true, true, NO_CREDENTIALS).await;
    let s = TcpStream::connect(w.proxy.addr).await.unwrap();
    let head = upgrade_and_echo(
        s,
        &format!("ws.test:{}", addr.port()),
        &format!("http://ws.test:{}/hmr", addr.port()),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(
        head.to_ascii_lowercase()
            .contains("x-saw-proxy-authorization: false"),
        "{head}"
    );
    assert_eq!(w.redirected.asked.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_denied_websocket_is_refused() {
    let addr = plain_server().await;
    let w = world(
        &[("ws.test", addr)],
        Vec::new(),
        true,
        false,
        NO_CREDENTIALS,
    )
    .await;
    let s = TcpStream::connect(w.proxy.addr).await.unwrap();
    let head = upgrade_and_echo(
        s,
        &format!("ws.test:{}", addr.port()),
        &format!("http://ws.test:{}/hmr", addr.port()),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    assert!(head.contains("egress_denied"), "{head}");
}

#[tokio::test]
async fn a_websocket_from_an_unproven_client_is_still_refused() {
    let addr = plain_server().await;
    let w = world(
        &[("ws.test", addr)],
        Vec::new(),
        false,
        true,
        NO_CREDENTIALS,
    )
    .await;
    let s = TcpStream::connect(w.proxy.addr).await.unwrap();
    let head = upgrade_and_echo(
        s,
        &format!("ws.test:{}", addr.port()),
        &format!("http://ws.test:{}/hmr", addr.port()),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 501"), "{head}");
    assert!(head.contains("upgrade_unsupported"), "{head}");
    assert!(w.redirected.asked.lock().unwrap().is_empty());
}
