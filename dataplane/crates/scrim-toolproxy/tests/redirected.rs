//! Connections `scrim run` redirected out of a session's network (`CONNECT` with
//! `X-Scrim-Egress: redirected`): TLS by server name, HTTP by `Host`, anything else relayed to a
//! private address or decided toward a public one.
#![allow(
    clippy::pedantic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    missing_docs,
    unreachable_pub
)]

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use common::*;
use http::StatusCode;
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use scrim_toolproxy::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const HOSTS: &[&str] = &["ok.test", "paste.test"];
const VALUE: &str = "pg-redirected-7f3a9c21e4-pw";

/// Finds [`VALUE`] raw; allows everything but `paste.test`.
struct FakeEgress {
    watched: Arc<WatchedValue>,
}

impl Egress for FakeEgress {
    fn scan(&self, bytes: &[u8]) -> Result<Vec<Arc<WatchedValue>>, String> {
        Ok(
            if bytes.windows(VALUE.len()).any(|w| w == VALUE.as_bytes()) {
                vec![self.watched.clone()]
            } else {
                Vec::new()
            },
        )
    }

    fn hold(&self) -> usize {
        VALUE.len()
    }

    fn decide<'a>(
        &'a self,
        req: &'a EgressRequest,
        _extensions: &'a http::Extensions,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = InjectionDecision> + Send + 'a>> {
        Box::pin(async move {
            if req.destination.host == "paste.test" {
                InjectionDecision::Deny("approval denied".into())
            } else {
                InjectionDecision::Allow
            }
        })
    }
}

struct FakeRedirected {
    proven: bool,
    allow: bool,
    /// The decision never comes (a person who does not answer).
    hang: bool,
    /// Set when a pending decision future is dropped.
    dropped: Arc<AtomicBool>,
    asked: Mutex<Vec<String>>,
}

/// Sets its flag when dropped, with the decision future that owns it.
struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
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
        let flag = DropFlag(self.dropped.clone());
        Box::pin(async move {
            let _flag = flag;
            if self.hang {
                std::future::pending::<()>().await;
            }
            if self.allow {
                InjectionDecision::Allow
            } else {
                InjectionDecision::Deny(Denial {
                    reason: "approval denied".into(),
                    approval_id: Some("apr_raw1".into()),
                    hint: None,
                })
            }
        })
    }
}

struct World {
    proxy: Proxy,
    up: Upstream,
    redirected: Arc<FakeRedirected>,
}

async fn world(proven: bool, allow: bool) -> World {
    world_with(proven, allow, false).await
}

async fn world_with(proven: bool, allow: bool, hang: bool) -> World {
    let ca = UpstreamCa::new();
    let up = tls_upstream(&ca, HOSTS, echo_handler()).await;
    let mut opts = ProxyOptions::default();
    opts.roots.push(ca.der());
    for h in HOSTS {
        opts.hosts.push(((*h).to_owned(), up.addr));
    }
    let proxy = start_proxy(opts).await;
    let redirected = Arc::new(FakeRedirected {
        proven,
        allow,
        hang,
        dropped: Arc::new(AtomicBool::new(false)),
        asked: Mutex::new(Vec::new()),
    });
    let mut snap = snapshot("credentials: []\n", &[]);
    snap.egress = Some(Arc::new(FakeEgress {
        watched: Arc::new(WatchedValue {
            id: 1,
            reference: "project://app/.env#DB_PASSWORD".into(),
            hosts: Vec::new(),
        }),
    }));
    snap.redirected = Some(redirected.clone());
    proxy.proxy.apply(snap).unwrap();
    World {
        proxy,
        up,
        redirected,
    }
}

impl World {
    /// Opens a redirected connection to `to`, as `scrim run` does, and returns the stream after
    /// the proxy's `200`.
    async fn redirect(&self, to: SocketAddr, name: Option<&str>) -> TcpStream {
        let mut s = TcpStream::connect(self.proxy.addr).await.unwrap();
        let mut head = format!(
            "CONNECT {to} HTTP/1.1\r\nHost: {to}\r\nProxy-Authorization: Basic c2Vzc2lvbjE6dG9rZW4=\r\nX-Scrim-Egress: redirected\r\n"
        );
        if let Some(n) = name {
            head.push_str(&format!("X-Scrim-Egress-Name: {n}\r\n"));
        }
        head.push_str("\r\n");
        s.write_all(head.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            assert_eq!(s.read(&mut b).await.unwrap(), 1, "proxy closed");
            buf.push(b[0]);
        }
        assert!(
            buf.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&buf)
        );
        s
    }

    /// An HTTPS request over a redirected connection to the upstream's address, with `host` as
    /// the TLS server name.
    async fn https(&self, host: &str, payload: &str) -> Result<(StatusCode, String), String> {
        // A public address (TEST-NET-3): the upstream is reached by the server name.
        let to = SocketAddr::new([203, 0, 113, 80].into(), self.up.port());
        let s = self.redirect(to, None).await;
        let mut roots = rustls::RootCertStore::empty();
        for c in pem_certs(&self.proxy.proxy.ca().trust_bundle_pem()) {
            roots.add(c).unwrap();
        }
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from(host.to_owned()).unwrap(), s)
            .await
            .map_err(|e| e.to_string())?;
        let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(conn);
        let r = req("POST", host, self.up.port(), "/login")
            .body(body(Bytes::from(payload.to_owned())))
            .unwrap();
        let resp = send.send_request(r).await.map_err(|e| e.to_string())?;
        let status = resp.status();
        let text = resp.into_body().collect().await.unwrap().to_bytes();
        Ok((status, String::from_utf8_lossy(&text).into_owned()))
    }

    fn refusals(&self) -> Vec<String> {
        self.proxy
            .audit
            .events()
            .into_iter()
            .filter_map(|e| match e {
                AuditEvent::InterceptionRefused {
                    destination,
                    reason,
                } => Some(format!("{destination} {reason}")),
                _ => None,
            })
            .collect()
    }
}

/// A TCP server on loopback that greets with `banner` (when set) and echoes what it reads.
async fn echo_server(banner: Option<&'static [u8]>) -> (SocketAddr, Arc<Mutex<usize>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let accepted = Arc::new(Mutex::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            *count.lock().unwrap() += 1;
            tokio::spawn(async move {
                if let Some(b) = banner {
                    let _ = s.write_all(b).await;
                }
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, accepted)
}

#[tokio::test]
async fn tls_is_intercepted_by_server_name_and_scanned() {
    let w = world(true, false).await;
    let (status, text) = w.https("ok.test", "hello").await.unwrap();
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(w.up.seen().len(), 1);

    let (status, text) = w
        .https("paste.test", &format!("password={VALUE}"))
        .await
        .unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN, "{text}");
    assert!(
        text.contains("egress_denied") || text.contains("DB_PASSWORD"),
        "{text}"
    );
    assert_eq!(w.up.seen().len(), 1, "the refused request never left");
    assert!(w.redirected.asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn plain_http_is_routed_by_host_and_scanned() {
    let w = world(true, false).await;
    let mut s = w.redirect("203.0.113.80:80".parse().unwrap(), None).await;
    let body = format!("password={VALUE}");
    s.write_all(
        format!(
            "POST /login HTTP/1.1\r\nHost: paste.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    assert!(text.contains("egress_denied"), "{text}");
    assert!(!text.contains(VALUE));
}

#[tokio::test]
async fn raw_to_this_hosts_loopback_is_decided() {
    // A redirected connection to loopback reaches the host's services, which a program in the
    // session gets to only by a decision on the port, under the name `localhost` whatever the
    // client named it and whatever it speaks (HTTP here, which is not routed by its `Host`).
    let w = world(true, false).await;
    let (addr, accepted) = echo_server(None).await;
    let mut s = w.redirect(addr, Some("github.com")).await;
    s.write_all(b"GET / HTTP/1.1\r\nHost: ok.test\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "a denied connection is closed");
    assert_eq!(*accepted.lock().unwrap(), 0, "nothing was relayed");
    assert_eq!(
        *w.redirected.asked.lock().unwrap(),
        [format!("connection://localhost:{}", addr.port())]
    );
    assert!(
        w.up.seen().is_empty(),
        "the request was not routed by its Host"
    );

    // Allowed by a rule or an approval: relayed, the client speaking first ...
    let w = world(true, true).await;
    let mut s = w.redirect(addr, None).await;
    s.write_all(b"\x00\x01raw bytes").await.unwrap();
    let mut buf = [0u8; 11];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"\x00\x01raw bytes");

    // ... or the server: after a short silence the connection is relayed.
    let (addr, _) = echo_server(Some(b"220 ready\r\n")).await;
    let mut s = w.redirect(addr, Some("db.lan")).await;
    let mut buf = [0u8; 11];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"220 ready\r\n");
}

#[tokio::test]
async fn raw_to_a_public_address_is_decided() {
    let w = world(true, false).await;
    // TEST-NET-3: never reached; the decision comes first.
    let mut s = w
        .redirect("203.0.113.9:22".parse().unwrap(), Some("git.example"))
        .await;
    s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
    let mut out = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "a denied connection is closed");
    assert_eq!(
        *w.redirected.asked.lock().unwrap(),
        ["connection://git.example:22"]
    );
    let refused = w.refusals();
    assert!(
        refused.iter().any(|r| r.starts_with("git.example:22")
            && r.contains("cannot read")
            && r.contains("approval denied (approval apr_raw1)")),
        "{refused:?}"
    );

    // Allowed: scrim connects to the original address (which never answers here).
    let w = world(true, true).await;
    let mut s = w.redirect("203.0.113.9:22".parse().unwrap(), None).await;
    s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        *w.redirected.asked.lock().unwrap(),
        ["connection://203.0.113.9:22"]
    );
    assert!(w.refusals().is_empty(), "{:?}", w.refusals());
}

#[tokio::test]
async fn a_client_that_leaves_stops_the_wait_for_approval() {
    let w = world_with(true, true, true).await;
    let mut s = w
        .redirect("203.0.113.9:22".parse().unwrap(), Some("git.example"))
        .await;
    s.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
    // The decision is asked, then the client gives up.
    tokio::time::timeout(Duration::from_secs(5), async {
        while w.redirected.asked.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(!w.redirected.dropped.load(Ordering::SeqCst));
    drop(s);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !w.redirected.dropped.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the pending decision is dropped when the client leaves");
    let refused = w.refusals();
    assert!(
        refused.iter().any(|r| r.starts_with("git.example:22")
            && r.contains("the client closed the connection while it waited for approval")),
        "{refused:?}"
    );
}

#[tokio::test]
async fn an_unproven_redirected_connect_is_refused() {
    // A redirected connection whose session the snapshot does not list (yet): refused at the
    // CONNECT, never served as an ordinary one (whose TLS interception would answer an ssh
    // client with a TLS alert).
    let w = world(false, true).await;
    let (addr, accepted) = echo_server(None).await;
    let mut s = TcpStream::connect(w.proxy.addr).await.unwrap();
    let head = format!(
        "CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\nProxy-Authorization: Basic c2Vzc2lvbjE6dG9rZW4=\r\nX-Scrim-Egress: redirected\r\n\r\n"
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    assert!(text.contains("egress_denied"), "{text}");
    assert!(text.contains("no live scrim run session"), "{text}");
    assert_eq!(*accepted.lock().unwrap(), 0, "nothing was relayed");
    assert!(w.redirected.asked.lock().unwrap().is_empty());
    assert!(
        w.refusals()
            .iter()
            .any(|r| r.contains("no live scrim run session")),
        "{:?}",
        w.refusals()
    );
}
