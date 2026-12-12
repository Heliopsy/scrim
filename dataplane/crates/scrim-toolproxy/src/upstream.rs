//! The client side: connections from scrim to upstream servers, through the upstream proxy in
//! force when one is set ([`scrim_upstream_proxy`]).

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;
use rustls::RootCertStore;
use rustls::client::ResolvesClientCert;
use rustls::pki_types::CertificateDer;
use tower_service::Service;

use scrim_upstream_proxy::{ProxyConnector, ProxyHandle};
use sha2::{Digest, Sha256};

use crate::body::ProxyBody;
use crate::clientcert::{ClientIdentity, parse_identity};
use crate::secret::SecretValue;

/// How scrim verifies upstream servers and resolves their names.
#[derive(Clone, Debug)]
pub struct UpstreamSettings {
    /// Trust the operating system's root store.
    pub native_roots: bool,
    /// Additional trusted roots (DER), for private CAs and tests.
    pub extra_roots: Vec<CertificateDer<'static>>,
    /// Fixed addresses for host names, checked before DNS. For tests and pinned internal hosts.
    pub resolve_overrides: HashMap<String, Vec<SocketAddr>>,
    /// TCP connect timeout.
    pub connect_timeout: Duration,
    /// Idle pooled connections are closed after this long.
    pub pool_idle_timeout: Duration,
    /// The upstream proxy connections go through (empty: direct), shared with the LLM proxy and
    /// swapped by the data plane on each snapshot. Destinations it applies to are resolved by the
    /// proxy, so `resolve_overrides` do not apply to them.
    pub upstream_proxy: ProxyHandle,
}

impl Default for UpstreamSettings {
    fn default() -> Self {
        Self {
            native_roots: true,
            extra_roots: Vec::new(),
            resolve_overrides: HashMap::new(),
            connect_timeout: Duration::from_secs(10),
            pool_idle_timeout: Duration::from_secs(90),
            upstream_proxy: ProxyHandle::default(),
        }
    }
}

/// DNS with fixed overrides, then the system resolver through [`scrim_dns::resolve`], which never
/// answers with scrim's own SNI listener (DNS override mode).
#[derive(Clone)]
pub(crate) struct OverrideResolver {
    overrides: Arc<HashMap<String, Vec<SocketAddr>>>,
}

type Addrs = std::vec::IntoIter<SocketAddr>;

impl Service<Name> for OverrideResolver {
    type Response = Addrs;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Addrs, std::io::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        if let Some(addrs) = self.overrides.get(&name.as_str().to_ascii_lowercase()) {
            let addrs = addrs.clone();
            return Box::pin(async move { Ok(addrs.into_iter()) });
        }
        let host = name.as_str().to_owned();
        Box::pin(async move { scrim_dns::resolve(&host).await.map(Vec::into_iter) })
    }
}

pub(crate) type HttpsClient = Client<
    hyper_rustls::HttpsConnector<ProxyConnector<HttpConnector<OverrideResolver>>>,
    ProxyBody,
>;

/// Upstream client errors.
#[derive(Debug, thiserror::Error)]
#[error("upstream TLS setup failed: {0}")]
pub struct UpstreamSetupError(pub String);

fn roots(s: &UpstreamSettings) -> Result<RootCertStore, UpstreamSetupError> {
    let mut roots = RootCertStore::empty();
    if s.native_roots {
        let native = rustls_native_certs::load_native_certs();
        for c in native.certs {
            let _ = roots.add(c);
        }
    }
    for c in &s.extra_roots {
        roots
            .add(c.clone())
            .map_err(|e| UpstreamSetupError(e.to_string()))?;
    }
    if roots.is_empty() {
        tracing::warn!("no trusted upstream roots: every HTTPS upstream will fail verification");
    }
    Ok(roots)
}

/// TLS to an `https://` upstream proxy: the upstream roots, no client certificate.
fn proxy_tls(roots: Arc<RootCertStore>) -> Result<Arc<rustls::ClientConfig>, UpstreamSetupError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| UpstreamSetupError(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

fn client_with(
    s: &UpstreamSettings,
    roots: Arc<RootCertStore>,
    proxy_tls: Arc<rustls::ClientConfig>,
    identity: Option<ClientIdentity>,
) -> Result<HttpsClient, UpstreamSetupError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| UpstreamSetupError(e.to_string()))?
        .with_root_certificates(roots);
    let tls = match identity {
        None => builder.with_no_client_auth(),
        Some(id) => builder
            .with_client_auth_cert(id.chain, id.key)
            .map_err(|_| {
                UpstreamSetupError("the client certificate key is not usable".to_owned())
            })?,
    };
    let resolver = OverrideResolver {
        overrides: Arc::new(s.resolve_overrides.clone()),
    };
    let mut http = HttpConnector::new_with_resolver(resolver);
    http.enforce_http(false);
    http.set_connect_timeout(Some(s.connect_timeout));
    http.set_nodelay(true);
    // A client certificate is presented to the destination inside the tunnel, never to the proxy.
    let http = ProxyConnector::new(http, s.upstream_proxy.clone(), proxy_tls, s.connect_timeout);
    let https = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_all_versions()
        .wrap_connector(http);
    Ok(Client::builder(TokioExecutor::new())
        .pool_idle_timeout(s.pool_idle_timeout)
        .build(https))
}

/// A connection to an upstream, read and written untouched.
pub(crate) type RawStream = Box<dyn RawIo>;

/// What [`RawStream`] holds.
pub(crate) trait RawIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> RawIo for T {}

/// What [`Upstreams::probe_tls`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TlsProbe {
    /// An intercepted request can reach the server.
    Readable,
    /// It cannot, and why: only the client's own TLS can talk to the server.
    Unreadable(String),
    /// The server could not be reached or spoke no TLS: nothing learnt.
    Unknown,
}

/// A client certificate resolver that has none and remembers being asked for one.
#[derive(Debug, Default)]
struct AskedForCertificate(AtomicBool);

impl ResolvesClientCert for AskedForCertificate {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.0.store(true, Ordering::SeqCst);
        None
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Most client certificate identities kept with their own connection pool.
const MAX_IDENTITIES: usize = 64;

/// The upstream clients: one without a client certificate, and one per client certificate
/// identity, so a connection that presented a certificate is never reused for another request.
pub(crate) struct Upstreams {
    settings: UpstreamSettings,
    roots: Arc<RootCertStore>,
    proxy_tls: Arc<rustls::ClientConfig>,
    default: HttpsClient,
    identities: Mutex<HashMap<[u8; 32], HttpsClient>>,
}

impl Upstreams {
    pub(crate) fn new(s: &UpstreamSettings) -> Result<Self, UpstreamSetupError> {
        let roots = Arc::new(roots(s)?);
        let proxy_tls = proxy_tls(Arc::clone(&roots))?;
        let default = client_with(s, Arc::clone(&roots), Arc::clone(&proxy_tls), None)?;
        Ok(Self {
            settings: s.clone(),
            roots,
            proxy_tls,
            default,
            identities: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn default_client(&self) -> &HttpsClient {
        &self.default
    }

    /// The upstream proxy in force, if any, for `host:port`, with the TLS settings for an
    /// `https://` proxy and the connect timeout: for connections made without the HTTP client
    /// (transparent pass-through).
    pub(crate) fn proxy_for(
        &self,
        host: &str,
        port: u16,
    ) -> Option<(
        Arc<scrim_upstream_proxy::UpstreamProxy>,
        Arc<rustls::ClientConfig>,
        Duration,
    )> {
        self.settings.upstream_proxy.route(host, port).map(|p| {
            (
                p,
                Arc::clone(&self.proxy_tls),
                self.settings.connect_timeout,
            )
        })
    }

    /// Addresses of `host` (port 0): the fixed overrides, then the system resolver, as the HTTP
    /// client resolves them.
    pub(crate) async fn resolve(&self, host: &str) -> std::io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse() {
            return Ok(vec![SocketAddr::new(ip, 0)]);
        }
        if let Some(a) = self
            .settings
            .resolve_overrides
            .get(&host.to_ascii_lowercase())
        {
            return Ok(a.clone());
        }
        scrim_dns::resolve(host).await
    }

    /// A TCP connection to `host:port` through the upstream proxy in force, or directly to the
    /// first of `addrs` that answers.
    pub(crate) async fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        addrs: &[SocketAddr],
    ) -> std::io::Result<RawStream> {
        if let Some((proxy, tls, timeout)) = self.proxy_for(host, port) {
            return scrim_upstream_proxy::connect(&proxy, &tls, host, port, timeout)
                .await
                .map(|s| Box::new(s) as RawStream)
                .map_err(std::io::Error::other);
        }
        let mut last = std::io::Error::other(format!("{host} has no address"));
        for a in addrs {
            let a = SocketAddr::new(a.ip(), port);
            match tokio::time::timeout(
                self.settings.connect_timeout,
                tokio::net::TcpStream::connect(a),
            )
            .await
            {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    return Ok(Box::new(s));
                }
                Ok(Err(e)) => last = e,
                Err(_) => last = std::io::Error::other(format!("connecting to {a} timed out")),
            }
        }
        Err(last)
    }

    /// Opens a TLS connection to `host:port` the way an intercepted request would, and reports
    /// whether interception can work there: scrim trusts the server's certificate and the
    /// server does not ask for a client certificate.
    pub(crate) async fn probe_tls(&self, host: &str, port: u16) -> TlsProbe {
        let addrs = if self.proxy_for(host, port).is_some() {
            Vec::new()
        } else {
            match self.resolve(host).await {
                Ok(a) => a,
                Err(_) => return TlsProbe::Unknown,
            }
        };
        let Ok(io) = self.connect_tcp(host, port, &addrs).await else {
            return TlsProbe::Unknown;
        };
        let bare = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let Ok(name) = rustls::pki_types::ServerName::try_from(bare) else {
            return TlsProbe::Unknown;
        };
        let asked = Arc::new(AskedForCertificate::default());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let Ok(b) = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
        else {
            return TlsProbe::Unknown;
        };
        let mut cfg = b
            .with_root_certificates(Arc::clone(&self.roots))
            .with_client_cert_resolver(Arc::clone(&asked) as Arc<dyn ResolvesClientCert>);
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let got =
            tokio::time::timeout(self.settings.connect_timeout, connector.connect(name, io)).await;
        let was_asked = || asked.0.load(Ordering::SeqCst);
        match got {
            Err(_) => TlsProbe::Unknown,
            Ok(Ok(mut tls)) => {
                let _ = tokio::io::AsyncWriteExt::shutdown(&mut tls).await;
                if was_asked() {
                    TlsProbe::Unreadable("the server asks for a client certificate".to_owned())
                } else {
                    TlsProbe::Readable
                }
            }
            Ok(Err(e)) => match e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
                Some(rustls::Error::InvalidCertificate(c)) => TlsProbe::Unreadable(format!(
                    "scrim does not trust the server's certificate ({c:?}): the client brings its own trust"
                )),
                _ if was_asked() => {
                    TlsProbe::Unreadable("the server asks for a client certificate".to_owned())
                }
                _ => TlsProbe::Unknown,
            },
        }
    }

    /// TLS over `io` to `host`, verified against the upstream roots, HTTP/1.1 only: for an
    /// upgrade sent without the HTTP client.
    pub(crate) async fn tls_http1(&self, io: RawStream, host: &str) -> std::io::Result<RawStream> {
        let bare = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let name = rustls::pki_types::ServerName::try_from(bare)
            .map_err(|_| std::io::Error::other("not a valid TLS server name"))?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(std::io::Error::other)?
            .with_root_certificates(Arc::clone(&self.roots))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = tokio::time::timeout(
            self.settings.connect_timeout,
            tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, io),
        )
        .await
        .map_err(|_| std::io::Error::other("TLS handshake timed out"))??;
        Ok(Box::new(tls))
    }

    /// The client that presents the certificate in `value` (PEM chain and key).
    pub(crate) fn with_identity(&self, value: &SecretValue) -> Result<HttpsClient, String> {
        let id: [u8; 32] = Sha256::digest(value.expose()).into();
        let mut map = self
            .identities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(c) = map.get(&id) {
            return Ok(c.clone());
        }
        let identity = parse_identity(value.expose())?;
        let c = client_with(
            &self.settings,
            Arc::clone(&self.roots),
            Arc::clone(&self.proxy_tls),
            Some(identity),
        )
        .map_err(|e| e.0)?;
        if map.len() >= MAX_IDENTITIES {
            map.clear();
        }
        map.insert(id, c.clone());
        Ok(c)
    }
}
