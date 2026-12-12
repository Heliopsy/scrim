//! Egress of session values (credential-injection spec, "Session values are watched on egress").
//!
//! A program of a `scrim run` session reads some values in clear: the project's `.env` files and
//! the environment. The tool proxy scans every request it would send upstream for them. Toward a
//! host the value's binding names, the request passes; toward any other host the snapshot's
//! [`Egress`] decides, and a refusal is [`crate::ErrorCode::EgressDenied`]. The scanner and the
//! decision both live in the data plane, which owns the redaction core and the rules; this
//! module only says where to look and what to do with the answer.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use crate::decide::{ClientInfo, InjectionDecision};
use crate::host::{Destination, HostPattern};

/// A watched value, without the value.
#[derive(Debug)]
pub struct WatchedValue {
    /// Distinct per value of one snapshot.
    pub id: u32,
    /// Store reference, for rules and audit.
    pub reference: String,
    /// Hosts it may go to without asking: its binding.
    pub hosts: Vec<HostPattern>,
}

impl WatchedValue {
    /// Whether the value may go to `dest` without a decision.
    pub fn allowed_to(&self, dest: &Destination) -> bool {
        self.hosts.iter().any(|h| h.matches(dest))
    }
}

/// One watched value found toward a host its binding does not name.
#[derive(Debug)]
pub struct EgressRequest {
    /// The value found.
    pub value: Arc<WatchedValue>,
    /// Where the request goes.
    pub destination: Destination,
    /// HTTP method.
    pub method: String,
    /// Normalised URL path, query removed.
    pub path: String,
}

/// Scans for watched values and decides their egress. Bound to a snapshot
/// ([`crate::Snapshot::egress`]).
pub trait Egress: Send + Sync + 'static {
    /// The watched values in `bytes`, raw or in any encoding the scanner reads. An error means
    /// the bytes could not be scanned, and the request is refused.
    fn scan(&self, bytes: &[u8]) -> Result<Vec<Arc<WatchedValue>>, String>;

    /// How many trailing bytes of a streamed body to hold back so that a value split between
    /// two chunks is still found: the longest encoded form of a watched value.
    fn hold(&self) -> usize;

    /// Decides one value toward one host. May wait (an approval); the implementation bounds
    /// the wait. `extensions` are the request's, with the [`crate::ClientInfo`] attached.
    fn decide<'a>(
        &'a self,
        req: &'a EgressRequest,
        extensions: &'a http::Extensions,
    ) -> Pin<Box<dyn Future<Output = InjectionDecision> + Send + 'a>>;
}

/// The `CONNECT` header `scrim run` sets on a connection it redirected out of a session's network
/// namespace (interception spec, "Session egress through scrim").
pub const REDIRECTED_HEADER: &str = "x-scrim-egress";
/// The name the session's DNS answered for the redirected address, when it answered one.
pub const REDIRECTED_NAME_HEADER: &str = "x-scrim-egress-name";

/// A redirected connection scrim cannot read: neither TLS with a server name nor HTTP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawConnection {
    /// The address the program dialled.
    pub address: SocketAddr,
    /// The name the session's DNS answered for it, if any.
    pub name: Option<String>,
}

impl RawConnection {
    /// The host rules see: the name, else the address.
    pub fn host(&self) -> String {
        self.name
            .clone()
            .unwrap_or_else(|| self.address.ip().to_string())
    }

    /// `connection://<host>:<port>`, the reference rules and grants see (the port is there, so
    /// the rule language needs no field for it).
    pub fn reference(&self) -> String {
        let host = self.host();
        if host.contains(':') {
            format!("connection://[{host}]:{}", self.address.port())
        } else {
            format!("connection://{host}:{}", self.address.port())
        }
    }
}

/// Connections `scrim run` redirected out of a session's network: who may send them, and the
/// decision on those scrim cannot read toward a public address (policy-approvals spec,
/// "Connections scrim cannot read"). Bound to a snapshot ([`crate::Snapshot::redirected`]).
pub trait Redirected: Send + Sync + 'static {
    /// Whether `client` proved it holds the token of a live session. Only such a `CONNECT` is
    /// served as redirected; any other is an ordinary `CONNECT`.
    fn proves(&self, client: &ClientInfo) -> bool;

    /// Decides one raw connection toward a public address. May wait (an approval).
    fn decide_raw<'a>(
        &'a self,
        conn: &'a RawConnection,
        client: &'a ClientInfo,
    ) -> Pin<Box<dyn Future<Output = InjectionDecision> + Send + 'a>>;
}

/// Whether `ip` is private (RFC 1918, `fc00::/7`), shared (`100.64.0.0/10`) or link-local:
/// addresses a raw connection reaches without a decision. Loopback and the unspecified address
/// are not: a session's own loopback never leaves it, so a redirected connection to one would
/// reach this host's services, which is decided like a public address.
pub fn private_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_private() || a.is_link_local() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return private_address(IpAddr::V4(v4));
            }
            let s = a.segments();
            (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

/// The values of `found` that `dest` is not allowed, each once.
pub(crate) fn unallowed(
    found: impl IntoIterator<Item = Arc<WatchedValue>>,
    dest: &Destination,
) -> Vec<Arc<WatchedValue>> {
    let mut out: Vec<Arc<WatchedValue>> = Vec::new();
    for v in found {
        if !v.allowed_to(dest) && !out.iter().any(|o| o.id == v.id) {
            out.push(v);
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::host::Scheme;

    fn value(id: u32, hosts: &[&str]) -> Arc<WatchedValue> {
        Arc::new(WatchedValue {
            id,
            reference: format!("project://p/.env#V{id}"),
            hosts: hosts
                .iter()
                .map(|h| HostPattern::parse(h).unwrap())
                .collect(),
        })
    }

    #[test]
    fn private_addresses() {
        for a in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.1.1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.0.1",
        ] {
            assert!(private_address(a.parse().unwrap()), "{a}");
        }
        for a in [
            "8.8.8.8",
            "100.128.0.1",
            "172.32.0.1",
            "2001:db8::1",
            "::ffff:1.1.1.1",
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "::",
        ] {
            assert!(!private_address(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn raw_references() {
        let c = RawConnection {
            address: "203.0.113.9:22".parse().unwrap(),
            name: None,
        };
        assert_eq!(c.reference(), "connection://203.0.113.9:22");
        let c = RawConnection {
            address: "[2001:db8::1]:5432".parse().unwrap(),
            name: None,
        };
        assert_eq!(c.reference(), "connection://[2001:db8::1]:5432");
        let c = RawConnection {
            address: "203.0.113.9:22".parse().unwrap(),
            name: Some("git.example".into()),
        };
        assert_eq!(c.reference(), "connection://git.example:22");
        assert_eq!(c.host(), "git.example");
    }

    #[test]
    fn bound_hosts_pass_and_others_are_listed_once() {
        let dest = Destination::new(Scheme::Https, "api.example", 443);
        let a = value(1, &["api.example"]);
        let b = value(2, &["db.example"]);
        let c = value(3, &[]);
        let got = unallowed([a, b.clone(), c.clone(), b, c], &dest);
        assert_eq!(got.iter().map(|v| v.id).collect::<Vec<_>>(), [2, 3]);
        let other = Destination::new(Scheme::Https, "api.example", 8443);
        assert_eq!(unallowed([value(1, &["api.example"])], &other).len(), 1);
    }
}
