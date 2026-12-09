//! Egress of session values (credential-injection spec, "Session values are watched on egress").
//!
//! A program of a `scrim run` session reads some values in clear: the project's `.env` files and
//! the environment. The tool proxy scans every request it would send upstream for them. Toward a
//! host the value's binding names, the request passes; toward any other host the snapshot's
//! [`Egress`] decides, and a refusal is [`crate::ErrorCode::EgressDenied`]. The scanner and the
//! decision both live in the data plane, which owns the redaction core and the rules; this
//! module only says where to look and what to do with the answer.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::decide::InjectionDecision;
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
