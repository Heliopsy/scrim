//! The tool proxy's egress scanner and decisions (credential-injection spec, "Session values are
//! watched on egress"; policy-approvals spec, "Egress decisions").
//!
//! The scanner is a redaction-core guard built from the watched entries only
//! (`ValueEntry.egress_watch`), so it reads every encoding the LLM proxy's guard reads. A value
//! found toward a host its binding does not name is decided as the operation `egress`.
//!
//! Connections `scrim run` redirects out of a session's network that scrim cannot read are
//! decided here too, as the operation `egress.raw` ([`Redirect`]).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use scrim_policy::{Field, Request};
use scrim_proto::v1;
use scrim_redact as rc;
use scrim_toolproxy::{
    ClientInfo, Egress, EgressRequest, HostPattern, InjectionDecision, RawConnection, Redirected,
    WatchedValue,
};

use crate::identity::Identity;
use crate::policy::Decisions;
use crate::sessions::Sessions;

/// Encoded forms grow a value at most this many times (JSON `\uXXXX` escapes), plus slack for
/// a quote or padding.
const ENCODED_GROWTH: usize = 6;

/// The watched values of one snapshot and the decisions they go to.
pub(crate) struct Watched {
    core: rc::Snapshot,
    values: HashMap<u64, Arc<WatchedValue>>,
    grant_refs: HashMap<u32, String>,
    hold: usize,
    decisions: Arc<Decisions>,
}

impl Watched {
    /// Builds the scanner for the entries of `values` marked `egress_watch`, or `None` when no
    /// entry is. Entry ids are the indexes into `values`.
    pub(crate) fn build(
        values: &[v1::ValueEntry],
        slugs: &[rc::RefSlug],
        keyring: &Arc<rc::Keyring>,
        config: &rc::Config,
        decisions: &Arc<Decisions>,
    ) -> Result<Option<Self>, String> {
        let watched: Vec<usize> = values
            .iter()
            .enumerate()
            .filter(|(_, v)| v.egress_watch && !v.value.is_empty())
            .map(|(i, _)| i)
            .collect();
        if watched.is_empty() {
            return Ok(None);
        }
        let entries = watched
            .iter()
            .map(|&i| {
                let v = &values[i];
                rc::Entry::new(
                    i as u64,
                    slugs[i].clone(),
                    rc::ValueClass::Credential,
                    rc::SecretValue::from_slice(&v.value),
                )
            })
            .collect();
        // Known values only: a detector match is no value of the session.
        let mut config = config.clone();
        config.detectors.rules_enabled = false;
        config.detectors.entropy = None;
        let core = rc::Snapshot::build(entries, Arc::clone(keyring), &config)
            .map_err(|e| format!("egress scanner: {e}"))?;
        let key = keyring.current();
        let mut map = HashMap::new();
        let mut grant_refs = HashMap::new();
        let mut longest = 0;
        for (n, &i) in watched.iter().enumerate() {
            let v = &values[i];
            let id = u32::try_from(n).map_err(|_| "egress scanner: too many values".to_owned())?;
            let hosts = v
                .bound_hosts
                .iter()
                .map(|h| HostPattern::parse(h))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;
            longest = longest.max(v.value.len());
            grant_refs.insert(id, format!("value://{}", key.egress_fingerprint(&v.value)));
            map.insert(
                i as u64,
                Arc::new(WatchedValue {
                    id,
                    reference: v.r#ref.clone(),
                    hosts,
                }),
            );
        }
        Ok(Some(Self {
            core,
            values: map,
            grant_refs,
            hold: longest * ENCODED_GROWTH + 8,
            decisions: Arc::clone(decisions),
        }))
    }
}

impl Egress for Watched {
    fn scan(&self, bytes: &[u8]) -> Result<Vec<Arc<WatchedValue>>, String> {
        let mut scratch = rc::GuardScratch::new();
        let mut ids: Vec<rc::EntryId> = match self.core.guard().check(bytes, &mut scratch) {
            rc::Verdict::Clean => Vec::new(),
            rc::Verdict::Repaired { findings, .. } => findings.iter().map(|f| f.entry).collect(),
            rc::Verdict::Withhold(_) => {
                let (found, _) = scratch.withheld();
                if found.is_empty() {
                    scratch.wipe();
                    return Err("the scanner gave up without naming a value".into());
                }
                found.iter().map(|f| f.entry).collect()
            }
        };
        scratch.wipe();
        ids.sort_unstable_by_key(|id| id.0);
        ids.dedup();
        Ok(ids
            .into_iter()
            .filter_map(|id| self.values.get(&id.0).cloned())
            .collect())
    }

    fn hold(&self) -> usize {
        self.hold
    }

    fn decide<'a>(
        &'a self,
        r: &'a EgressRequest,
        extensions: &'a http::Extensions,
    ) -> Pin<Box<dyn Future<Output = InjectionDecision> + Send + 'a>> {
        let who = Identity::of_tool(extensions);
        Box::pin(async move {
            let d = &self.decisions;
            let mut req = Request {
                op: "egress".into(),
                ..Request::default()
            };
            req.secret.reference.clone_from(&r.value.reference);
            let info = d.restore().values().lookup(&r.value.reference);
            if let Some(info) = info {
                req.secret.name = info.name.to_string();
                req.secret.store = info.store.to_string();
                info.class.as_str().clone_into(&mut req.secret.class);
                if let Some(l) = info.labels.as_ref().filter(|l| !l.is_empty()) {
                    req.secret.labels.clone_from(l);
                }
            }
            req.dest.host.clone_from(&r.destination.host);
            req.dest.method.clone_from(&r.method);
            req.dest.path.clone_from(&r.path);
            who.apply(&mut req);
            if info.is_none_or(|i| i.labels.is_none()) {
                req.unknown = req.unknown.with(Field::SecretLabels);
            }
            let grant_ref = self.grant_refs.get(&r.value.id).map_or("", String::as_str);
            let v = d
                .decide_egress(&req, &who, &r.destination.to_string(), grant_ref)
                .await;
            if v.allowed {
                InjectionDecision::Allow
            } else {
                InjectionDecision::Deny(v.reason)
            }
        })
    }
}

/// Redirected connections of one snapshot: only a live session sends them, and one scrim cannot
/// read toward a public address is decided as `egress.raw`.
pub(crate) struct Redirect {
    sessions: Arc<Sessions>,
    decisions: Arc<Decisions>,
}

impl Redirect {
    pub(crate) fn new(sessions: Arc<Sessions>, decisions: &Arc<Decisions>) -> Self {
        Self {
            sessions,
            decisions: Arc::clone(decisions),
        }
    }
}

fn identity(client: &ClientInfo) -> Identity {
    let mut ext = http::Extensions::new();
    ext.insert(client.clone());
    Identity::of_tool(&ext)
}

impl Redirected for Redirect {
    fn proves(&self, client: &ClientInfo) -> bool {
        self.sessions.proven(&identity(client)).is_some()
    }

    fn decide_raw<'a>(
        &'a self,
        conn: &'a RawConnection,
        client: &'a ClientInfo,
    ) -> Pin<Box<dyn Future<Output = InjectionDecision> + Send + 'a>> {
        let who = identity(client);
        Box::pin(async move {
            let reference = conn.reference();
            let mut req = Request {
                op: "egress.raw".into(),
                ..Request::default()
            };
            req.secret.reference.clone_from(&reference);
            req.dest.host = conn.host();
            who.apply(&mut req);
            let target = reference.trim_start_matches("connection://").to_owned();
            let v = self
                .decisions
                .decide_egress(&req, &who, &target, &reference)
                .await;
            if v.allowed {
                InjectionDecision::Allow
            } else {
                InjectionDecision::Deny(v.reason)
            }
        })
    }
}
