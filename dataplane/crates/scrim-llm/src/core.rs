// SPDX-License-Identifier: AGPL-3.0-only

//! The production engine: the `scrim-redact` core behind this crate's engine traits (feature
//! `redact`).
//!
//! One [`scrim_redact::Snapshot`] provides the redactor, the guard and the resolver; the
//! adapters here only translate types. The redactor and the guard stay independent: the
//! [`Redactor`] adapter calls the core's redactor, the [`Guard`] adapter the core's guard, which
//! shares no matching code with it.
//!
//! ```ignore
//! let core = Arc::new(scrim_redact::Snapshot::build(entries, keyring, &config)?);
//! let refs = vec![(EntryId(0), SecretRef::new("bao://kv/agents/github#token"))];
//! let engine = CoreEngine::new(core, refs);
//! cell.store(engine.snapshot(version, policy, BinaryPolicy::Pass));
//! ```

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use scrim_redact as rc;

use crate::codec::PlanCache;

use crate::engine::{
    BinaryPolicy, Degraded, EngineError, Guard, GuardRefusal, GuardVerdict, PlaceholderMatch,
    Placeholders, RedactReport, Redactor, RemotePolicy, Resolved, RestorePolicy, ScopedRedaction,
    SecretRef, SecretValue, Snapshot, ValueClass,
};

struct Inner {
    snap: Arc<rc::Snapshot>,
    refs: HashMap<rc::EntryId, SecretRef>,
    /// The sessions each project value is restored for ([`Resolved::restore_sessions`]).
    restore_sessions: HashMap<rc::EntryId, Arc<[Arc<str>]>>,
    /// Plans of conversation elements seen under this snapshot.
    plan_cache: Option<PlanCache>,
    /// Verdicts on binary parts and thinking blocks under this snapshot.
    verdicts: crate::verdicts::Verdicts,
}

impl Inner {
    /// The reference an entry stands for. Every entry the data plane builds has one; the slug is
    /// a value-free fallback.
    fn reference(&self, meta: &rc::EntryMeta) -> SecretRef {
        self.refs
            .get(&meta.id)
            .cloned()
            .unwrap_or_else(|| SecretRef::new(meta.slug.as_str()))
    }

    fn reference_of(&self, id: rc::EntryId) -> SecretRef {
        match self.refs.get(&id) {
            Some(r) => r.clone(),
            None => self.snap.resolver().meta(id).map_or_else(
                || SecretRef::new("unknown"),
                |m| SecretRef::new(m.slug.as_str()),
            ),
        }
    }
}

fn class(c: rc::ValueClass) -> ValueClass {
    match c {
        rc::ValueClass::Credential => ValueClass::Credential,
        rc::ValueClass::Display => ValueClass::Display,
    }
}

/// A built `scrim-redact` snapshot plus the store reference of each entry, ready to hand out
/// the engine trait objects. Cheap to clone.
#[derive(Clone)]
pub struct CoreEngine {
    inner: Arc<Inner>,
}

impl fmt::Debug for CoreEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreEngine")
            .field("report", self.inner.snap.report())
            .finish_non_exhaustive()
    }
}

impl CoreEngine {
    /// Wraps `snap`. `refs` names the secret reference of each entry id, for audit events.
    pub fn new(
        snap: Arc<rc::Snapshot>,
        refs: impl IntoIterator<Item = (rc::EntryId, SecretRef)>,
    ) -> Self {
        Self::with_restore_sessions(snap, refs, std::iter::empty())
    }

    /// Wraps `snap` as [`CoreEngine::new`] does; `sessions` names, per entry id, the `scrim run`
    /// sessions a credential is restored for as a display value ([`Resolved::restore_sessions`]).
    /// An entry without sessions, or of class display, is unaffected.
    pub fn with_restore_sessions(
        snap: Arc<rc::Snapshot>,
        refs: impl IntoIterator<Item = (rc::EntryId, SecretRef)>,
        sessions: impl IntoIterator<Item = (rc::EntryId, Arc<[Arc<str>]>)>,
    ) -> Self {
        // The plan cache follows `redaction.redactor-cache`, a quarter of its size: it holds
        // whole messages, the redactor's segments are content blocks.
        let entries = snap.redactor().cache_entries();
        Self {
            inner: Arc::new(Inner {
                plan_cache: (entries > 0).then(|| PlanCache::new((entries / 4).max(1))),
                verdicts: crate::verdicts::Verdicts::default(),
                snap,
                refs: refs.into_iter().collect(),
                restore_sessions: sessions
                    .into_iter()
                    .filter(|(_, s)| !s.is_empty())
                    .collect(),
            }),
        }
    }

    /// The core snapshot.
    pub fn core(&self) -> &Arc<rc::Snapshot> {
        &self.inner.snap
    }

    /// This core's redactor and guard, for a [`crate::Admission`] that narrows a caller's
    /// redaction to a core built from fewer values.
    pub fn redaction(&self) -> ScopedRedaction {
        ScopedRedaction {
            redactor: Arc::new(CoreRedactor(self.inner.clone())),
            guard: Arc::new(CoreGuard(self.inner.clone())),
        }
    }

    /// The engine snapshot for the proxy: this core's redactor, guard and placeholders with
    /// `policy` deciding restores. Set [`Snapshot::routes`] to ship routes with it.
    pub fn snapshot(
        &self,
        version: u64,
        policy: Arc<dyn RestorePolicy>,
        binary: BinaryPolicy,
    ) -> Snapshot {
        Snapshot {
            version,
            redactor: Arc::new(CoreRedactor(self.inner.clone())),
            guard: Arc::new(CoreGuard(self.inner.clone())),
            placeholders: Arc::new(CorePlaceholders(self.inner.clone())),
            policy,
            binary,
            remote: RemotePolicy::default(),
            routes: None,
            gate: None,
            chain: crate::engine::ChainChoice::Route,
            credentials: None,
        }
    }
}

/// [`Redactor`] over the core's redactor.
struct CoreRedactor(Arc<Inner>);

impl Redactor for CoreRedactor {
    fn redact(&self, input: &[u8], out: &mut Vec<u8>) -> Result<RedactReport, EngineError> {
        self.redact_into(input, out, None)
    }

    fn redact_located(
        &self,
        input: &[u8],
        out: &mut Vec<u8>,
        on_hit: &mut dyn FnMut(usize, usize),
    ) -> Result<(RedactReport, bool), EngineError> {
        let mut told = 0usize;
        let r = self.redact_into(
            input,
            out,
            Some(&mut |s, e| {
                told += 1;
                on_hit(s, e);
            }),
        )?;
        // Every replacement must have said where it was, or the positions are not known.
        let known = told == r.replacements;
        Ok((r, known))
    }

    fn plan_cache(&self) -> Option<&PlanCache> {
        self.0.plan_cache.as_ref()
    }

    fn verdicts(&self) -> Option<&crate::verdicts::Verdicts> {
        Some(&self.0.verdicts)
    }

    fn find_long(&self, input: &[u8]) -> Result<RedactReport, EngineError> {
        let inner = &self.0;
        let redactor = inner.snap.redactor();
        let mut ids: Vec<rc::EntryId> = Vec::new();
        let mut detectors: Vec<String> = Vec::new();
        let mut found = 0usize;
        let mut out = Vec::with_capacity(input.len());
        let r = redactor.redact_with(input, &mut out, &mut |hit| match hit {
            rc::Hit::Known { meta, .. } => {
                if !redactor.is_short(meta.id) {
                    found += 1;
                    if !ids.contains(&meta.id) {
                        ids.push(meta.id);
                    }
                }
            }
            rc::Hit::Detected { rule, .. } => {
                found += 1;
                if !detectors.iter().any(|d| d == rule) {
                    detectors.push(rule.to_owned());
                }
            }
        });
        zeroize::Zeroize::zeroize(&mut out);
        r.map_err(|e| EngineError::new(e.to_string()))?;
        Ok(RedactReport {
            replacements: found,
            refs: ids.into_iter().map(|id| inner.reference_of(id)).collect(),
            detectors,
        })
    }
}

thread_local! {
    /// Guard buffers, reused per worker thread and wiped after every check.
    static SCRATCH: RefCell<rc::GuardScratch> = RefCell::new(rc::GuardScratch::new());
}

/// [`Guard`] over the core's guard.
struct CoreGuard(Arc<Inner>);

impl Guard for CoreGuard {
    fn check(&self, outgoing: &[u8]) -> Result<GuardVerdict, EngineError> {
        let inner = &self.0;
        let run = |scratch: &mut rc::GuardScratch| {
            let limit = inner.snap.guard().max_repairs();
            let verdict = match inner.snap.guard().check(outgoing, scratch) {
                rc::Verdict::Clean => GuardVerdict::Clean,
                rc::Verdict::Repaired { bytes, findings } => {
                    let bytes = bytes.to_vec();
                    let refs = refs_of(inner, findings);
                    let (repairs, _) = scratch.repairs();
                    if repairs > limit {
                        GuardVerdict::Degraded(Degraded {
                            bytes,
                            refs,
                            repairs,
                            limit,
                            leftover: Vec::new(),
                        })
                    } else {
                        GuardVerdict::Repaired { bytes, refs }
                    }
                }
                rc::Verdict::Withhold(rc::WithholdReason::RepairIncomplete) => {
                    // A value survived every repair round: hand the repaired body and where the
                    // value is to the caller, which withholds the enclosing field or refuses.
                    let (repairs, _) = scratch.repairs();
                    let refs = refs_of(inner, scratch.withheld().0);
                    let (bytes, ranges) = scratch.incomplete();
                    GuardVerdict::Degraded(Degraded {
                        bytes: bytes.to_vec(),
                        refs,
                        repairs,
                        limit,
                        leftover: ranges
                            .iter()
                            .map(|&(a, e, id)| (a, e, inner.reference_of(id)))
                            .collect(),
                    })
                }
                rc::Verdict::Withhold(rc::WithholdReason::TooManyInterventions) => {
                    let (findings, needed) = scratch.withheld();
                    GuardVerdict::Refused {
                        refs: refs_of(inner, findings),
                        why: GuardRefusal::TooManyRepairs { needed, limit },
                    }
                }
            };
            scratch.wipe();
            verdict
        };
        SCRATCH.with(|cell| match cell.try_borrow_mut() {
            Ok(mut scratch) => Ok(run(&mut scratch)),
            // Re-entered on the same thread (never expected): use fresh buffers.
            Err(_) => Ok(run(&mut rc::GuardScratch::new())),
        })
    }

    fn is_clean(&self, outgoing: &[u8]) -> Result<bool, EngineError> {
        let guard = self.0.snap.guard();
        let run = |scratch: &mut rc::GuardScratch| {
            let clean = guard.is_clean(outgoing, scratch);
            scratch.wipe();
            clean
        };
        SCRATCH.with(|cell| match cell.try_borrow_mut() {
            Ok(mut scratch) => Ok(run(&mut scratch)),
            Err(_) => Ok(run(&mut rc::GuardScratch::new())),
        })
    }

    fn find_long(&self, bytes: &[u8]) -> Result<Vec<SecretRef>, EngineError> {
        Ok(self.long_refs(bytes))
    }
}

impl CoreRedactor {
    /// [`Redactor::redact`], listing the input span of every replacement in `hits` when given.
    fn redact_into(
        &self,
        input: &[u8],
        out: &mut Vec<u8>,
        mut hits: Option<&mut dyn FnMut(usize, usize)>,
    ) -> Result<RedactReport, EngineError> {
        let inner = &self.0;
        let mut ids: Vec<rc::EntryId> = Vec::new();
        let mut detectors: Vec<String> = Vec::new();
        let stats = inner
            .snap
            .redactor()
            .redact_turn_with(input, out, &mut |hit| match hit {
                rc::Hit::Known {
                    meta, start, end, ..
                } => {
                    if let Some(h) = hits.as_mut() {
                        h(start, end);
                    }
                    if !ids.contains(&meta.id) {
                        ids.push(meta.id);
                    }
                }
                rc::Hit::Detected { rule, start, end } => {
                    if let Some(h) = hits.as_mut() {
                        h(start, end);
                    }
                    if !detectors.iter().any(|d| d == rule) {
                        detectors.push(rule.to_owned());
                    }
                }
            })
            .map_err(|e| EngineError::new(e.to_string()))?;
        Ok(RedactReport {
            replacements: usize::try_from(stats.total()).unwrap_or(usize::MAX),
            refs: ids.into_iter().map(|id| inner.reference_of(id)).collect(),
            detectors,
        })
    }
}

impl CoreGuard {
    /// [`Guard::find_long`]: the long values among the guard's findings.
    fn long_refs(&self, bytes: &[u8]) -> Vec<SecretRef> {
        let inner = &self.0;
        let redactor = inner.snap.redactor();
        let run = |scratch: &mut rc::GuardScratch| {
            let refs = match inner.snap.guard().check(bytes, scratch) {
                rc::Verdict::Clean => Vec::new(),
                rc::Verdict::Repaired { findings, .. } => {
                    let long: Vec<rc::GuardFinding> = findings
                        .iter()
                        .copied()
                        .filter(|f| !redactor.is_short(f.entry))
                        .collect();
                    refs_of(inner, &long)
                }
                // Not repaired: every value it names counts.
                rc::Verdict::Withhold(_) => refs_of(inner, scratch.withheld().0),
            };
            scratch.wipe();
            refs
        };
        SCRATCH.with(|cell| match cell.try_borrow_mut() {
            Ok(mut scratch) => run(&mut scratch),
            Err(_) => run(&mut rc::GuardScratch::new()),
        })
    }
}

fn refs_of(inner: &Inner, findings: &[rc::GuardFinding]) -> Vec<SecretRef> {
    let mut out: Vec<SecretRef> = Vec::new();
    for f in findings {
        let r = inner.reference_of(f.entry);
        if !out.contains(&r) {
            out.push(r);
        }
    }
    out
}

/// [`Placeholders`] over the core's placeholder syntax and resolver.
struct CorePlaceholders(Arc<Inner>);

impl Placeholders for CorePlaceholders {
    fn max_len(&self) -> usize {
        // Either form: the percent form (`%E2%9F%A6...%E2%9F%A7`) is the longer one.
        rc::MAX_PERCENT_PLACEHOLDER_LEN
    }

    fn find(&self, text: &str) -> Option<PlaceholderMatch> {
        rc::next_placeholder(text.as_bytes()).map(|at| match at {
            rc::PlaceholderAt::Complete { start, end } => PlaceholderMatch::Complete { start, end },
            rc::PlaceholderAt::Partial { start } => PlaceholderMatch::Partial { start },
        })
    }

    fn resolve(&self, placeholder: &str) -> Option<Resolved> {
        let inner = &self.0;
        let r = inner.snap.resolver().resolve(placeholder.as_bytes())?;
        // A percent-form placeholder sat in percent-encoded text; its value lands there encoded.
        let value = if placeholder.starts_with('%') {
            percent_encode(r.expose())
        } else {
            r.expose().to_vec()
        };
        Some(Resolved {
            reference: inner.reference(r.meta),
            class: class(r.meta.class),
            value: Arc::new(SecretValue::new(value)),
            restore_sessions: inner.restore_sessions.get(&r.meta.id).cloned(),
        })
    }
}

/// Percent-encodes every byte but RFC 3986 unreserved characters.
fn percent_encode(v: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(v.len() * 3);
    for &b in v {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else {
            out.extend_from_slice(&[b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::KeepAll;

    const VALUE: &str = "core-adapter-value-0123456789";

    fn engine() -> CoreEngine {
        let keyring = Arc::new(rc::Keyring::new(
            rc::PlaceholderKey::new(1, &[5u8; 32]).unwrap(),
        ));
        let entries = vec![rc::Entry::new(
            3,
            rc::RefSlug::new("db").unwrap(),
            rc::ValueClass::Display,
            rc::SecretValue::from_slice(VALUE.as_bytes()),
        )];
        let snap = rc::Snapshot::build(entries, keyring, &rc::Config::default()).unwrap();
        CoreEngine::new(
            Arc::new(snap),
            [(rc::EntryId(3), SecretRef::new("bao://kv/db#password"))],
        )
    }

    /// An engine over `values` (entry ids 1, 2, ...), as the data plane builds one per snapshot.
    fn engine_with(values: &[&str]) -> CoreEngine {
        let keyring = Arc::new(rc::Keyring::new(
            rc::PlaceholderKey::new(1, &[5u8; 32]).unwrap(),
        ));
        let entries = values
            .iter()
            .zip(1u64..)
            .map(|(v, id)| {
                rc::Entry::new(
                    id,
                    rc::RefSlug::new(&format!("v{id}")).unwrap(),
                    rc::ValueClass::Credential,
                    rc::SecretValue::from_slice(v.as_bytes()),
                )
            })
            .collect();
        let snap = rc::Snapshot::build(entries, keyring, &rc::Config::default()).unwrap();
        CoreEngine::new(
            Arc::new(snap),
            (1u64..=values.len() as u64)
                .map(|id| (rc::EntryId(id), SecretRef::new(format!("bao://kv/v{id}#x")))),
        )
    }

    /// A conversation of about 200 KB whose message 17 holds `extra`.
    fn conversation(extra: &str) -> Vec<u8> {
        let messages: Vec<serde_json::Value> = (0..60)
            .map(|i| {
                let mut text = String::new();
                for j in 0..400 {
                    text.push('w');
                    text.push_str(&((i * 7 + j) % 97).to_string());
                    text.push(' ');
                }
                if i == 17 {
                    text.push_str(extra);
                }
                serde_json::json!({"role": if i % 2 == 0 { "user" } else { "assistant" },
                    "content": [{"type": "text", "text": text}]})
            })
            .collect();
        serde_json::to_vec(
            &serde_json::json!({"model": "m", "max_tokens": 10, "messages": messages}),
        )
        .unwrap()
    }

    /// The caches (codec plans, redactor segments, guard verdicts) never outlive the secret set
    /// that filled them: after a snapshot that adds a value, a body whose every byte the old
    /// engine had remembered is redacted in full again.
    #[test]
    fn a_new_secret_set_starts_with_empty_caches() {
        const LATER: &str = "value-added-by-the-next-snapshot-7Hq2";
        let body = conversation(LATER);
        let old = engine_with(&[VALUE]);
        let s = old.snapshot(1, Arc::new(KeepAll), BinaryPolicy::Pass);
        for _ in 0..2 {
            let o = crate::outgoing::prepare(&s, crate::Api::AnthropicMessages, &body).unwrap();
            assert_eq!(&o.body[..], &body[..]);
        }
        assert!(!old.inner.plan_cache.as_ref().unwrap().is_empty());
        assert!(old.inner.snap.redactor().caches());
        let new = engine_with(&[VALUE, LATER]);
        let s = new.snapshot(2, Arc::new(KeepAll), BinaryPolicy::Pass);
        let o = crate::outgoing::prepare(&s, crate::Api::AnthropicMessages, &body).unwrap();
        let text = String::from_utf8(o.body.to_vec()).unwrap();
        assert!(!text.contains(LATER));
        assert_eq!(o.report.replacements, 1);
    }

    #[test]
    fn redacts_appends_and_names_the_reference() {
        let s = engine().snapshot(1, Arc::new(KeepAll), BinaryPolicy::Pass);
        let mut out = b"prefix:".to_vec();
        let r = s
            .redactor
            .redact(format!("x {VALUE} y").as_bytes(), &mut out)
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("prefix:x \u{27e6}scrim:db:01"), "{text}");
        assert!(!text.contains(VALUE));
        assert_eq!(r.replacements, 1);
        assert_eq!(r.refs, vec![SecretRef::new("bao://kv/db#password")]);
    }

    #[test]
    fn guard_repairs_and_placeholders_resolve() {
        let s = engine().snapshot(1, Arc::new(KeepAll), BinaryPolicy::Pass);
        assert!(matches!(
            s.guard.check(b"nothing here").unwrap(),
            GuardVerdict::Clean
        ));
        let GuardVerdict::Repaired { bytes, refs } =
            s.guard.check(format!("leak {VALUE}").as_bytes()).unwrap()
        else {
            panic!("guard did not repair");
        };
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains(VALUE));
        assert_eq!(refs, vec![SecretRef::new("bao://kv/db#password")]);

        let start = text.find('\u{27e6}').unwrap();
        let ph = &text[start..];
        assert_eq!(
            s.placeholders.find(&text),
            Some(PlaceholderMatch::Complete {
                start,
                end: text.len()
            })
        );
        assert_eq!(
            s.placeholders.find(&text[..text.len() - 3]),
            Some(PlaceholderMatch::Partial { start })
        );
        let r = s.placeholders.resolve(ph).unwrap();
        assert_eq!(r.value.expose(), VALUE.as_bytes());
        assert_eq!(r.class, ValueClass::Display);
        assert!(!format!("{r:?}").contains(VALUE));
        assert!(!format!("{:?}", engine()).contains(VALUE));
        assert!(
            s.placeholders
                .resolve("\u{27e6}scrim:db:01ffffffffffffffff\u{27e7}")
                .is_none()
        );
    }

    #[test]
    fn header_placeholders_are_ascii_and_resolve() {
        let s = engine().snapshot(1, Arc::new(KeepAll), BinaryPolicy::Pass);
        let mut h = http::HeaderMap::new();
        h.insert(
            "x-debug-context",
            http::HeaderValue::from_str(&format!("db=\"{VALUE}\"; q=1")).unwrap(),
        );
        let head =
            crate::head::prepare(&s, &http::Method::POST, "/v1/messages", None, &mut h).unwrap();
        assert_eq!(head.report.replacements, 1);
        let v = h["x-debug-context"].as_bytes();
        // RFC 9110 field-value: visible ASCII, space and tab only.
        assert!(
            v.iter()
                .all(|&b| b == b' ' || b == b'\t' || b.is_ascii_graphic()),
            "{}",
            String::from_utf8_lossy(v)
        );
        let v = std::str::from_utf8(v).unwrap();
        assert!(!v.contains(VALUE));
        let start = v.find("%E2%9F%A6scrim:db:01").unwrap();
        let Some(PlaceholderMatch::Complete { start: from, end }) = s.placeholders.find(v) else {
            panic!("percent form not found in {v}");
        };
        assert_eq!(from, start);
        assert_eq!(&v[end..], "\"; q=1");
        let r = s.placeholders.resolve(&v[from..end]).unwrap();
        assert_eq!(r.value.expose(), VALUE.as_bytes());
        // The same bytes pass the guard again unchanged.
        assert!(matches!(
            s.guard.check(v.as_bytes()).unwrap(),
            GuardVerdict::Clean
        ));
    }
}
