// SPDX-License-Identifier: AGPL-3.0-only

//! Turns an agent's request body into the bytes that may leave: plan, redact, guard.
//!
//! The body is split at the codec's verbatim spans. Binary parts are scanned first under the
//! `scan` policy; a part holding a value gives way to a text block (a PDF's redacted text, or a
//! note). The model's thinking sent back is checked for long values; a block with one is dropped
//! from an older turn. The redactor then runs over every other segment on its raw bytes, with
//! the protocol tokens of the API ([`crate::scope`]: keys, roles, ids, numbers) hidden from it,
//! so they leave unchanged; verbatim spans are copied unchanged. The guard checks the complete
//! outgoing bytes with the same tokens and the verbatim spans (configuration, signed or opaque
//! data, scanned binary parts, thinking checked on its own) hidden. Any error refuses the
//! request.
//!
//! A guard repair past the guard's limit is sent and reported ([`Outgoing::degraded`]). A value
//! still present after every repair round is withheld with the JSON string that holds it: the
//! whole string becomes `[scrim: withheld <reference>]`, and the guard checks the result again.
//! Only a value outside any JSON string refuses the request.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::audit::RefusalReason;
use crate::binary;
use crate::codec::{self, Api};
use crate::engine::{BinaryPolicy, GuardRefusal, GuardVerdict, RedactReport, SecretRef, Snapshot};
use crate::error::Refusal;
use crate::remote;
use crate::verdicts::{self, Verdict};

/// A request body that passed redaction and the guard.
#[derive(Debug)]
pub struct Outgoing {
    /// Bytes to forward.
    pub body: Bytes,
    /// What the redactor did.
    pub report: RedactReport,
    /// References the guard repaired.
    pub guard_repaired: Vec<SecretRef>,
    /// Media types of binary parts forwarded unscanned under the `pass` policy.
    pub unscanned: Vec<String>,
    /// Time the redactor and the guard took, when measured ([`prepare_timed`]).
    pub stages: Stages,
    /// The guard repaired more places than its limit, or withheld values it could not repair
    /// in place: sent, and reported as a warning.
    pub degraded: Option<GuardWarning>,
}

/// What [`Outgoing::degraded`] reports. Counts only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardWarning {
    /// Places repaired that count against the limit (parts of the body no earlier request
    /// repaired).
    pub repairs: usize,
    /// The guard's limit (`redaction.guard.max-repairs`).
    pub limit: usize,
    /// JSON string values withheld whole because a value was still in them after repair.
    pub withheld: usize,
}

/// Time spent in each check over the body. Zero when not measured.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stages {
    /// The redactor over every non-verbatim segment.
    pub redaction: Duration,
    /// The guard over the complete outgoing bytes.
    pub guard: Duration,
}

/// Redacts and checks `body` for `api` with one snapshot.
pub fn prepare(snap: &Snapshot, api: Api, body: &[u8]) -> Result<Outgoing, Refusal> {
    prepare_timed(snap, api, body, false)
}

/// [`prepare`], also measuring the redactor and the guard into [`Outgoing::stages`] when
/// `timed` (two clock reads per stage; none otherwise).
pub fn prepare_timed(
    snap: &Snapshot,
    api: Api,
    body: &[u8],
    timed: bool,
) -> Result<Outgoing, Refusal> {
    let cache = snap.redactor.plan_cache();
    prepare_planned(snap, body, timed, |b| codec::plan_cached(api, b, cache))
}

/// [`prepare_timed`] with the codec plan made by `planner` (WebSocket messages, whose events are
/// planned per protocol in [`crate::websocket`]). It is called again when text documents inside
/// binary parts were redacted and the body re-encoded.
pub(crate) fn prepare_planned(
    snap: &Snapshot,
    body: &[u8],
    timed: bool,
    planner: impl Fn(&[u8]) -> Result<codec::Plan, codec::PlanError>,
) -> Result<Outgoing, Refusal> {
    match prepare_refs(snap, body, timed, remote::Context::NONE, planner)? {
        Prepared::Done(o) => Ok(o),
        // `Context::NONE` cannot fetch, so `remote::check` refuses before asking for it.
        Prepared::Fetch(_) => Err(Refusal::new(
            RefusalReason::RemoteAttachment,
            "attachments referenced by URL cannot be fetched here",
        )),
    }
}

/// What [`prepare_refs`] decided.
#[derive(Debug)]
pub(crate) enum Prepared {
    /// The body that may leave.
    Done(Outgoing),
    /// The request references attachments by URL and the remote policy is `inline`: fetch
    /// these, splice them into the body ([`remote::fetch::Fetcher::inline`]) and prepare the
    /// new body with [`remote::Context::fetched`] set.
    Fetch(Vec<(usize, remote::Reference)>),
}

/// [`prepare_planned`], with the remote attachment policy applied under `cx` first. Nothing is
/// redacted before the references are settled, so a request that needs fetching costs one plan.
pub(crate) fn prepare_refs(
    snap: &Snapshot,
    body: &[u8],
    timed: bool,
    cx: remote::Context<'_>,
    planner: impl Fn(&[u8]) -> Result<codec::Plan, codec::PlanError>,
) -> Result<Prepared, Refusal> {
    let clock = || timed.then(Instant::now);
    let since = |t: Option<Instant>| t.map_or(Duration::ZERO, |t| t.elapsed());
    let started = clock();
    let malformed = |e: codec::PlanError| Refusal::new(RefusalReason::MalformedBody, e.to_string());
    let mut plan = planner(body).map_err(malformed)?;
    let checked = remote::check(&snap.remote, &plan.remote, cx)?;
    if !checked.fetch.is_empty() {
        return Ok(Prepared::Fetch(checked.fetch));
    }
    let mut report = RedactReport::default();
    let mut text_repaired = Vec::new();
    let mut owned;
    let mut body = body;
    let unscanned = match snap.binary {
        _ if plan.binary.is_empty() => Vec::new(),
        BinaryPolicy::Block => {
            let mut types = plan.binary.clone();
            types.sort();
            types.dedup();
            return Err(Refusal::new(
                RefusalReason::UnscannableContent,
                format!("content types: {}", types.join(", ")),
            ));
        }
        BinaryPolicy::Scan => {
            let mut parts = scan_parts(snap, body, &plan, &binary::Limits::default())?;
            if !parts.edits.is_empty() {
                // Text documents were redacted and encoded again, or parts gave way to text
                // blocks: plan the new body.
                parts.edits.sort_unstable_by_key(|e| e.0);
                owned = crate::json::splice(body, &parts.edits);
                body = &owned;
                plan = planner(body).map_err(malformed)?;
            }
            report = parts.report;
            text_repaired = parts.guard_repaired;
            Vec::new()
        }
        BinaryPolicy::Pass => plan.binary.clone(),
    };
    let mut unscanned = unscanned;
    unscanned.extend(checked.unscanned);

    // The common case first, at the cost of plain redaction: no replacement in a protocol token
    // and nothing for the guard anywhere in the result, verbatim spans included (so no value in
    // thinking either). Anything else takes the full path below.
    if let Some((out, fast)) = redact_fast(snap, body, &plan)? {
        let redaction = since(started);
        let guard_started = clock();
        if fast_clean(snap, &out)? {
            if report.replacements == 0 && report.refs.is_empty() && report.detectors.is_empty() {
                report = fast;
            } else {
                report.merge(fast);
            }
            return Ok(Prepared::Done(Outgoing {
                body: Bytes::from(out),
                report,
                guard_repaired: text_repaired,
                unscanned,
                degraded: None,
                stages: Stages {
                    redaction,
                    guard: since(guard_started),
                },
            }));
        }
    }

    // Thinking sent back with a long value in it: dropped from older turns.
    let dropped = check_thinking(snap, body, &plan)?;
    if !dropped.edits.is_empty() {
        owned = crate::json::splice(body, &dropped.edits);
        body = &owned;
        plan = planner(body).map_err(malformed)?;
    }

    let (out, masks) = redact_body(snap, body, &plan, &mut report)?;
    let redaction = since(started);

    let guard_started = clock();
    let verdict = guard_masked(snap, &out, &masks)?;
    let guard = since(guard_started);
    let mut degraded = None;
    let (out, mut guard_repaired) = match verdict {
        GuardVerdict::Clean => (out, Vec::new()),
        GuardVerdict::Repaired { bytes, refs } => (bytes, refs),
        GuardVerdict::Refused { refs, why } => {
            return Err(Refusal::guard_refused(refs, why));
        }
        GuardVerdict::Degraded(d) => {
            let (bytes, refs, warning) = settle_degraded(snap, d)?;
            degraded = Some(warning);
            (bytes, refs)
        }
    };
    for r in text_repaired.into_iter().chain(dropped.refs) {
        if !guard_repaired.contains(&r) {
            guard_repaired.push(r);
        }
    }
    Ok(Prepared::Done(Outgoing {
        body: Bytes::from(out),
        report,
        guard_repaired,
        unscanned,
        stages: Stages { redaction, guard },
        degraded,
    }))
}

/// Settles a degraded guard verdict over the outgoing body: with nothing left over the repaired
/// bytes are sent; otherwise every JSON string holding a leftover value is withheld whole and
/// the result goes through the guard again, which must find it clean or repair it fully.
fn settle_degraded(
    snap: &Snapshot,
    d: crate::engine::Degraded,
) -> Result<(Vec<u8>, Vec<SecretRef>, GuardWarning), Refusal> {
    let mut refs = d.refs;
    let warning = GuardWarning {
        repairs: d.repairs,
        limit: d.limit,
        withheld: d.leftover.len(),
    };
    if d.leftover.is_empty() {
        return Ok((d.bytes, refs, warning));
    }
    let w = withhold_strings(&d.bytes, &d.leftover)?;
    let bytes = match snap
        .guard
        .check(&w)
        .map_err(|e| Refusal::new(RefusalReason::GuardFailed, e.message().to_string()))?
        .strict()
    {
        GuardVerdict::Clean => w,
        GuardVerdict::Repaired { bytes, refs: more } => {
            for r in more {
                if !refs.contains(&r) {
                    refs.push(r);
                }
            }
            bytes
        }
        GuardVerdict::Refused { refs, why } => {
            return Err(Refusal::guard_refused(refs, why));
        }
        // `strict` leaves no degraded verdict.
        GuardVerdict::Degraded(d) => {
            return Err(Refusal::guard_refused(d.refs, GuardRefusal::StillPresent));
        }
    };
    Ok((bytes, refs, warning))
}

/// Replaces every JSON string of `body` that holds one of the `ranges` with
/// `"[scrim: withheld <reference>]"` (each reference once, in order). Refuses, naming the
/// references, when a range is not inside one JSON string (a key's quote, a number, bytes outside
/// a JSON document): there is nothing that can be replaced there.
pub(crate) fn withhold_strings(
    body: &[u8],
    ranges: &[(usize, usize, SecretRef)],
) -> Result<Vec<u8>, Refusal> {
    let refuse = || {
        let mut refs: Vec<SecretRef> = Vec::new();
        for (.., r) in ranges {
            if !refs.contains(r) {
                refs.push(r.clone());
            }
        }
        Refusal::guard_refused(refs, GuardRefusal::StillPresent)
    };
    let strings = json_strings(body).ok_or_else(refuse)?;
    // (string start, string end, references) for each string to withhold, ascending.
    let mut hold: Vec<(usize, usize, Vec<&SecretRef>)> = Vec::new();
    for (a, e, r) in ranges {
        // The last string starting before `a` is the only one that can hold the range.
        let k = strings.partition_point(|&(s, _)| s < *a);
        let Some(&(s, end)) = k.checked_sub(1).and_then(|k| strings.get(k)) else {
            return Err(refuse());
        };
        // Inside the quotes: the content is `s + 1 .. end - 1`.
        if *a <= s || *e >= end {
            return Err(refuse());
        }
        match hold.last_mut() {
            Some(h) if h.0 == s => {
                if !h.2.contains(&r) {
                    h.2.push(r);
                }
            }
            _ => hold.push((s, end, vec![r])),
        }
    }
    let mut out = Vec::with_capacity(body.len());
    let mut pos = 0;
    for (s, end, refs) in hold {
        out.extend_from_slice(&body[pos..s]);
        let names: Vec<&str> = refs.iter().map(|r| r.as_str()).collect();
        let marker = format!("[scrim: withheld {}]", names.join(", "));
        out.extend_from_slice(
            serde_json::to_string(&marker)
                .map_err(|_| refuse())?
                .as_bytes(),
        );
        pos = end;
    }
    out.extend_from_slice(&body[pos..]);
    Ok(out)
}

/// The JSON strings of `body` as (opening quote, one past the closing quote), ascending; `None`
/// when `body` is not a JSON object or array (so its strings cannot be told apart) or a string
/// does not close.
fn json_strings(body: &[u8]) -> Option<Vec<(usize, usize)>> {
    let first = body.iter().position(|b| !b.is_ascii_whitespace())?;
    if !matches!(body[first], b'{' | b'[') {
        return None;
    }
    let mut out = Vec::new();
    let mut i = first;
    while let Some(k) = memchr::memchr(b'"', &body[i..]) {
        let s = i + k;
        let mut j = s + 1;
        loop {
            let k = memchr::memchr2(b'"', b'\\', &body[j..])?;
            j += k;
            if body[j] == b'\\' {
                j += 2;
                if j > body.len() {
                    return None;
                }
            } else {
                break;
            }
        }
        out.push((s, j + 1));
        i = j + 1;
    }
    Some(out)
}

/// A byte range `start..end`.
type Span = (usize, usize);

/// Whether the guard finds the result of [`redact_fast`] clean. Not `check`: when it is not,
/// the body is redacted and checked with its protocol tokens hidden, and only that check may
/// count and remember repairs.
fn fast_clean(snap: &Snapshot, out: &[u8]) -> Result<bool, Refusal> {
    snap.guard
        .is_clean(out)
        .map_err(|e| Refusal::new(RefusalReason::GuardFailed, e.message().to_string()))
}

/// Redacts `body` under `plan` as one pass per segment between verbatim spans, without hiding
/// protocol tokens, when every replacement is certainly in content ([`in_content`]). `None` when
/// one may be in a protocol token, or the redactor cannot say where its replacements were:
/// then the body is redacted with the tokens hidden ([`redact_body`]).
fn redact_fast(
    snap: &Snapshot,
    body: &[u8],
    plan: &codec::Plan,
) -> Result<Option<(Vec<u8>, RedactReport)>, Refusal> {
    let mut out = Vec::with_capacity(body.len() + body.len() / 16 + 64);
    let mut report = RedactReport::default();
    let mut pos = 0;
    for &(s, e) in plan.verbatim.iter().chain([&(body.len(), body.len())]) {
        if pos < s {
            let mut content = true;
            let (r, known) = snap
                .redactor
                .redact_located(&body[pos..s], &mut out, &mut |a, b| {
                    content = content && in_content(body, plan, pos + a, pos + b);
                })
                .map_err(|e| {
                    Refusal::new(RefusalReason::RedactorFailed, e.message().to_string())
                })?;
            if r.replacements > 0 && !(known && content) {
                return Ok(None);
            }
            report.merge(r);
        }
        out.extend_from_slice(&body[s..e]);
        pos = e;
    }
    Ok(Some((out, report)))
}

/// How far before a replacement [`in_content`] looks for the string that holds it. Protocol
/// tokens are shorter: a replacement this far into a string is in content.
const TOKEN_WINDOW: usize = 256;

/// Whether `body[s..e]`, a replacement, is certainly in content: inside one JSON string that is
/// not a protocol token of `plan.scope`, found from the bytes around it. It is when the string
/// started more than [`TOKEN_WINDOW`] bytes before it, or when the string is the value of a
/// key that is not an identifier key. Anything else (a key, a number, an array element, a
/// string in a tool schema, a key with escapes) is not certain, and the caller hides the
/// tokens. A wrong `true` would only mean a protocol token redacted as before; a wrong `false`
/// costs time.
fn in_content(body: &[u8], plan: &codec::Plan, s: usize, e: usize) -> bool {
    let Some(rules) = plan.scope else {
        return true;
    };
    if plan.schemas.iter().any(|&(a, z)| a < e && s < z) {
        return false;
    }
    let unescaped = |i: usize| {
        let mut n = 0;
        while i > n && body[i - n - 1] == b'\\' {
            n += 1;
        }
        n % 2 == 0
    };
    // One string holds the whole replacement.
    if (s..e).any(|i| body[i] == b'"' && unescaped(i)) {
        return false;
    }
    let from = s.saturating_sub(TOKEN_WINDOW);
    let mut q = None;
    let mut i = s;
    while let Some(k) = memchr::memrchr(b'"', &body[from..i]) {
        let at = from + k;
        if unescaped(at) {
            q = Some(at);
            break;
        }
        i = at;
    }
    let Some(q) = q else {
        // No quote this far back: a long string.
        return s >= TOKEN_WINDOW;
    };
    let before = |mut i: usize| {
        while i > 0 && body[i - 1].is_ascii_whitespace() {
            i -= 1;
        }
        i.checked_sub(1)
    };
    // `"key": "...` with the replacement in the value.
    let Some(colon) = before(q).filter(|&c| body[c] == b':') else {
        return false;
    };
    let Some(kend) = before(colon).filter(|&k| body[k] == b'"' && unescaped(k)) else {
        return false;
    };
    let lo = kend.saturating_sub(64);
    let Some(kstart) = memchr::memrchr(b'"', &body[lo..kend]).map(|k| lo + k) else {
        return false;
    };
    let key = &body[kstart + 1..kend];
    if !unescaped(kstart) || key.contains(&b'\\') {
        return false;
    }
    !rules.ids.iter().any(|id| id.as_bytes() == key)
}

/// Redacts `body` under `plan`: every segment between verbatim spans through the redactor, with
/// the protocol tokens of the API ([`crate::scope`]) hidden from it, and the verbatim spans
/// copied. Returns the bytes and the spans of them the guard does not read: the protocol tokens
/// and the verbatim spans.
fn redact_body(
    snap: &Snapshot,
    body: &[u8],
    plan: &codec::Plan,
    report: &mut RedactReport,
) -> Result<(Vec<u8>, Vec<Span>), Refusal> {
    // A body that holds a NUL byte (no valid JSON does) gets no exemptions: the masks are NUL
    // runs.
    let mut exempt = Vec::new();
    if let Some(rules) = plan.scope
        && memchr::memchr(0, body).is_none()
        && !crate::scope::exempt(body, rules, &mut exempt)
    {
        exempt.clear();
    }
    let mut out = Vec::with_capacity(body.len() + body.len() / 16 + 64);
    let mut masks: Vec<(usize, usize)> = Vec::new();
    let mut pos = 0;
    let mut ex = 0;
    for &(s, e) in plan.verbatim.iter().chain([&(body.len(), body.len())]) {
        redact_segment(
            snap,
            body,
            (pos, s),
            &exempt,
            &mut ex,
            &mut out,
            report,
            &mut masks,
        )?;
        let at = out.len();
        out.extend_from_slice(&body[s..e]);
        masks.push((at, out.len()));
        pos = e;
    }
    Ok((out, masks))
}

/// Redacts `body[span]`, a segment between verbatim spans, into `out`. The exempt tokens in it
/// (`exempt`, from index `*next` on) are hidden from the redactor as NUL runs of their length
/// and copied back unchanged after it, their places in `out` added to `masks`. No value holds a
/// NUL byte, so no replacement reaches into one; should the runs not come back as they went in,
/// the segment is redacted whole instead, as without exemptions.
#[allow(clippy::too_many_arguments)]
fn redact_segment(
    snap: &Snapshot,
    body: &[u8],
    (a, b): (usize, usize),
    exempt: &[(usize, usize)],
    next: &mut usize,
    out: &mut Vec<u8>,
    report: &mut RedactReport,
    masks: &mut Vec<(usize, usize)>,
) -> Result<(), Refusal> {
    let failed = |e: crate::engine::EngineError| {
        Refusal::new(RefusalReason::RedactorFailed, e.message().to_string())
    };
    // Exempt tokens wholly inside this segment; any reaching into a verbatim span is part of
    // that span (masked from the guard with it).
    while exempt.get(*next).is_some_and(|x| x.0 < a) {
        *next += 1;
    }
    let first = *next;
    while exempt.get(*next).is_some_and(|x| x.1 <= b) {
        *next += 1;
    }
    let mine = &exempt[first..*next];
    if a >= b {
        return Ok(());
    }
    let seg = &body[a..b];
    if mine.is_empty() {
        let r = snap.redactor.redact(seg, out).map_err(failed)?;
        report.merge(r);
        return Ok(());
    }
    let mut hidden = seg.to_vec();
    for &(s, e) in mine {
        hidden[s - a..e - a].fill(0);
    }
    let mut redacted = Vec::with_capacity(seg.len() + seg.len() / 16 + 64);
    let r = snap.redactor.redact(&hidden, &mut redacted);
    zeroize::Zeroize::zeroize(&mut hidden);
    let r = r.map_err(failed)?;
    let (base, nmasks) = (out.len(), masks.len());
    if unmask(
        &redacted,
        |i| &body[mine[i].0..mine[i].1],
        mine.len(),
        out,
        masks,
    ) {
        report.merge(r);
    } else {
        tracing::debug!("exempt tokens did not survive redaction; segment redacted whole");
        out.truncate(base);
        masks.truncate(nmasks);
        let r = snap.redactor.redact(seg, out).map_err(failed)?;
        report.merge(r);
    }
    zeroize::Zeroize::zeroize(&mut redacted);
    Ok(())
}

/// Copies `masked` into `out`, putting back `n` NUL runs, in order, as `original(i)`; their
/// places in `out` go to `masks`. `false` when the runs in `masked` are not exactly `n` runs of
/// the original lengths.
fn unmask<'o>(
    masked: &[u8],
    original: impl Fn(usize) -> &'o [u8],
    n: usize,
    out: &mut Vec<u8>,
    masks: &mut Vec<(usize, usize)>,
) -> bool {
    let mut at = 0;
    for i in 0..n {
        let orig = original(i);
        let Some(off) = memchr::memchr(0, &masked[at..]) else {
            return false;
        };
        let run = at + off;
        let end = run + orig.len();
        if end > masked.len()
            || masked[run..end].iter().any(|&c| c != 0)
            || masked.get(end) == Some(&0)
        {
            return false;
        }
        out.extend_from_slice(&masked[at..run]);
        let m = out.len();
        out.extend_from_slice(orig);
        masks.push((m, out.len()));
        at = end;
    }
    if memchr::memchr(0, &masked[at..]).is_some() {
        return false;
    }
    out.extend_from_slice(&masked[at..]);
    true
}

/// Runs the guard over `out` with `masks` (exempt tokens, verbatim spans) read as NUL: they are
/// protocol, opaque, signed or scanned on their own. A repair is mapped back by putting the
/// masked bytes back; should that not line up, the guard checks `out` whole instead, as without
/// masks.
fn guard_masked(
    snap: &Snapshot,
    out: &[u8],
    masks: &[(usize, usize)],
) -> Result<GuardVerdict, Refusal> {
    let failed = |e: crate::engine::EngineError| {
        Refusal::new(RefusalReason::GuardFailed, e.message().to_string())
    };
    if masks.is_empty() || memchr::memchr(0, out).is_some() {
        return snap.guard.check(out).map_err(failed);
    }
    // Neighbouring masks are one NUL run.
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(masks.len());
    for &(s, e) in masks {
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ if e > s => merged.push((s, e)),
            _ => {}
        }
    }
    let mut hidden = out.to_vec();
    for &(s, e) in &merged {
        hidden[s..e].fill(0);
    }
    let verdict = snap.guard.check(&hidden);
    zeroize::Zeroize::zeroize(&mut hidden);
    match verdict.map_err(failed)? {
        GuardVerdict::Repaired { bytes, refs } => {
            let mut back = Vec::with_capacity(bytes.len());
            let mut spare = Vec::new();
            if unmask(
                &bytes,
                |i| &out[merged[i].0..merged[i].1],
                merged.len(),
                &mut back,
                &mut spare,
            ) {
                Ok(GuardVerdict::Repaired { bytes: back, refs })
            } else {
                tracing::debug!("guard repair reached into masked bytes; checked whole");
                snap.guard.check(out).map_err(failed)
            }
        }
        // The masks are runs of their own length, so the leftover ranges stay where they are.
        GuardVerdict::Degraded(d) => {
            let mut back = Vec::with_capacity(d.bytes.len());
            let mut spare = Vec::new();
            if unmask(
                &d.bytes,
                |i| &out[merged[i].0..merged[i].1],
                merged.len(),
                &mut back,
                &mut spare,
            ) {
                Ok(GuardVerdict::Degraded(crate::engine::Degraded {
                    bytes: back,
                    ..d
                }))
            } else {
                tracing::debug!("guard repair reached into masked bytes; checked whole");
                snap.guard.check(out).map_err(failed)
            }
        }
        v => Ok(v),
    }
}

/// Thinking blocks dropped from a body: the edits and the references found in them.
#[derive(Default)]
struct Dropped {
    edits: Vec<(usize, usize, Vec<u8>)>,
    refs: Vec<SecretRef>,
}

/// Checks the model's reasoning text the request sends back ([`codec::Plan::thinking`]) for long
/// values. It is signed or opaque to the provider, so it is never edited: a block with a long
/// value is dropped from an older assistant turn (the provider ignores the thinking of earlier
/// turns), and refuses the request when it is in the current turn (the assistant messages since
/// the user last wrote something other than tool results), whose thinking the provider needs
/// back byte for byte; once the user writes again, that turn is an older one. Short values are
/// not looked for: they are matched as words of text the provider wrote itself. Verdicts are kept
/// per snapshot ([`crate::verdicts`]).
fn check_thinking(snap: &Snapshot, body: &[u8], plan: &codec::Plan) -> Result<Dropped, Refusal> {
    let mut hits: Vec<((usize, usize), Vec<SecretRef>)> = Vec::new();
    let cache = snap.redactor.verdicts();
    for &(s, e) in &plan.thinking {
        let text = &body[s..e];
        let key = verdicts::key(text);
        if matches!(
            cache.and_then(|c| c.get(verdicts::Kind::Thinking, &key)),
            Some(Verdict::Clean)
        ) {
            continue;
        }
        let found = snap
            .guard
            .find_long(text)
            .map_err(|e| Refusal::new(RefusalReason::GuardFailed, e.message().to_string()))?;
        if let Some(c) = cache {
            let v = if found.is_empty() {
                Verdict::Clean
            } else {
                Verdict::Found
            };
            c.put(verdicts::Kind::Thinking, key, v);
        }
        if !found.is_empty() {
            hits.push(((s, e), found));
        }
    }
    if hits.is_empty() {
        return Ok(Dropped::default());
    }
    let doc = crate::json::Doc::parse(body)
        .map_err(|e| Refusal::new(RefusalReason::MalformedBody, e.to_string()))?;
    let turns = Turns::read(doc.root())
        .ok_or_else(|| Refusal::new(RefusalReason::MalformedBody, "thinking outside a message"))?;
    let mut dropped = Dropped::default();
    // Per content array: (span, children kept, whether any was dropped).
    // Per content array that loses a block: the blocks it keeps.
    let mut arrays: std::collections::BTreeMap<(usize, usize), Vec<(usize, usize)>> =
        std::collections::BTreeMap::new();
    for ((s, e), refs) in hits {
        let Some((msg, content)) = turns.find(s, e) else {
            return Err(Refusal::new(
                RefusalReason::MalformedBody,
                "thinking outside a message",
            ));
        };
        if msg.current {
            return Err(Refusal {
                reason: RefusalReason::GuardRefused,
                detail: "a protected value is in the model's thinking in the current assistant \
                         turn, which scrim cannot edit (it is signed); send a new message to go on \
                         without it: the thinking of older turns is dropped"
                    .to_owned(),
                refs,
                guard: None,
            });
        }
        for r in refs {
            if !dropped.refs.contains(&r) {
                dropped.refs.push(r);
            }
        }
        arrays
            .entry(content.span)
            .or_insert_with(|| content.children.clone())
            .retain(|&(cs, ce)| !(cs <= s && e <= ce));
    }
    for (span, kept) in arrays {
        let mut text = vec![b'['];
        if kept.is_empty() {
            // A message needs content: a note where the thinking was.
            text.extend_from_slice(&turns.note.render(THINKING_NOTE));
        }
        for (i, &(cs, ce)) in kept.iter().enumerate() {
            if i > 0 {
                text.push(b',');
            }
            text.extend_from_slice(&body[cs..ce]);
        }
        text.push(b']');
        dropped.edits.push((span.0, span.1, text));
    }
    dropped.edits.sort_unstable_by_key(|e| e.0);
    Ok(dropped)
}

/// Stands for the thinking scrim dropped when nothing else was left in the message.
const THINKING_NOTE: &str = "[scrim dropped this turn's thinking: it held a protected value]";

/// The messages of a body as far as [`check_thinking`] needs them.
struct Turns {
    messages: Vec<Turn>,
    /// The shape of a text block in a message.
    note: codec::TextBlock,
}

struct Turn {
    /// Whether this is an assistant message of the current turn.
    current: bool,
    content: Content,
}

struct Content {
    span: (usize, usize),
    children: Vec<(usize, usize)>,
}

impl Turns {
    /// Anthropic `messages[].content[]` (role `assistant`) or Gemini `contents[].parts[]` (role
    /// `model`); a user message holding anything but tool results ends the turn before it.
    fn read(root: crate::json::Value<'_, '_>) -> Option<Self> {
        use crate::json::Kind;
        let (list, content_key, assistant, note, tool_result): (
            _,
            &str,
            &str,
            codec::TextBlock,
            fn(&crate::json::Value<'_, '_>) -> bool,
        ) = if let Ok(Some(m)) = root.get("messages") {
            (m, "content", "assistant", codec::TextBlock::Typed, |b| {
                b.get_str("type").ok().flatten().as_deref() == Some("tool_result")
            })
        } else if let Ok(Some(c)) = root.get("contents") {
            (c, "parts", "model", codec::TextBlock::Plain, |p| {
                matches!(p.get("functionResponse"), Ok(Some(_)))
                    || matches!(p.get("function_response"), Ok(Some(_)))
            })
        } else {
            return None;
        };
        if list.kind() != Kind::Array {
            return None;
        }
        let mut messages = Vec::new();
        let mut last_user = None;
        for (i, m) in list.children().enumerate() {
            let role = m.get_str("role").ok().flatten();
            let content = m.get(content_key).ok().flatten();
            let is_assistant = role.as_deref() == Some(assistant);
            if !is_assistant {
                let only_results = content.is_some_and(|c| {
                    c.kind() == Kind::Array && c.children().all(|b| tool_result(&b))
                });
                if !only_results {
                    last_user = Some(i);
                }
            }
            let content = match content {
                Some(c) if c.kind() == Kind::Array => Content {
                    span: c.span(),
                    children: c.children().map(|b| b.span()).collect(),
                },
                _ => Content {
                    span: m.span(),
                    children: Vec::new(),
                },
            };
            messages.push((is_assistant, content));
        }
        Some(Self {
            messages: messages
                .into_iter()
                .enumerate()
                .map(|(i, (is_assistant, content))| Turn {
                    current: is_assistant && last_user.is_none_or(|u| i > u),
                    content,
                })
                .collect(),
            note,
        })
    }

    /// The message and content array holding the span `s..e` in one of its blocks.
    fn find(&self, s: usize, e: usize) -> Option<(&Turn, &Content)> {
        self.messages.iter().find_map(|t| {
            let c = &t.content;
            (c.span.0 <= s && e <= c.span.1 && c.children.iter().any(|&(a, b)| a <= s && e <= b))
                .then_some((t, c))
        })
    }
}

/// The `scan` binary policy: decodes every binary part of `plan` and checks each view of it (the
/// decoded bytes, the text extracted from its metadata or document streams) with the redactor
/// and the guard. A part cannot be redacted in place without
/// corrupting it, so a part with a match gives way to a text block where the API has one: a PDF
/// to its extracted text, redacted; anything else to a note that scrim held it back and why (no
/// value in it). So does a part scrim cannot decode within `limits`. The text a part carries
/// (document text, metadata strings: [`binary::is_text_view`]) is checked like any text, short
/// values as whole words included; its bytes and other views only for long values and detector
/// matches, as a short value turns up in binary data by chance. A part with no block a text block may replace
/// refuses the request as before (`secret_in_binary`, `unscannable_content`). Nothing is forwarded
/// unscanned under this policy. Verdicts are kept per snapshot by the hash of the part.
fn scan_parts(
    snap: &Snapshot,
    body: &[u8],
    plan: &codec::Plan,
    limits: &binary::Limits,
) -> Result<TextParts, Refusal> {
    let mut text_parts = TextParts::default();
    let mut scratch = Vec::new();
    let cache = snap.redactor.verdicts();
    for (i, (part, media_type)) in plan.parts.iter().zip(&plan.binary).enumerate() {
        let name = format!("binary part {} ({media_type})", i + 1);
        let raw = &body[part.span.0..part.span.1];
        let key = part_key(raw, media_type, part.block.map(|b| b.1));
        match cache.and_then(|c| c.get(verdicts::Kind::Binary, &key)) {
            Some(Verdict::Clean) => continue,
            Some(Verdict::Replace(r)) if part.block.is_some() => {
                let (span, _) = part.block.unwrap_or_else(|| unreachable!());
                text_parts.edits.push((span.0, span.1, r.to_vec()));
                continue;
            }
            _ => {}
        }
        let verdict = scan_part(
            snap,
            body,
            part,
            media_type,
            &name,
            limits,
            &mut scratch,
            &mut text_parts,
        )?;
        let verdict = match verdict {
            PartVerdict::Clean => Verdict::Clean,
            PartVerdict::Edited => continue,
            PartVerdict::Withheld(refusal, note) => {
                let Some((span, shape)) = part.block else {
                    return Err(refusal);
                };
                text_parts.report.merge(RedactReport {
                    replacements: 0,
                    refs: refusal.refs,
                    detectors: Vec::new(),
                });
                let block: Arc<[u8]> = Arc::from(shape.render(&note));
                text_parts.edits.push((span.0, span.1, block.to_vec()));
                Verdict::Replace(block)
            }
        };
        if let Some(c) = cache {
            c.put(verdicts::Kind::Binary, key, verdict);
        }
    }
    Ok(text_parts)
}

/// The verdict key of a part: its bytes as sent, its media type and the text block shape.
fn part_key(raw: &[u8], media_type: &str, shape: Option<codec::TextBlock>) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(raw);
    h.update(&[0]);
    h.update(media_type.as_bytes());
    h.update(&[match shape {
        None => 0,
        Some(codec::TextBlock::Typed) => 1,
        Some(codec::TextBlock::InputText) => 2,
        Some(codec::TextBlock::Plain) => 3,
    }]);
    *h.finalize().as_bytes()
}

/// What scanning one part decided.
enum PartVerdict {
    /// Nothing found: the part leaves as it is.
    Clean,
    /// A text document, redacted in place ([`TextParts::edits`]).
    Edited,
    /// The part cannot leave: the refusal when no text block may take its place, else the text
    /// for that block.
    Withheld(Refusal, String),
}

#[allow(clippy::too_many_arguments)]
fn scan_part(
    snap: &Snapshot,
    body: &[u8],
    part: &codec::BinaryPart,
    media_type: &str,
    name: &str,
    limits: &binary::Limits,
    scratch: &mut Vec<u8>,
    text_parts: &mut TextParts,
) -> Result<PartVerdict, Refusal> {
    let what = describe(media_type);
    let unscannable = |e: binary::Undecodable| {
        PartVerdict::Withheld(
            Refusal::new(RefusalReason::UnscannableContent, format!("{name}: {e}")),
            format!(
                "[scrim held back {what} ({media_type}) here: it could not be scanned ({e}). It was not sent.]"
            ),
        )
    };
    if !part.string {
        return Ok(unscannable(binary::Undecodable::Corrupt(
            "data is not a string",
        )));
    }
    let text = crate::json::unescape(&body[part.span.0..part.span.1]);
    let decoded = match binary::decode(&text, limits) {
        Ok(d) => d,
        Err(e) => return Ok(unscannable(e)),
    };
    if is_text_document(media_type, &decoded) {
        redact_text_part(snap, part.span, &text, &decoded, text_parts)?;
        return Ok(PartVerdict::Edited);
    }
    drop(text);
    match scan_decoded(snap, name, &decoded, limits, scratch) {
        Ok(()) => Ok(PartVerdict::Clean),
        Err(refusal) if refusal.reason == RefusalReason::UnscannableContent => {
            let why = refusal
                .detail
                .split_once(": ")
                .map_or("", |x| x.1)
                .to_owned();
            Ok(PartVerdict::Withheld(
                refusal,
                format!(
                    "[scrim held back {what} ({media_type}) here: it could not be scanned ({why}). It was not sent.]"
                ),
            ))
        }
        Err(refusal) if refusal.reason == RefusalReason::SecretInBinary => {
            if binary::is_pdf(&decoded)
                && let Some(text) = pdf_text(snap, &decoded, limits)?
            {
                return Ok(PartVerdict::Withheld(refusal, text));
            }
            let source = refusal
                .detail
                .split_once(", in its ")
                .map_or("content", |x| x.1.split(';').next().unwrap_or("content"));
            let source = if source == "raw" { "bytes" } else { source }.to_owned();
            Ok(PartVerdict::Withheld(
                refusal,
                format!(
                    "[scrim held back {what} ({media_type}) here: it contains a protected value (in its {source}). It was not sent.]"
                ),
            ))
        }
        Err(other) => Err(other),
    }
}

/// How a note names a part of `media_type`.
fn describe(media_type: &str) -> &'static str {
    match media_type.split('/').next() {
        _ if media_type == "application/pdf" => "a PDF document",
        Some("image") => "an image",
        Some("audio") => "an audio clip",
        Some("video") => "a video",
        _ => "a file",
    }
}

/// Text sent in place of a PDF at most.
const MAX_PDF_TEXT: usize = 2 << 20;

/// The text of a PDF that held a value, redacted and checked by the guard, with a line saying
/// what scrim did; `None` when the text cannot be extracted within `limits` or the guard cannot
/// clear it (the PDF is then held back with a note).
fn pdf_text(
    snap: &Snapshot,
    decoded: &[u8],
    limits: &binary::Limits,
) -> Result<Option<String>, Refusal> {
    let mut text: Vec<u8> = Vec::new();
    let mut strings: Vec<u8> = Vec::new();
    let scanned = binary::scan_views(decoded, limits, &mut |view| {
        let into = match view.source {
            "pdf text" => &mut text,
            "pdf strings" => &mut strings,
            _ => return true,
        };
        if !into.is_empty() {
            into.push(b'\n');
        }
        into.extend_from_slice(view.bytes);
        true
    });
    if scanned.is_err() {
        return Ok(None);
    }
    if text.is_empty() {
        text = std::mem::take(&mut strings);
    }
    zeroize::Zeroize::zeroize(&mut strings);
    let mut truncated = false;
    if text.len() > MAX_PDF_TEXT {
        let mut cut = MAX_PDF_TEXT;
        while cut > 0 && (text[cut] & 0xC0) == 0x80 {
            cut -= 1;
        }
        text.truncate(cut);
        truncated = true;
    }
    let plain = String::from_utf8_lossy(&text).into_owned();
    zeroize::Zeroize::zeroize(&mut text);
    let mut redacted = Vec::with_capacity(plain.len() + plain.len() / 16 + 64);
    snap.redactor
        .redact(plain.as_bytes(), &mut redacted)
        .map_err(|e| Refusal::new(RefusalReason::RedactorFailed, e.message().to_string()))?;
    let mut plain = plain;
    zeroize::Zeroize::zeroize(&mut plain);
    // The text goes out as one string of a block: a value left after repair is no place to
    // withhold, so `strict`.
    let cleared = match snap
        .guard
        .check(&redacted)
        .map_err(|e| Refusal::new(RefusalReason::GuardFailed, e.message().to_string()))?
        .strict()
    {
        GuardVerdict::Clean => redacted,
        GuardVerdict::Repaired { bytes, .. } => {
            zeroize::Zeroize::zeroize(&mut redacted);
            bytes
        }
        GuardVerdict::Refused { .. } | GuardVerdict::Degraded(_) => {
            zeroize::Zeroize::zeroize(&mut redacted);
            return Ok(None);
        }
    };
    let mut note = String::from(
        "[scrim sent the text of a PDF document here instead of the document: it contained a \
         protected value, replaced below]\n\n",
    );
    note.push_str(&String::from_utf8_lossy(&cleared));
    if truncated {
        note.push_str("\n\n[scrim: the text was cut short]");
    }
    Ok(Some(note))
}

/// Runs the redactor and the guard over every view of one decoded binary part, see
/// [`scan_parts`], for long values and detector matches. `name` says which part it is in a
/// refusal.
fn scan_decoded(
    snap: &Snapshot,
    name: &str,
    decoded: &[u8],
    limits: &binary::Limits,
    scratch: &mut Vec<u8>,
) -> Result<(), Refusal> {
    let undecodable = |e: binary::Undecodable| {
        Refusal::new(RefusalReason::UnscannableContent, format!("{name}: {e}"))
    };
    let mut found: Option<Hit> = None;
    let mut failure: Option<Refusal> = None;
    let mut batch = Batch::default();
    let mut check = |batch: &mut Batch, bytes: Option<(&'static str, &[u8])>| {
        let r = match bytes {
            Some((source, b)) if binary::is_text_view(source) => {
                check_view(snap, b, scratch).map(|h| {
                    h.map(|(refs, detectors)| Hit {
                        source,
                        refs,
                        detectors,
                    })
                })
            }
            Some((source, b)) => check_binary_view(snap, b, scratch).map(|h| {
                h.map(|(refs, detectors)| Hit {
                    source,
                    refs,
                    detectors,
                })
            }),
            None => batch.flush(snap, scratch),
        };
        match r {
            Ok(None) => true,
            Ok(Some(hit)) => {
                found = Some(hit);
                false
            }
            Err(e) => {
                failure = Some(e);
                false
            }
        }
    };
    let mut stopped = false;
    let scanned = binary::scan_views(decoded, limits, &mut |view| {
        // Text the part carries (document text, metadata strings) gets the rules of text, short
        // values as whole words included; batches hold binary views only.
        let go_on = if view.bytes.len() >= BATCH_BYTES || binary::is_text_view(view.source) {
            check(&mut batch, Some((view.source, view.bytes)))
        } else if batch.buf.len() + view.bytes.len() > BATCH_BYTES && !check(&mut batch, None) {
            false
        } else {
            batch.push(view.source, view.bytes);
            true
        };
        stopped = !go_on;
        go_on
    });
    if !stopped {
        check(&mut batch, None);
    }
    if let Some(f) = failure {
        return Err(f);
    }
    if let Some(Hit {
        source,
        refs,
        detectors,
    }) = found
    {
        let mut detail = format!("{name}, in its {source}");
        if !detectors.is_empty() {
            detail.push_str("; detectors: ");
            detail.push_str(&detectors.join(", "));
        }
        return Err(Refusal {
            reason: RefusalReason::SecretInBinary,
            detail,
            refs,
            guard: None,
        });
    }
    scanned.map_err(undecodable)?;
    Ok(())
}

/// Scans a file uploaded to a provider's Files API under the binary policy `scan`. A text
/// document is left to the redaction of the whole body (it is redacted in place there); anything
/// else is scanned like a binary part and refuses the upload on a match. Returns whether the
/// content was scanned, so its file ID may be referenced later.
pub(crate) fn scan_upload(
    snap: &Snapshot,
    media_type: &str,
    bytes: &[u8],
) -> Result<bool, Refusal> {
    if snap.binary != BinaryPolicy::Scan {
        return Ok(false);
    }
    if is_text_document(media_type, bytes) {
        return Ok(true);
    }
    let limits = binary::Limits::default();
    if bytes.len() > limits.max_decoded {
        return Err(Refusal::new(
            RefusalReason::UnscannableContent,
            format!("uploaded file ({media_type}): too large to scan"),
        ));
    }
    let name = format!("uploaded file ({media_type})");
    scan_decoded(snap, &name, bytes, &limits, &mut Vec::new())?;
    Ok(true)
}

/// Views smaller than this are scanned together, in batches of up to this many bytes: the
/// redactor and the guard have a fixed cost per call, and a PDF yields hundreds of small views.
const BATCH_BYTES: usize = 1 << 20;

/// Separates views in a batch. No value contains a NUL byte, so no value spans two views.
const VIEW_SEPARATOR: &[u8] = b"\0\n\0";

/// What the redactor or the guard found in a view: the references and the detectors.
type Found = (Vec<SecretRef>, Vec<String>);

/// A match in one view of a binary part.
struct Hit {
    source: &'static str,
    refs: Vec<SecretRef>,
    detectors: Vec<String>,
}

/// Small views waiting to be scanned together.
#[derive(Default)]
struct Batch {
    buf: Vec<u8>,
    views: Vec<(usize, usize, &'static str)>,
}

impl Batch {
    fn push(&mut self, source: &'static str, bytes: &[u8]) {
        let start = self.buf.len();
        self.buf.extend_from_slice(bytes);
        self.views.push((start, self.buf.len(), source));
        self.buf.extend_from_slice(VIEW_SEPARATOR);
    }

    /// Scans the batch and empties it. On a match, scans its views one by one to name the view
    /// that holds the value.
    fn flush(&mut self, snap: &Snapshot, scratch: &mut Vec<u8>) -> Result<Option<Hit>, Refusal> {
        if self.views.is_empty() {
            return Ok(None);
        }
        let hit = check_binary_view(snap, &self.buf, scratch)?.map(|(refs, detectors)| {
            let mut hit = Hit {
                source: "extracted text",
                refs,
                detectors,
            };
            for &(start, end, source) in &self.views {
                if let Ok(Some((refs, detectors))) =
                    check_binary_view(snap, self.buf.get(start..end).unwrap_or_default(), scratch)
                {
                    hit = Hit {
                        source,
                        refs,
                        detectors,
                    };
                    break;
                }
            }
            hit
        });
        self.buf.clear();
        self.views.clear();
        Ok(hit)
    }
}

/// Runs the redactor, then the guard, over one view; returns the references (and detectors) of
/// what either found.
pub(crate) fn check_view(
    snap: &Snapshot,
    bytes: &[u8],
    scratch: &mut Vec<u8>,
) -> Result<Option<Found>, Refusal> {
    scratch.clear();
    let r = snap
        .redactor
        .redact(bytes, scratch)
        .map_err(|e| Refusal::new(RefusalReason::RedactorFailed, e.message().to_string()))?;
    if r.replacements > 0 {
        return Ok(Some((r.refs, r.detectors)));
    }
    match snap
        .guard
        .check(bytes)
        .map_err(|e| Refusal::new(RefusalReason::GuardFailed, e.message().to_string()))?
    {
        GuardVerdict::Clean => Ok(None),
        GuardVerdict::Repaired { refs, .. }
        | GuardVerdict::Refused { refs, .. }
        | GuardVerdict::Degraded(crate::engine::Degraded { refs, .. }) => {
            Ok(Some((refs, Vec::new())))
        }
    }
}

/// [`check_view`] for a view of binary data: short values are left out (they are matched as
/// whole words of text, and binary data is not text), long values and detector matches count.
/// The text views of a part ([`binary::is_text_view`]) get [`check_view`] instead.
fn check_binary_view(
    snap: &Snapshot,
    bytes: &[u8],
    _scratch: &mut Vec<u8>,
) -> Result<Option<Found>, Refusal> {
    let r = snap
        .redactor
        .find_long(bytes)
        .map_err(|e| Refusal::new(RefusalReason::RedactorFailed, e.message().to_string()))?;
    if r.replacements > 0 {
        return Ok(Some((r.refs, r.detectors)));
    }
    let refs = snap
        .guard
        .find_long(bytes)
        .map_err(|e| Refusal::new(RefusalReason::GuardFailed, e.message().to_string()))?;
    Ok((!refs.is_empty()).then(|| (refs, Vec::new())))
}

/// What redacting the text documents of a request did.
#[derive(Default)]
struct TextParts {
    /// `(start, end, new bytes)` for each part that changed: the new JSON string content of a
    /// text document, or a text block in place of a part's whole content block.
    edits: Vec<(usize, usize, Vec<u8>)>,
    report: RedactReport,
    guard_repaired: Vec<SecretRef>,
}

/// A part declared as text that decodes to UTF-8 without NUL bytes is a text document (a `.env`
/// or log the agent attached as a file): it is redacted like any other text and encoded again,
/// instead of refused. Anything else, including a part declared as text whose bytes are not
/// text, is scanned as binary.
fn is_text_document(media_type: &str, decoded: &[u8]) -> bool {
    let declared = media_type.starts_with("text/")
        || matches!(
            media_type,
            "application/json"
                | "application/xml"
                | "application/yaml"
                | "application/x-yaml"
                | "application/toml"
                // Bedrock Converse names documents by format.
                | "application/txt"
                | "application/csv"
                | "application/md"
                | "application/html"
        );
    declared && !decoded.contains(&0) && std::str::from_utf8(decoded).is_ok()
}

/// Redacts one text document part and checks the result with the guard; when anything changed,
/// records the part's new JSON string content: its `data:` URL prefix, if any, and the redacted
/// text in standard base64.
fn redact_text_part(
    snap: &Snapshot,
    span: (usize, usize),
    original: &str,
    decoded: &[u8],
    acc: &mut TextParts,
) -> Result<(), Refusal> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    let mut redacted = Vec::with_capacity(decoded.len() + decoded.len() / 16 + 64);
    let r = snap
        .redactor
        .redact(decoded, &mut redacted)
        .map_err(|e| Refusal::new(RefusalReason::RedactorFailed, e.message().to_string()))?;
    let changed = r.replacements > 0;
    acc.report.merge(r);
    let redacted = match snap
        .guard
        .check(&redacted)
        .map_err(|e| Refusal::new(RefusalReason::GuardFailed, e.message().to_string()))?
        .strict()
    {
        GuardVerdict::Clean if !changed => return Ok(()),
        GuardVerdict::Clean => redacted,
        GuardVerdict::Repaired { bytes, refs } => {
            for r in refs {
                if !acc.guard_repaired.contains(&r) {
                    acc.guard_repaired.push(r);
                }
            }
            bytes
        }
        GuardVerdict::Refused { refs, why } => {
            return Err(Refusal::guard_refused(refs, why));
        }
        // `strict` leaves no degraded verdict.
        GuardVerdict::Degraded(d) => {
            return Err(Refusal::guard_refused(d.refs, GuardRefusal::StillPresent));
        }
    };
    let mut prefix = String::new();
    if let Some(rest) = original.strip_prefix("data:")
        && let Some((meta, _)) = rest.split_once(',')
    {
        prefix.push_str("data:");
        prefix.push_str(meta);
        if !meta.ends_with(";base64") {
            prefix.push_str(";base64");
        }
        prefix.push(',');
    }
    let mut content = Vec::with_capacity(prefix.len() + redacted.len() * 4 / 3 + 4);
    crate::json::escape_into(&mut content, &prefix);
    content.extend_from_slice(B64.encode(&redacted).as_bytes());
    acc.edits.push((span.0, span.1, content));
    Ok(())
}

/// [`prepare_timed`] for a Bedrock `count-tokens` body,
/// `{"input":{"invokeModel":{"body":"<base64 Anthropic Messages body>"}}}`: the inner body is
/// decoded, redacted and guarded as Anthropic Messages and encoded again, then the whole body is
/// redacted and guarded as generic JSON (which also covers the `converse` form). Base64 the
/// redactor could not see through would otherwise carry values past it.
pub fn prepare_bedrock_count_tokens(
    snap: &Snapshot,
    body: &[u8],
    timed: bool,
) -> Result<Outgoing, Refusal> {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    fn get<'d, 'a>(
        v: Option<crate::json::Value<'d, 'a>>,
        k: &str,
    ) -> Result<Option<crate::json::Value<'d, 'a>>, Refusal> {
        match v {
            Some(v) if v.kind() == crate::json::Kind::Object => v
                .get(k)
                .map_err(|e| Refusal::new(RefusalReason::MalformedBody, e.to_string())),
            _ => Ok(None),
        }
    }
    let malformed = |d: &str| Refusal::new(RefusalReason::MalformedBody, d.to_owned());
    let doc = crate::json::Doc::parse(body).map_err(|e| malformed(&e.to_string()))?;
    let inner = get(get(get(Some(doc.root()), "input")?, "invokeModel")?, "body")?;
    let Some(inner) = inner else {
        return prepare_timed(snap, Api::Generic, body, timed);
    };
    let encoded = inner
        .as_str()
        .ok_or_else(|| malformed("input.invokeModel.body is not a string"))?;
    let decoded = B64
        .decode(encoded.as_bytes())
        .map_err(|_| malformed("input.invokeModel.body is not base64"))?;
    let i = prepare_timed(snap, Api::AnthropicMessages, &decoded, timed)?;
    let spliced = crate::json::splice(
        body,
        &[(
            inner.span().0,
            inner.span().1,
            crate::json::quote(&B64.encode(&i.body)),
        )],
    );
    let mut o = prepare_timed(snap, Api::Generic, &spliced, timed)?;
    o.report.merge(i.report);
    for r in i.guard_repaired {
        if !o.guard_repaired.contains(&r) {
            o.guard_repaired.push(r);
        }
    }
    o.unscanned = i.unscanned;
    o.stages.redaction += i.stages.redaction;
    o.stages.guard += i.stages.guard;
    Ok(o)
}

#[cfg(all(test, feature = "test-util"))]
mod tests {
    use super::*;
    use crate::engine::{Degraded, EngineError, Guard};
    use crate::testing::{Fault, Fixture, GuardMode};

    const LEFT: &[u8] = b"LEFTOVER-VALUE-9";

    /// A guard for which every occurrence of `LEFT` survives repair: it reports the body as
    /// degraded with each occurrence as a leftover range, and a body without one as clean.
    struct Leftover;

    impl Guard for Leftover {
        fn check(&self, outgoing: &[u8]) -> Result<GuardVerdict, EngineError> {
            let leftover: Vec<_> = memchr::memmem::find_iter(outgoing, LEFT)
                .map(|a| (a, a + LEFT.len(), SecretRef::new("bao://kv/app#left")))
                .collect();
            if leftover.is_empty() {
                return Ok(GuardVerdict::Clean);
            }
            Ok(GuardVerdict::Degraded(Degraded {
                bytes: outgoing.to_vec(),
                refs: vec![SecretRef::new("bao://kv/app#left")],
                repairs: 70,
                limit: 64,
                leftover,
            }))
        }
    }

    #[test]
    fn a_value_left_after_repair_withholds_its_string_and_sends() {
        let fx = Fixture::new(&[("a", "alpha-secret-value-01")]);
        let mut snap = fx.snapshot();
        snap.guard = std::sync::Arc::new(Leftover);
        let body = format!(
            r#"{{"model":"m","messages":[{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"t1","content":"page 1 {l} and {l} \"quoted\""}},{{"type":"text","text":"keep me"}}]}}]}}"#,
            l = std::str::from_utf8(LEFT).unwrap()
        );
        let o = prepare(&snap, Api::AnthropicMessages, body.as_bytes()).unwrap();
        assert!(memchr::memmem::find(&o.body, LEFT).is_none());
        let v: serde_json::Value = serde_json::from_slice(&o.body).unwrap();
        assert_eq!(
            v["messages"][0]["content"][0]["content"],
            "[scrim: withheld bao://kv/app#left]"
        );
        assert_eq!(v["messages"][0]["content"][1]["text"], "keep me");
        assert_eq!(
            o.degraded,
            Some(GuardWarning {
                repairs: 70,
                limit: 64,
                withheld: 2
            })
        );
        // The same body gives the same bytes.
        let again = prepare(&snap, Api::AnthropicMessages, body.as_bytes()).unwrap();
        assert_eq!(again.body, o.body);
    }

    #[test]
    fn a_value_outside_any_string_refuses() {
        let r = SecretRef::new("bao://kv/app#left");
        // Across a key's closing quote: no single string holds it.
        let body = br#"{"key":"value"}"#;
        let e = withhold_strings(body, &[(3, 9, r.clone())]).unwrap_err();
        assert_eq!(e.reason, RefusalReason::GuardRefused);
        assert_eq!(e.guard, Some(GuardRefusal::StillPresent));
        // Not a JSON document at all.
        let e = withhold_strings(b"key=value", &[(4, 9, r.clone())]).unwrap_err();
        assert_eq!(e.reason, RefusalReason::GuardRefused);
        // Inside a string whose content has escapes: the whole string goes.
        let body = br#"["a\"b LEFT c\\", 1]"#;
        let a = memchr::memmem::find(body, b"LEFT").unwrap();
        let out = withhold_strings(body, &[(a, a + 4, r)]).unwrap();
        assert_eq!(out, br#"["[scrim: withheld bao://kv/app#left]", 1]"#);
    }

    fn anthropic_body(fx: &Fixture) -> String {
        let v = fx.value("a");
        format!(
            r#"{{"model":"claude-x","messages":[{{"role":"user","content":"read {v}"}}],"odd_field":"{v}","stream":true}}"#
        )
    }

    #[test]
    fn redacts_content_and_unknown_fields_but_not_config() {
        let fx = Fixture::new(&[("a", "alpha-secret-value-01")]);
        let body = anthropic_body(&fx);
        let o = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap();
        let s = std::str::from_utf8(&o.body).unwrap();
        assert!(fx.leaks(&o.body).is_empty(), "{s}");
        assert_eq!(s.matches(&fx.placeholder("a")).count(), 2);
        assert!(s.starts_with(r#"{"model":"claude-x","#));
        assert!(s.ends_with(r#""stream":true}"#));
        assert_eq!(o.report.replacements, 2);
    }

    #[test]
    fn deterministic_for_cache_prefix() {
        let fx = Fixture::new(&[("a", "alpha-secret-value-01")]);
        let snap = fx.snapshot();
        let body = anthropic_body(&fx);
        let a = prepare(&snap, Api::AnthropicMessages, body.as_bytes()).unwrap();
        let b = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap();
        assert_eq!(a.body, b.body);
    }

    #[test]
    fn errors_fail_closed() {
        let mut fx = Fixture::new(&[("a", "alpha-secret-value-01")]);
        let body = anthropic_body(&fx);
        fx.redactor_fault = Fault::Error;
        let e = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap_err();
        assert_eq!(e.reason, RefusalReason::RedactorFailed);
        fx.redactor_fault = Fault::None;
        fx.guard_fault = Fault::Error;
        let e = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap_err();
        assert_eq!(e.reason, RefusalReason::GuardFailed);
        let e = prepare(&fx.snapshot(), Api::AnthropicMessages, b"{not json").unwrap_err();
        assert_eq!(e.reason, RefusalReason::MalformedBody);
    }

    #[test]
    fn guard_catches_redactor_miss() {
        let mut fx = Fixture::new(&[("a", "alpha-secret-value-01")]);
        fx.redactor_misses = vec!["a".into()];
        let body = anthropic_body(&fx);
        let o = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap();
        assert_eq!(fx.leaks(&o.body), [] as [std::string::String; 0]);
        assert_eq!(o.guard_repaired, vec![SecretRef::new("a")]);

        let mut fx = Fixture::new(&[("a", "alpha-secret-value-01")]);
        fx.guard_mode = GuardMode::Refuse;
        fx.redactor_misses = vec!["a".into()];
        let e = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap_err();
        assert_eq!(e.reason, RefusalReason::GuardRefused);
        assert_eq!(e.refs, vec![SecretRef::new("a")]);
    }

    #[test]
    fn protocol_tokens_are_neither_redacted_nor_guarded() {
        // Values a developer registers that are also protocol tokens.
        let fx = Fixture::new(&[
            ("u", "user"),
            ("m", "claude-x"),
            ("i", "toolu_01"),
            ("n", "3000"),
        ]);
        let body = r#"{"model":"claude-x","max_tokens":3000,"messages":[
            {"role":"user","content":[{"type":"text","text":"hi user"}]},
            {"role":"assistant","content":[{"type":"tool_use","id":"toolu_01","name":"Bash","input":{"command":"echo user 3000"}}]},
            {"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_01","content":"user"}]}]}"#;
        let o = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&o.body).unwrap();
        assert_eq!(v["model"], "claude-x");
        assert_eq!(v["max_tokens"], 3000);
        assert_eq!(v["messages"][0]["role"], "user");
        assert_eq!(v["messages"][1]["content"][0]["id"], "toolu_01");
        assert_eq!(v["messages"][2]["content"][0]["tool_use_id"], "toolu_01");
        // Content is redacted.
        let text = v["messages"][0]["content"][0]["text"].as_str().unwrap();
        assert_eq!(text, format!("hi {}", fx.placeholder("u")));
        let cmd = v["messages"][1]["content"][0]["input"]["command"]
            .as_str()
            .unwrap();
        assert!(!cmd.contains("user") && !cmd.contains("3000"), "{cmd}");
        assert_eq!(
            v["messages"][2]["content"][0]["content"],
            fx.placeholder("u").as_str()
        );
        assert!(o.guard_repaired.is_empty(), "{:?}", o.guard_repaired);
    }

    #[test]
    fn in_content_is_certain_only_for_content_strings() {
        let pad = "x".repeat(300);
        let body = format!(
            r#"{{"model":"main","max_tokens":3000,"messages":[{{"role":"user","content":[{{"type":"text","text":"on main now"}},{{"type":"tool_use","id":"toolu_main","name":"Bash","input":{{"id":"main","cmd":"git main"}}}},{{"type":"tool_result","tool_use_id":"toolu_main","content":"{pad} main"}}]}}],"stop_sequences":["main"],"tools":[{{"name":"Bash","input_schema":{{"enum":["main"]}},"description":"main"}}],"k\"ey":"main"}}"#
        );
        let plan = codec::plan(Api::AnthropicMessages, body.as_bytes()).unwrap();
        let b = body.as_bytes();
        let at = |needle: &str, nth: usize| {
            let i = body.match_indices(needle).nth(nth).unwrap().0;
            let off = needle.find("main").unwrap();
            (i + off, i + off + 4)
        };
        let check = |needle: &str, nth: usize| {
            let (s, e) = at(needle, nth);
            in_content(b, &plan, s, e)
        };
        // Content: text, a tool input string under a non-id key, a long tool result.
        assert!(check("on main now", 0));
        assert!(check("git main", 0));
        assert!(check(" main\"", 0));
        // Not certain: the model, ids, an `id` inside a tool input (the full path decides),
        // array elements, schema strings, a key with an escape.
        assert!(!check("\"main\"", 0)); // model
        assert!(!check("toolu_main", 0));
        assert!(!check("\"id\":\"main", 0));
        assert!(!check("[\"main\"]", 0));
        assert!(!check("[\"main\"]", 1));
        assert!(!check("ey\":\"main", 0));
        // The description in the schema root is content to the walker, but the fast check
        // does not look inside schema roots at all.
        assert!(!check("\"description\":\"main", 0));
        // A body without scope rules: everything is content.
        let generic = codec::plan(Api::Generic, b).unwrap();
        let (s, e) = at("toolu_main", 0);
        assert!(in_content(b, &generic, s, e));
    }

    fn thinking_body(fx: &Fixture, older: bool) -> String {
        let v = fx.value("a");
        let turn = format!(
            r#"{{"role":"assistant","content":[{{"type":"thinking","thinking":"I see {v} here","signature":"c2lnbmF0dXJl"}},{{"type":"tool_use","id":"toolu_1","name":"Read","input":{{"p":"x"}}}}]}},{{"role":"user","content":[{{"type":"tool_result","tool_use_id":"toolu_1","content":"ok"}}]}}"#
        );
        let later = if older {
            r#",{"role":"assistant","content":[{"type":"text","text":"done"}]},{"role":"user","content":"next question"}"#
        } else {
            ""
        };
        format!(
            r#"{{"model":"claude-x","messages":[{{"role":"user","content":"start"}},{turn}{later}]}}"#
        )
    }

    #[test]
    fn thinking_with_a_value_is_dropped_from_older_turns() {
        let fx = Fixture::new(&[("a", "alpha-secret-value-01")]);
        let body = thinking_body(&fx, true);
        let o = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap();
        assert_eq!(fx.leaks(&o.body), [] as [String; 0]);
        let v: serde_json::Value = serde_json::from_slice(&o.body).unwrap();
        let content = v["messages"][1]["content"].as_array().unwrap();
        assert_eq!(content.len(), 1, "{content:?}");
        assert_eq!(content[0]["type"], "tool_use");
        assert_eq!(o.guard_repaired, vec![SecretRef::new("a")]);
        // The same bytes on the next turn.
        let again = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap();
        assert_eq!(again.body, o.body);
    }

    #[test]
    fn thinking_with_a_value_in_the_current_turn_refuses_and_is_never_edited() {
        let fx = Fixture::new(&[("a", "alpha-secret-value-01")]);
        let body = thinking_body(&fx, false);
        let e = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap_err();
        assert_eq!(e.reason, RefusalReason::GuardRefused);
        assert_eq!(e.refs, vec![SecretRef::new("a")]);
        assert!(e.detail.contains("current assistant turn"), "{}", e.detail);
        assert!(!format!("{e:?}").contains(&fx.value("a")));
        // A thinking block without a value is sent byte for byte, signature included.
        let fx = Fixture::new(&[("a", "alpha-secret-value-01"), ("s", "c2lnbmF0")]);
        let body = thinking_body(&Fixture::new(&[("a", "harmless-thinking-01")]), false);
        let o = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap();
        assert!(std::str::from_utf8(&o.body).unwrap().contains(
            r#""thinking":"I see harmless-thinking-01 here","signature":"c2lnbmF0dXJl""#
        ));
    }

    #[test]
    fn bedrock_count_tokens_redacts_inside_base64() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as B64;
        let fx = Fixture::new(&[("a", "alpha-secret-value-01")]);
        let inner = anthropic_body(&fx);
        let body = format!(
            r#"{{"input":{{"invokeModel":{{"body":"{}"}}}}}}"#,
            B64.encode(inner.as_bytes())
        );
        let o = prepare_bedrock_count_tokens(&fx.snapshot(), body.as_bytes(), false).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&o.body).unwrap();
        let sent = B64
            .decode(v["input"]["invokeModel"]["body"].as_str().unwrap())
            .unwrap();
        assert_eq!(fx.leaks(&sent), [] as [String; 0]);
        assert_eq!(
            std::str::from_utf8(&sent)
                .unwrap()
                .matches(&fx.placeholder("a"))
                .count(),
            2
        );
        assert_eq!(o.report.replacements, 2);
        // The converse form is plain JSON.
        let body = format!(
            r#"{{"input":{{"converse":{{"messages":[{{"role":"user","content":[{{"text":"{}"}}]}}]}}}}}}"#,
            fx.value("a")
        );
        let o = prepare_bedrock_count_tokens(&fx.snapshot(), body.as_bytes(), false).unwrap();
        assert_eq!(fx.leaks(&o.body), [] as [String; 0]);
        let e = prepare_bedrock_count_tokens(
            &fx.snapshot(),
            br#"{"input":{"invokeModel":{"body":"%%%"}}}"#,
            false,
        )
        .unwrap_err();
        assert_eq!(e.reason, RefusalReason::MalformedBody);
    }

    #[test]
    fn binary_policy() {
        let mut fx = Fixture::new(&[]);
        fx.binary = BinaryPolicy::Pass;
        let body = r#"{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}}]}]}"#;
        let o = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap();
        assert_eq!(o.unscanned, vec!["image/png"]);
        assert_eq!(&o.body[..], body.as_bytes());
        fx.binary = BinaryPolicy::Block;
        let e = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap_err();
        assert_eq!(e.reason, RefusalReason::UnscannableContent);
        assert!(e.detail.contains("image/png"));
    }

    fn png_chunk(out: &mut Vec<u8>, typ: [u8; 4], data: &[u8]) {
        out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&typ);
        out.extend_from_slice(data);
        let mut h = crc32fast::Hasher::new();
        h.update(&typ);
        h.update(data);
        out.extend_from_slice(&h.finalize().to_be_bytes());
    }

    /// A 1x1 greyscale PNG with a tEXt chunk holding `text`.
    fn png_with_text(text: &[u8]) -> Vec<u8> {
        let mut p = b"\x89PNG\r\n\x1a\n".to_vec();
        png_chunk(&mut p, *b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]);
        let mut t = b"Comment\0".to_vec();
        t.extend_from_slice(text);
        png_chunk(&mut p, *b"tEXt", &t);
        png_chunk(
            &mut p,
            *b"IDAT",
            &[0x78, 0x9c, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01],
        );
        png_chunk(&mut p, *b"IEND", &[]);
        p
    }

    fn image_body(data: &[u8]) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(data);
        format!(
            r#"{{"model":"claude-x","messages":[{{"role":"user","content":[{{"type":"text","text":"look"}},{{"type":"image","source":{{"type":"base64","media_type":"image/png","data":"{b64}"}}}}]}}]}}"#
        )
    }

    #[test]
    fn scan_is_the_default_and_forwards_a_clean_image_unchanged() {
        let fx = Fixture::new(&[("a", "alpha-secret-value-01")]);
        assert_eq!(fx.binary, BinaryPolicy::Scan);
        let body = image_body(&png_with_text(b"nothing to see"));
        let o = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap();
        assert_eq!(&o.body[..], body.as_bytes());
        assert!(o.unscanned.is_empty(), "scanned parts are not unscanned");
    }

    /// The text block sent in place of the first image block of `out`, an Anthropic body.
    fn held_back(out: &[u8]) -> String {
        let v: serde_json::Value = serde_json::from_slice(out).unwrap();
        let block = &v["messages"][0]["content"][1];
        assert_eq!(block["type"], "text", "{block}");
        block["text"].as_str().unwrap().to_owned()
    }

    #[test]
    fn scan_holds_back_an_image_with_a_secret_in_its_metadata() {
        let mut fx = Fixture::new(&[("a", "alpha-secret-value-01")]);
        let body = image_body(&png_with_text(format!("key={}", fx.value("a")).as_bytes()));
        for misses in [vec![], vec!["a".to_string()]] {
            // The redactor finds it, or it misses and the guard does.
            fx.redactor_misses = misses;
            let o = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap();
            assert_eq!(fx.leaks(&o.body), [] as [String; 0]);
            let note = held_back(&o.body);
            assert_eq!(
                note,
                "[scrim held back an image (image/png) here: it contains a protected value (in \
                 its png text chunk). It was not sent.]"
            );
            assert_eq!(o.report.refs, vec![SecretRef::new("a")]);
            assert!(
                !o.body.windows(4).any(|w| w == b"iVBO"),
                "the image is gone"
            );
        }
        // The pass policy forwards it unscanned, as before.
        fx.binary = BinaryPolicy::Pass;
        let o = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap();
        assert_eq!(o.unscanned, vec!["image/png"]);
    }

    #[test]
    fn scan_batches_small_views_and_names_the_one_that_matched() {
        use std::io::Write as _;
        let fx = Fixture::new(&[("a", "alpha-secret-value-01")]);
        let ztxt = |text: &[u8]| {
            let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
            z.write_all(text).unwrap();
            [b"Comment\0\0".as_slice(), &z.finish().unwrap()].concat()
        };
        let mut p = b"\x89PNG\r\n\x1a\n".to_vec();
        png_chunk(&mut p, *b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]);
        // Many small clean views first, then the value in a compressed chunk.
        for i in 0..200 {
            png_chunk(&mut p, *b"tEXt", format!("k{i}\0clean text {i}").as_bytes());
        }
        let padding = "lorem ipsum ".repeat(30);
        png_chunk(
            &mut p,
            *b"zTXt",
            &ztxt(format!("{padding}{}{padding}", fx.value("a")).as_bytes()),
        );
        png_chunk(&mut p, *b"IEND", &[]);
        let o = prepare(
            &fx.snapshot(),
            Api::AnthropicMessages,
            image_body(&p).as_bytes(),
        )
        .unwrap();
        assert!(
            held_back(&o.body).contains("(in its png compressed text)"),
            "{}",
            held_back(&o.body)
        );
    }

    #[test]
    fn scan_holds_back_a_part_with_a_detector_hit() {
        let mut fx = Fixture::new(&[]);
        fx.detector = Some("zq-detector-shaped-token".into());
        let body = image_body(&png_with_text(b"zq-detector-shaped-token"));
        let o = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap();
        assert!(held_back(&o.body).contains("protected value"));
    }

    #[test]
    fn scan_holds_back_what_it_cannot_decode() {
        let fx = Fixture::new(&[]);
        for (data, why) in [
            ("\"%%% not base64 %%%\"", "not valid base64"),
            ("\"iVBORw0KGgo=\"", "malformed: png"),
            (r#"{"x":1}"#, "malformed: data is not a string"),
        ] {
            let body = format!(
                r#"{{"messages":[{{"role":"user","content":[{{"type":"text","text":"look"}},{{"type":"image","source":{{"type":"base64","media_type":"image/png","data":{data}}}}}]}}]}}"#
            );
            let o = prepare(&fx.snapshot(), Api::AnthropicMessages, body.as_bytes()).unwrap();
            let note = held_back(&o.body);
            assert!(
                note.starts_with(
                    "[scrim held back an image (image/png) here: it could not be scanned ("
                ) && note.contains(why),
                "{note}"
            );
        }
    }

    #[test]
    fn a_part_no_text_block_can_replace_still_refuses() {
        let fx = Fixture::new(&[]);
        let plan = |b: &[u8]| {
            let mut p = codec::plan(Api::AnthropicMessages, b)?;
            for part in &mut p.parts {
                part.block = None;
            }
            Ok(p)
        };
        let body = r#"{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"%%%"}}]}]}"#;
        let e = prepare_planned(&fx.snapshot(), body.as_bytes(), false, plan).unwrap_err();
        assert_eq!(e.reason, RefusalReason::UnscannableContent);
        assert!(
            e.detail.starts_with("binary part 1 (image/png): "),
            "{}",
            e.detail
        );
    }

    #[test]
    fn scan_redacts_a_text_document_and_encodes_it_again() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as B64;
        let fx = Fixture::new(&[("a", "alpha-secret-value-01")]);
        let env = format!("TOKEN={}\n", fx.value("a"));
        let body = format!(
            r#"{{"model":"gpt-x","messages":[{{"role":"user","content":[{{"type":"file","file":{{"filename":".env","file_data":"data:text/plain;base64,{}"}}}}]}}]}}"#,
            B64.encode(env.as_bytes())
        );
        let o = prepare(&fx.snapshot(), Api::OpenAiChat, body.as_bytes()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&o.body).unwrap();
        let sent = v["messages"][0]["content"][0]["file"]["file_data"]
            .as_str()
            .unwrap();
        let b64 = sent.strip_prefix("data:text/plain;base64,").unwrap();
        let text = String::from_utf8(B64.decode(b64).unwrap()).unwrap();
        assert_eq!(text, format!("TOKEN={}\n", fx.placeholder("a")));
        assert_eq!(fx.leaks(&o.body), [] as [String; 0]);
        assert_eq!(o.report.replacements, 1);
        assert_eq!(o.report.refs, vec![SecretRef::new("a")]);
        // A part declared as text whose bytes are not text is scanned as binary, and held back.
        let body = format!(
            r#"{{"model":"gpt-x","messages":[{{"role":"user","content":[{{"type":"file","file":{{"filename":"a.txt","file_data":"data:text/plain;base64,{}"}}}}]}}]}}"#,
            B64.encode(png_with_text(fx.value("a").as_bytes()))
        );
        let o = prepare(&fx.snapshot(), Api::OpenAiChat, body.as_bytes()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&o.body).unwrap();
        let part = &v["messages"][0]["content"][0];
        assert_eq!(part["type"], "text");
        assert!(
            part["text"]
                .as_str()
                .unwrap()
                .starts_with("[scrim held back a file (text/plain)"),
            "{part}"
        );
        assert_eq!(fx.leaks(&o.body), [] as [String; 0]);
    }
}
