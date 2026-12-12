//! The guard's repair limit is a warning, not a refusal (redaction spec, "The guard repairs past
//! its limit"): a body that needs more repairs than `guard_max_repairs` is repaired whole and
//! sent, verified clean; only `OnLimit::Refuse` withholds it. Repairs count only parts of a body
//! no earlier body repaired, so a conversation that resends its history every turn cannot grow
//! into the limit, and the repaired bytes are the same on every resend.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::pedantic,
    unreachable_pub,
    missing_docs
)]

mod common;

use common::*;
use scrim_redact::*;

/// A value written in a form only the guard reads (base64 of its upper-cased bytes): the
/// redactor misses every one, so the guard repairs each.
fn guard_only(v: &[u8]) -> String {
    common::fixtures::b64(&v.to_ascii_uppercase(), false, true)
}

fn snap(v: &[u8], cfg: Config) -> Snapshot {
    Snapshot::build(entries(&[v], ValueClass::Credential), keyring(), &cfg).unwrap()
}

fn leaks(out: &[u8], v: &[u8]) -> bool {
    let lower = out.to_ascii_lowercase();
    contains(&lower, &v.to_ascii_lowercase()) || contains(out, guard_only(v).as_bytes())
}

/// An Anthropic request whose tool result repeats `piece` `n` times, after `turns` earlier
/// exchanges of the same shape (a conversation that resends its history).
fn conversation(piece: &str, n: usize, turns: usize) -> Vec<u8> {
    let mut messages = Vec::new();
    for t in 0..=turns {
        let page: String = (0..n)
            .map(|i| format!("Page {t}.{i}   Applicant:   {piece}      Ref: {t:04}-{i:05}\n"))
            .collect();
        messages.push(serde_json::json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": format!("toolu_{t:04}"), "content": page}
        ]}));
        messages.push(serde_json::json!({"role": "assistant", "content": [
            {"type": "text", "text": format!("Read part {t}.")}
        ]}));
    }
    messages.push(serde_json::json!({"role": "user", "content": "go on"}));
    serde_json::to_vec(&serde_json::json!({"model": "m", "max_tokens": 64, "messages": messages}))
        .unwrap()
}

#[test]
fn over_the_default_limit_the_body_is_repaired_and_sent() {
    let v = b"over-limit-value-77";
    let s = snap(v, no_detectors());
    assert_eq!(s.guard().max_repairs(), 64, "the default limit");
    let body = format!("{} ", guard_only(v)).repeat(69);
    let mut gs = GuardScratch::new();
    let out = match s.guard().check(body.as_bytes(), &mut gs) {
        Verdict::Repaired { bytes, .. } => bytes.to_vec(),
        other => panic!("not repaired: {other:?}"),
    };
    assert!(!leaks(&out, v));
    assert_eq!(
        gs.repairs(),
        (69, 69),
        "69 places repaired, all of them new"
    );
    // The repaired body is clean to the guard itself.
    assert_eq!(
        s.guard().check(&out, &mut GuardScratch::new()),
        Verdict::Clean
    );
    // `protect`, the redactor and the guard together, forwards it too.
    let mut ws = Workspace::new();
    let p = s.protect(body.as_bytes(), &mut ws).unwrap();
    assert_eq!(p.guard, GuardOutcome::Repaired);
    assert_eq!(p.bytes, &out[..]);
}

#[test]
fn refuse_on_limit_keeps_withholding() {
    let v = b"over-limit-value-77";
    let s = snap(
        v,
        Config {
            guard_on_limit: OnLimit::Refuse,
            ..no_detectors()
        },
    );
    let body = format!("{} ", guard_only(v)).repeat(69);
    let mut gs = GuardScratch::new();
    assert_eq!(
        s.guard().check(body.as_bytes(), &mut gs),
        Verdict::Withhold(WithholdReason::TooManyInterventions)
    );
    assert_eq!(gs.withheld().1, 69);
}

/// The reported case: a multi-word name repeated 500 times in a pdftotext-style tool result,
/// in a conversation that grows for 30 turns at the default limit. No turn is withheld, the
/// name never leaves, every resend of a body gives the same bytes, and the history of a turn is
/// sent as the same bytes in the next turn (the provider's prompt cache keeps working).
#[test]
fn a_growing_conversation_is_never_withheld() {
    let name = "Jane Q Public";
    // The guard alone (the redactor is bypassed): every occurrence is the guard's to repair.
    let s = snap(name.as_bytes(), no_detectors());
    let mut prev: Option<Vec<u8>> = None;
    for turn in 0..30 {
        let body = conversation(name, 500, turn);
        let mut gs = GuardScratch::new();
        let out = match s.guard().check(&body, &mut gs) {
            Verdict::Repaired { bytes, .. } => bytes.to_vec(),
            other => panic!("turn {turn}: {other:?}"),
        };
        assert!(!leaks(&out, name.as_bytes()), "turn {turn} leaked");
        let (counted, total) = gs.repairs();
        assert_eq!(total, 500 * (turn + 1), "turn {turn}: every place repaired");
        assert_eq!(counted, 500, "turn {turn}: only this turn's places count");
        // A resend of the same body: the same bytes.
        let again = match s.guard().check(&body, &mut GuardScratch::new()) {
            Verdict::Repaired { bytes, .. } => bytes.to_vec(),
            other => panic!("turn {turn} resend: {other:?}"),
        };
        assert_eq!(again, out, "turn {turn}: resend differs");
        if let Some(p) = &prev {
            // Everything before the last message (the object holding "go on") is history.
            // serde_json may keep or sort key order, depending on features: find the object.
            let go = memchr::memmem::rfind(p, br#""go on""#).unwrap();
            let last = memchr::memrchr(b'{', &p[..go]).unwrap();
            let hist = &p[..last];
            assert!(out.starts_with(hist), "turn {turn}: history bytes changed");
        }
        prev = Some(out);
    }
}

/// With and without the guard's segment caches, the same input and snapshot give the same bytes.
#[test]
fn the_same_input_and_snapshot_give_the_same_bytes() {
    let v = b"determinism-value-55";
    let body = conversation(&guard_only(v), 300, 3);
    let a = {
        let s = snap(v, no_detectors());
        let mut gs = GuardScratch::new();
        match s.guard().check(&body, &mut gs) {
            Verdict::Repaired { bytes, .. } => bytes.to_vec(),
            other => panic!("{other:?}"),
        }
    };
    let b = {
        let s = snap(v, no_detectors());
        let mut gs = GuardScratch::new();
        match s.guard().check_whole(&body, &mut gs) {
            Verdict::Repaired { bytes, .. } => bytes.to_vec(),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(a, b);
}

/// The message that needed the repairs is usually the last one when it first leaves (a tool
/// result), and the next turn appends to it. Its places count once, not again in the next turn.
#[test]
fn the_next_turn_does_not_count_the_last_message_again() {
    let name = "Jane Q Public";
    let s = snap(name.as_bytes(), no_detectors());
    let page: String = (0..100)
        .map(|i| format!("Page {i}   Applicant:   {name}\n"))
        .collect();
    let tool = serde_json::json!({"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "toolu_1", "content": page}
    ]});
    let first = serde_json::to_vec(&serde_json::json!({"model": "m", "messages": [tool]})).unwrap();
    let next = serde_json::to_vec(&serde_json::json!({"model": "m", "messages": [
        tool,
        {"role": "assistant", "content": "Read it."},
        {"role": "user", "content": "go on"}
    ]}))
    .unwrap();
    let mut gs = GuardScratch::new();
    assert!(matches!(
        s.guard().check(&first, &mut gs),
        Verdict::Repaired { .. }
    ));
    assert_eq!(gs.repairs(), (100, 100));
    assert!(matches!(
        s.guard().check(&next, &mut gs),
        Verdict::Repaired { .. }
    ));
    assert_eq!(
        gs.repairs(),
        (0, 100),
        "the first turn's places were counted already"
    );
}
