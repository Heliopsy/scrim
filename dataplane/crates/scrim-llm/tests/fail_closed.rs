// SPDX-License-Identifier: AGPL-3.0-only

//! Task 3.3: every redaction or guard failure returns the documented error and nothing reaches
//! the upstream.

#![allow(
    clippy::pedantic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    unreachable_pub,
    dead_code,
    reason = "test code"
)]

mod common;

use std::sync::Arc;

use common::*;
use scrim_llm::core::CoreEngine;
use scrim_llm::testing::{FakeUpstream, Fault, GuardMode, Scripted};
use scrim_llm::{
    Api, AuditEvent, BinaryPolicy, GuardRefusal, GuardVerdict, Refusal, RefusalReason, SecretRef,
};
use scrim_redact as rc;

const H: &[(&str, &str)] = &[
    ("content-type", "application/json"),
    ("x-api-key", "agent-key-for-tests"),
];

fn body(fx: &scrim_llm::testing::Fixture) -> String {
    format!(
        r#"{{"model":"m","messages":[{{"role":"user","content":"pw {}"}}]}}"#,
        fx.value("s0")
    )
}

async fn expect_refused(
    fx: Option<&scrim_llm::testing::Fixture>,
    path: &str,
    headers: &[(&str, &str)],
    req: String,
    status: u16,
    code: &str,
    tweak: impl FnOnce(&mut scrim_llm::ProxyConfig),
) -> (Reply, Vec<AuditEvent>) {
    let up = FakeUpstream::start(Scripted::json(200, "{}")).await;
    let h = start(fx, up, tweak).await;
    let r = send(&h, path, headers, req, false).await;
    assert_eq!(r.status, status, "{}", r.text());
    assert_eq!(r.headers[scrim_llm::ERROR_HEADER], code);
    assert!(
        h.upstream.received().is_empty(),
        "nothing may reach the upstream"
    );
    if let Some(fx) = fx {
        assert!(fx.leaks(&r.body).is_empty(), "error bodies carry no values");
    }
    (r, h.audit.events())
}

#[tokio::test(flavor = "multi_thread")]
async fn redactor_error() {
    let mut fx = fixture();
    let b = body(&fx);
    fx.redactor_fault = Fault::Error;
    let (r, ev) = expect_refused(
        Some(&fx),
        "/anthropic/v1/messages",
        H,
        b,
        422,
        "redactor_failed",
        |_| {},
    )
    .await;
    assert_eq!(r.json()["type"], "error");
    assert_eq!(r.json()["error"]["code"], "redactor_failed");
    assert!(matches!(
        ev[0],
        AuditEvent::Refused {
            reason: RefusalReason::RedactorFailed,
            ..
        }
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn guard_error_and_guard_refusal() {
    let mut fx = fixture();
    let b = body(&fx);
    fx.guard_fault = Fault::Error;
    expect_refused(
        Some(&fx),
        "/openai/v1/responses",
        H,
        b.clone(),
        422,
        "guard_failed",
        |_| {},
    )
    .await;

    let mut fx = fixture();
    let b = body(&fx);
    fx.redactor_misses = vec!["s0".into()];
    fx.guard_mode = GuardMode::Refuse;
    let (r, ev) = expect_refused(
        Some(&fx),
        "/openai/v1/chat/completions",
        H,
        b,
        422,
        "guard_refused",
        |_| {},
    )
    .await;
    assert_eq!(
        r.json()["error"]["code"],
        "guard_refused",
        "OpenAI error shape"
    );
    let msg = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(
        msg.contains(": a value was still present after repair; references: s0; next step: "),
        "{msg}"
    );
    match &ev[0] {
        AuditEvent::Refused {
            reason,
            refs,
            guard,
            ..
        } => {
            assert_eq!(*reason, RefusalReason::GuardRefused);
            assert_eq!(refs, &vec![SecretRef::new("s0")]);
            assert_eq!(*guard, Some(GuardRefusal::StillPresent));
        }
        e => panic!("unexpected {e:?}"),
    }
}

/// Past the guard's limit with `on-limit: repair`, the first request is sent repaired and
/// reported degraded with every new place counted, and the same body sent again counts none.
/// The places are counted once, by the check of the body with its protocol tokens hidden.
#[test]
fn repairs_past_the_limit_are_counted_once() {
    const REF: &str = "project://eltpostgres/docker-compose.yml#POSTGRES_PASSWORD";
    let value = scrim_llm::testing::random_value("pg_");
    let keyring = Arc::new(rc::Keyring::new(
        rc::PlaceholderKey::new(1, &[7u8; 32]).unwrap(),
    ));
    let core = rc::Snapshot::build(
        vec![rc::Entry::new(
            0,
            rc::RefSlug::new("pg").unwrap(),
            rc::ValueClass::Credential,
            rc::SecretValue::from_slice(value.as_bytes()),
        )],
        keyring,
        &rc::Config {
            guard_max_repairs: 4,
            guard_on_limit: rc::OnLimit::Repair,
            ..rc::Config::default()
        },
    )
    .unwrap();
    let core = CoreEngine::new(Arc::new(core), [(rc::EntryId(0), SecretRef::new(REF))]);
    let mut fx = fixture();
    fx.redactor_misses = vec!["s0".into(), "s1".into(), "s2".into()];
    let mut snap = fx.snapshot();
    snap.guard = core.redaction().guard;
    let variants = [
        value.clone(),
        value.to_uppercase(),
        value.to_lowercase(),
        value.to_uppercase(),
        value.clone(),
    ];
    let pad = "ordinary words of a conversation. ".repeat(200);
    let text = format!("{pad}{}{pad}", variants.join(" and "));
    let req = serde_json::json!({"model": "m", "messages": [{"role": "user", "content": text}]})
        .to_string();
    let first = scrim_llm::outgoing::prepare(&snap, Api::AnthropicMessages, req.as_bytes())
        .expect("sent repaired");
    let d = first.degraded.expect("reported degraded");
    assert_eq!((d.repairs, d.limit, d.withheld), (5, 4, 0));
    assert!(
        !String::from_utf8_lossy(&first.body)
            .to_lowercase()
            .contains(&value.to_lowercase())
    );
    let again = scrim_llm::outgoing::prepare(&snap, Api::AnthropicMessages, req.as_bytes())
        .expect("sent repaired");
    assert_eq!(again.degraded, None);
    assert_eq!(again.body, first.body);
}

/// The production guard (scrim-redact) behind a redactor that misses a value written in many
/// cases: the guard needs more repairs than its limit, and `redaction.guard.on-limit` is
/// `refuse`. The 422 says so in plain words, with the count, the limit, the reference and a next
/// step, in every provider's error shape; the audit event carries the same; no body holds any
/// case variant of the value.
#[tokio::test(flavor = "multi_thread")]
async fn too_many_repairs_names_reason_and_refs() {
    const REF: &str = "project://eltpostgres/docker-compose.yml#POSTGRES_PASSWORD";
    let value = scrim_llm::testing::random_value("pg_");
    let keyring = Arc::new(rc::Keyring::new(
        rc::PlaceholderKey::new(1, &[7u8; 32]).unwrap(),
    ));
    let core = rc::Snapshot::build(
        vec![rc::Entry::new(
            0,
            rc::RefSlug::new("pg").unwrap(),
            rc::ValueClass::Credential,
            rc::SecretValue::from_slice(value.as_bytes()),
        )],
        keyring,
        &rc::Config {
            guard_max_repairs: 4,
            guard_on_limit: rc::OnLimit::Refuse,
            ..rc::Config::default()
        },
    )
    .unwrap();
    let core = CoreEngine::new(Arc::new(core), [(rc::EntryId(0), SecretRef::new(REF))]);

    // The fake redactor knows nothing (it misses every case variant); the guard is the real one.
    let mut fx = fixture();
    fx.redactor_misses = vec!["s0".into(), "s1".into(), "s2".into()];
    let mut snap = fx.snapshot();
    snap.guard = core.redaction().guard;
    let variants = [
        value.clone(),
        value.to_uppercase(),
        value.to_lowercase(),
        value.to_uppercase(),
        value.clone(),
    ];
    let text = variants.join(" and ");
    let req = serde_json::json!({"model": "m", "messages": [{"role": "user", "content": text}]})
        .to_string();
    let leaked = |body: &[u8]| {
        let b = String::from_utf8_lossy(body).to_lowercase();
        b.contains(&value.to_lowercase())
    };

    for (path, field) in [
        ("/anthropic/v1/messages", "/error/message"),
        ("/openai/v1/chat/completions", "/error/message"),
        ("/openai/v1/responses", "/error/message"),
    ] {
        let up = FakeUpstream::start(Scripted::json(200, "{}")).await;
        let h = start(Some(&fx), up, |_| {}).await;
        h.cell.store(snap.clone());
        let r = send(&h, path, H, req.clone(), false).await;
        assert_eq!(r.status, 422, "{}", r.text());
        assert_eq!(r.headers[scrim_llm::ERROR_HEADER], "guard_refused");
        assert!(
            h.upstream.received().is_empty(),
            "nothing reaches the upstream"
        );
        assert!(!leaked(&r.body), "{path}: the body holds the value");
        let msg = r
            .json()
            .pointer(field)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            msg,
            format!(
                "scrim: redaction failed, the request still contained a secret value: too many \
                 places needed repair (5, limit 4); references: {REF}; next step: start a new \
                 conversation, or remove the text that repeats this value \
                 (redaction.guard.on-limit repair sends such requests repaired); see \
                 docs/troubleshooting.md in the scrim repository"
            ),
            "{path}"
        );
        match &h.audit.events()[..] {
            [
                AuditEvent::Refused {
                    reason: RefusalReason::GuardRefused,
                    refs,
                    guard,
                    ..
                },
            ] => {
                assert_eq!(refs, &vec![SecretRef::new(REF)]);
                assert_eq!(
                    *guard,
                    Some(GuardRefusal::TooManyRepairs {
                        needed: 5,
                        limit: 4
                    })
                );
            }
            e => panic!("unexpected {e:?}"),
        }
    }

    // Gemini's google.rpc.Status shape and the WebSocket error event, from the same refusal.
    let verdict = core.redaction().guard.check(text.as_bytes()).unwrap();
    let GuardVerdict::Refused { refs, why } = verdict else {
        panic!("not refused: {verdict:?}");
    };
    let refusal = Refusal::guard_refused(refs, why);
    let gemini = refusal.to_response(Api::Gemini);
    assert!(!leaked(gemini.body()));
    let v: serde_json::Value = serde_json::from_slice(gemini.body()).unwrap();
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("too many places needed repair (5, limit 4)"),
        "{msg}"
    );
    assert!(msg.contains(REF), "{msg}");
    let ev = refusal.ws_event();
    assert!(!leaked(ev.as_bytes()));
    assert!(
        ev.contains("too many places needed repair (5, limit 4)"),
        "{ev}"
    );
}

/// A refusal names a few references and counts the rest.
#[test]
fn refusal_caps_the_references_it_names() {
    let refs = (0..5)
        .map(|i| SecretRef::new(format!("bao://kv/r{i}#v")))
        .collect();
    let r = Refusal::guard_refused(refs, GuardRefusal::StillPresent);
    let v: serde_json::Value =
        serde_json::from_slice(r.to_response(Api::AnthropicMessages).body()).unwrap();
    let msg = v["error"]["message"].as_str().unwrap();
    assert!(
        msg.contains("references: bao://kv/r0#v, bao://kv/r1#v, bao://kv/r2#v and 2 more;"),
        "{msg}"
    );
    assert!(!msg.contains("r3"), "{msg}");
    assert_eq!(
        r.refs_joined().split(',').count(),
        5,
        "logs and audit keep them all"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn guard_repair_is_forwarded_and_audited() {
    let mut fx = fixture();
    let b = body(&fx);
    fx.redactor_misses = vec!["s0".into()];
    let up = FakeUpstream::start(Scripted::json(200, "{}")).await;
    let h = start(Some(&fx), up, |_| {}).await;
    assert_eq!(
        send(&h, "/anthropic/v1/messages", H, b, false).await.status,
        200
    );
    assert!(fx.leaks(&h.upstream.received()[0].body).is_empty());
    assert!(
        matches!(&h.audit.events()[0], AuditEvent::Forwarded { guard_repaired, .. } if guard_repaired == &vec![SecretRef::new("s0")])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_bodies() {
    let fx = fixture();
    let v = fx.value("s0");
    for bad in [
        format!("{{\"model\":\"m\",\"messages\":[{{\"content\":\"{v}\"}}"),
        format!("{{\"messages\":\"{v}\",}}"),
        "[1,2]".to_string(),
        format!(
            "{{\"messages\":[{{\"content\":[{{\"type\":\"thinking\",\"type\":\"text\",\"thinking\":\"{v}\"}}]}}]}}"
        ),
        String::from_utf8_lossy(b"{\"a\":\"\xff\"}")
            .into_owned()
            .replace('\u{fffd}', "\u{1}"),
    ] {
        let (r, _) = expect_refused(
            Some(&fx),
            "/anthropic/v1/messages",
            H,
            bad,
            422,
            "malformed_body",
            |_| {},
        )
        .await;
        assert!(!r.text().contains(&v));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn not_ready_until_snapshot_and_then_served() {
    let fx = fixture();
    let up = FakeUpstream::start(Scripted::json(200, "{}")).await;
    let h = start(None, up, |_| {}).await;
    let r = send(&h, "/anthropic/v1/messages", H, body(&fx), false).await;
    assert_eq!(r.status, 503);
    assert_eq!(r.headers["retry-after"], "1");
    assert_eq!(r.headers[scrim_llm::ERROR_HEADER], "not_ready");
    assert!(h.upstream.received().is_empty());
    h.cell.store(fx.snapshot());
    assert_eq!(
        send(&h, "/anthropic/v1/messages", H, body(&fx), false)
            .await
            .status,
        200
    );
    h.cell.clear();
    assert_eq!(
        send(&h, "/anthropic/v1/messages", H, body(&fx), false)
            .await
            .status,
        503
    );
    assert_eq!(h.upstream.received().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_route() {
    let fx = fixture();
    expect_refused(
        Some(&fx),
        "/v1/messages",
        H,
        body(&fx),
        404,
        "no_route",
        |_| {},
    )
    .await;
    expect_refused(
        Some(&fx),
        "/anthropicx/v1/messages",
        H,
        body(&fx),
        404,
        "no_route",
        |_| {},
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_block_policy_names_content_type() {
    let mut fx = fixture();
    fx.binary = BinaryPolicy::Block;
    let b = read_fixture("anthropic/claude_code_request.json");
    let (r, _) = expect_refused(
        Some(&fx),
        "/anthropic/v1/messages",
        H,
        fill(&b, &fx),
        422,
        "unscannable_content",
        |_| {},
    )
    .await;
    assert!(
        r.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("image/png")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn compressed_and_oversized_bodies() {
    let fx = fixture();
    let gz = [
        ("content-type", "application/json"),
        ("content-encoding", "gzip"),
    ];
    expect_refused(
        Some(&fx),
        "/anthropic/v1/messages",
        &gz,
        body(&fx),
        415,
        "unsupported_encoding",
        |_| {},
    )
    .await;
    expect_refused(
        Some(&fx),
        "/anthropic/v1/messages",
        H,
        body(&fx),
        413,
        "body_too_large",
        |c| {
            c.limits.max_request_body = 16;
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn large_bodies_offloaded_still_fail_closed() {
    let mut fx = fixture();
    let filler = "x".repeat(2 << 20);
    let b = format!(
        r#"{{"model":"m","messages":[{{"role":"user","content":"{filler} {}"}}]}}"#,
        fx.value("s0")
    );
    fx.redactor_fault = Fault::Error;
    expect_refused(
        Some(&fx),
        "/anthropic/v1/messages",
        H,
        b.clone(),
        422,
        "redactor_failed",
        |_| {},
    )
    .await;
    fx.redactor_fault = Fault::None;
    let up = FakeUpstream::start(Scripted::json(200, "{}")).await;
    let h = start(Some(&fx), up, |_| {}).await;
    assert_eq!(
        send(&h, "/anthropic/v1/messages", H, b, false).await.status,
        200
    );
    assert!(fx.leaks(&h.upstream.received()[0].body).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_down_is_a_documented_error() {
    let fx = fixture();
    // Held until the end of the test so the port cannot be reused by a parallel test's listener.
    let (_dead, addr) = refusing_addr();
    let url = format!("http://{addr}");
    let up = FakeUpstream::start(Scripted::json(200, "{}")).await;
    let h = start(Some(&fx), up, |c| c.routes = routes_to(&url)).await;
    let r = send(&h, "/anthropic/v1/messages", H, body(&fx), false).await;
    assert_eq!(r.status, 502, "{}", r.text());
    assert_eq!(r.headers[scrim_llm::ERROR_HEADER], "upstream_unavailable");
    assert!(fx.leaks(&r.body).is_empty(), "error bodies carry no values");
}

/// A 1x1 greyscale PNG with a tEXt chunk holding `text`.
fn png_with_text(text: &[u8]) -> Vec<u8> {
    fn chunk(out: &mut Vec<u8>, typ: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(typ);
        out.extend_from_slice(data);
        let mut h = crc32fast::Hasher::new();
        h.update(typ);
        h.update(data);
        out.extend_from_slice(&h.finalize().to_be_bytes());
    }
    let mut p = b"\x89PNG\r\n\x1a\n".to_vec();
    chunk(&mut p, b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]);
    let mut t = b"Comment\0".to_vec();
    t.extend_from_slice(text);
    chunk(&mut p, b"tEXt", &t);
    chunk(
        &mut p,
        b"IDAT",
        &[0x78, 0x9c, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01],
    );
    chunk(&mut p, b"IEND", &[]);
    p
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_scan_holds_back_an_image_with_a_secret_in_its_metadata() {
    use base64::Engine as _;
    let fx = fixture();
    assert_eq!(fx.binary, BinaryPolicy::Scan, "scan is the default");
    let png = png_with_text(format!("password: {}", fx.value("s0")).as_bytes());
    let b = format!(
        r#"{{"model":"m","messages":[{{"role":"user","content":[{{"type":"image","source":{{"type":"base64","media_type":"image/png","data":"{}"}}}},{{"type":"text","text":"what is this?"}}]}}]}}"#,
        base64::engine::general_purpose::STANDARD.encode(png)
    );
    let up = FakeUpstream::start(Scripted::json(200, "{}")).await;
    let h = start(Some(&fx), up, |_| {}).await;
    assert_eq!(
        send(&h, "/anthropic/v1/messages", H, b, false).await.status,
        200
    );
    let sent = &h.upstream.received()[0].body;
    assert!(fx.leaks(sent).is_empty());
    let v: serde_json::Value = serde_json::from_slice(sent).unwrap();
    let content = &v["messages"][0]["content"];
    assert_eq!(content[0]["type"], "text", "the image gave way to a note");
    assert!(
        content[0]["text"]
            .as_str()
            .unwrap()
            .starts_with("[scrim held back an image (image/png) here"),
        "{content}"
    );
    assert_eq!(content[1]["text"], "what is this?");
    match &h.audit.events()[0] {
        AuditEvent::Forwarded { refs, .. } => assert_eq!(refs, &vec![SecretRef::new("s0")]),
        e => panic!("unexpected {e:?}"),
    }
}

/// The reported case at the default limit: the production guard behind a redactor that misses
/// a value, and a body that needs 69 repairs. The request is sent, repaired: the upstream gets a
/// body with no form of the value, the guard finds it clean, nothing extra goes upstream (no
/// `x-scrim` header), and the audit records the forward and a degraded warning with the count
/// and the limit. Every resend is sent as the same bytes.
#[tokio::test(flavor = "multi_thread")]
async fn past_the_default_limit_the_request_is_sent_repaired() {
    const REF: &str = "project://forms/applicant.txt#NAME";
    let value = scrim_llm::testing::random_value("nm_");
    let keyring = Arc::new(rc::Keyring::new(
        rc::PlaceholderKey::new(1, &[7u8; 32]).unwrap(),
    ));
    let core = rc::Snapshot::build(
        vec![rc::Entry::new(
            0,
            rc::RefSlug::new("nm").unwrap(),
            rc::ValueClass::Credential,
            rc::SecretValue::from_slice(value.as_bytes()),
        )],
        keyring,
        &rc::Config::default(),
    )
    .unwrap();
    assert_eq!(core.guard().max_repairs(), 64);
    let core = CoreEngine::new(Arc::new(core), [(rc::EntryId(0), SecretRef::new(REF))]);
    let mut fx = fixture();
    fx.redactor_misses = vec!["s0".into(), "s1".into(), "s2".into()];
    let mut snap = fx.snapshot();
    snap.guard = core.redaction().guard;
    // 69 lines of a tool result, each with the value in some case.
    let page: String = (0..69)
        .map(|i| {
            let v = match i % 3 {
                0 => value.clone(),
                1 => value.to_uppercase(),
                _ => value.to_lowercase(),
            };
            format!("Page {i}   Applicant:   {v}      Ref: {i:05}\n")
        })
        .collect();
    let req = serde_json::json!({"model": "m", "messages": [
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": page}]}
    ]})
    .to_string();
    let leaked = |body: &[u8]| {
        String::from_utf8_lossy(body)
            .to_lowercase()
            .contains(&value.to_lowercase())
    };
    let up = FakeUpstream::start(Scripted::json(200, "{}")).await;
    let h = start(Some(&fx), up, |_| {}).await;
    h.cell.store(snap.clone());
    let mut sent = Vec::new();
    for _ in 0..2 {
        let r = send(&h, "/anthropic/v1/messages", H, req.clone(), false).await;
        assert_eq!(r.status, 200, "{}", r.text());
        assert!(!leaked(&r.body));
    }
    for got in h.upstream.received() {
        assert!(!leaked(&got.body), "the value reached the upstream");
        assert!(
            !got.headers
                .keys()
                .any(|k| k.as_str().starts_with("x-scrim")),
            "no scrim metadata goes upstream: {:?}",
            got.headers
        );
        let v: serde_json::Value = serde_json::from_slice(&got.body).expect("valid JSON");
        assert_eq!(v["messages"][0]["content"][0]["type"], "tool_result");
        assert!(matches!(
            core.redaction().guard.check(&got.body).unwrap(),
            GuardVerdict::Clean
        ));
        sent.push(got.body);
    }
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1], "a resend is sent as the same bytes");
    let events = h.audit.events();
    let degraded: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            AuditEvent::GuardDegraded {
                repairs,
                limit,
                withheld,
                refs,
                ..
            } => Some((*repairs, *limit, *withheld, refs.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        degraded[0],
        (69, 64, 0, vec![SecretRef::new(REF)]),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .all(|e| !matches!(e, AuditEvent::Refused { .. })),
        "{events:?}"
    );
}
