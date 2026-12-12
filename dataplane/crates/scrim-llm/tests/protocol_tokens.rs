// SPDX-License-Identifier: AGPL-3.0-only

//! Ordinary agent requests with the production engine (scrim-redact): registered values that are
//! also protocol tokens or common words (`user`, `main`, `3000`), PDFs and screenshots, thinking
//! blocks and many tool call ids. The request must leave as valid JSON the provider accepts, with
//! its keys, roles, ids and model unchanged, and with no registered value in its content.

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

use base64::Engine as _;
use common::*;
use proptest::prelude::*;
use scrim_llm::core::CoreEngine;
use scrim_llm::outgoing::prepare;
use scrim_llm::testing::{FakePolicy, FakeUpstream, Scripted, random_value};
use scrim_llm::{Api, BinaryPolicy, SecretRef, Snapshot};
use scrim_redact as rc;
use serde_json::{Value, json};

const AUTH: &[(&str, &str)] = &[
    ("x-api-key", "agent-own-session-token"),
    ("content-type", "application/json"),
    ("anthropic-version", "2023-06-01"),
    ("user-agent", "claude-cli/2.1.0 (external, cli)"),
];

/// The registered values: three short ones that are everyday words, and a person's name.
struct Values {
    short: [&'static str; 3],
    name: String,
}

fn values() -> Values {
    Values {
        short: ["user", "main", "3000"],
        // A synthetic surname, generated per run.
        name: format!("Zq{}", random_value("")[..10].to_ascii_lowercase()),
    }
}

fn engine(v: &Values) -> (CoreEngine, Arc<rc::Snapshot>) {
    let keyring = Arc::new(rc::Keyring::new(
        rc::PlaceholderKey::new(1, &[7u8; 32]).unwrap(),
    ));
    let mut entries: Vec<rc::Entry> = v
        .short
        .iter()
        .enumerate()
        .map(|(i, s)| {
            rc::Entry::new(
                i as u64,
                rc::RefSlug::new(&format!("w{i}")).unwrap(),
                rc::ValueClass::Display,
                rc::SecretValue::from_slice(s.as_bytes()),
            )
        })
        .collect();
    entries.push(rc::Entry::new(
        9,
        rc::RefSlug::new("name").unwrap(),
        rc::ValueClass::Display,
        rc::SecretValue::from_slice(v.name.as_bytes()),
    ));
    let snap = Arc::new(rc::Snapshot::build(entries, keyring, &rc::Config::default()).unwrap());
    let refs = (0..3u64)
        .map(|i| (rc::EntryId(i), SecretRef::new(format!("kv/w#{i}"))))
        .chain([(rc::EntryId(9), SecretRef::new("kv/person#name"))]);
    (CoreEngine::new(Arc::clone(&snap), refs), snap)
}

fn snapshot(engine: &CoreEngine) -> Snapshot {
    engine.snapshot(1, Arc::new(FakePolicy::resolve_all()), BinaryPolicy::Scan)
}

/// A one-pixel PNG with `text` in a `tEXt` chunk.
fn png_with_text(text: &[u8]) -> Vec<u8> {
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let mut c = kind.to_vec();
        c.extend_from_slice(data);
        out.extend_from_slice(&c);
        out.extend_from_slice(&crc32fast::hash(&c).to_be_bytes());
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

/// A one-page PDF whose content stream (Flate-compressed) shows `text`.
fn pdf_with_text(text: &str) -> Vec<u8> {
    use std::io::Write as _;
    let content = format!("BT /F1 12 Tf 72 720 Td ({text}) Tj ET");
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(content.as_bytes()).unwrap();
    let stream = z.finish().unwrap();
    let mut p = b"%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n".to_vec();
    p.extend_from_slice(b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n");
    p.extend_from_slice(b"3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R >> endobj\n");
    p.extend_from_slice(
        format!(
            "4 0 obj << /Length {} /Filter /FlateDecode >>\nstream\n",
            stream.len()
        )
        .as_bytes(),
    );
    p.extend_from_slice(&stream);
    p.extend_from_slice(b"\nendstream\nendobj\ntrailer << /Root 1 0 R >>\n%%EOF\n");
    p
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// A Claude Code style request: a PDF naming the person, a screenshot, thinking in an older
/// turn, `turns` tool calls whose ids hold the short values, and the short values throughout.
fn big_request(v: &Values, turns: usize) -> Value {
    let pdf = pdf_with_text(&format!("Invoice for {} due on the 3rd", v.name));
    let screenshot = png_with_text(b"Screenshot 1280x800");
    let mut messages = vec![json!({"role": "user", "content": [
        {"type": "text", "text": "Read the invoice, then run the server on port 3000 as user main."},
        {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": b64(&pdf)}},
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": b64(&screenshot)}},
    ]})];
    messages.push(json!({"role": "assistant", "content": [
        {"type": "thinking", "thinking": "The user wants the main branch on port 3000.", "signature": "RXVzZXJtYWluMzAwMHNpZ25lZA=="},
        {"type": "text", "text": "Starting."},
    ]}));
    for i in 0..turns {
        let id = format!("toolu_01{}{i:04}main3000user", ["Ab", "Cd"][i % 2]);
        messages.push(json!({"role": "assistant", "content": [
            {"type": "tool_use", "id": id, "name": "Bash", "input": {"command": format!("git checkout main && PORT=3000 npm start # {i}"), "description": "Start on 3000"}}
        ]}));
        messages.push(json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": id, "content": format!("Switched to branch 'main'\nlistening on :3000 as user {i}")}
        ]}));
    }
    json!({
        "model": "claude-opus-4-1",
        "max_tokens": 3000,
        "thinking": {"type": "enabled", "budget_tokens": 3000},
        "system": [{"type": "text", "text": "You are Claude Code. The user is in /home/user/main."}],
        "tools": [{"name": "Bash", "description": "Run a command as the user.", "input_schema": {
            "type": "object", "properties": {"command": {"type": "string"}, "description": {"type": "string"}, "user": {"type": "string", "enum": ["user", "main"]}},
            "required": ["command"]}}],
        "messages": messages,
    })
}

/// Every string of `v` and its keys, outside `skip` keys' values.
fn strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
        Value::Object(o) => o.iter().for_each(|(_, x)| strings(x, out)),
        _ => {}
    }
}

/// Whether `w` occurs in `s` as a whole word.
fn has_word(s: &str, w: &str) -> bool {
    s.match_indices(w).any(|(i, _)| {
        let b = s.as_bytes();
        let before = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        let after = b
            .get(i + w.len())
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        before && after
    })
}

/// The protocol skeleton of a request: keys, roles, types, ids, names, model, numbers.
fn skeleton(v: &Value) -> Value {
    match v {
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, x)| {
                    let keep = matches!(
                        k.as_str(),
                        "role" | "type" | "id" | "tool_use_id" | "name" | "model" | "media_type"
                    );
                    let x = match x {
                        Value::String(_) if keep => x.clone(),
                        Value::String(_) => Value::Null,
                        _ => skeleton(x),
                    };
                    (k.clone(), x)
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(skeleton).collect()),
        Value::String(_) => Value::Null,
        x => x.clone(),
    }
}

#[test]
fn a_claude_code_request_leaves_valid_with_its_protocol_unchanged() {
    let v = values();
    let (engine, _) = engine(&v);
    let snap = snapshot(&engine);
    let req = big_request(&v, 1000);
    let body = serde_json::to_vec(&req).unwrap();
    let out = prepare(&snap, Api::AnthropicMessages, &body).expect("no refusal");
    let sent: Value = serde_json::from_slice(&out.body).expect("valid JSON");

    // The PDF gave way to its text, redacted; the clean screenshot left unchanged.
    let first = &sent["messages"][0]["content"];
    assert_eq!(first[1]["type"], "text", "{}", first[1]);
    let pdf_text = first[1]["text"].as_str().unwrap();
    assert!(
        pdf_text.starts_with("[scrim sent the text of a PDF document here"),
        "{pdf_text}"
    );
    assert!(pdf_text.contains("\u{27e6}scrim:name:"), "{pdf_text}");
    assert_eq!(
        first[2], req["messages"][0]["content"][2],
        "screenshot unchanged"
    );
    // The old turn's thinking held no long value: byte for byte, signature included.
    assert_eq!(sent["messages"][1], req["messages"][1]);

    // Everything else is the same request with its content redacted.
    let mut want = req.clone();
    want["messages"][0]["content"][1] = first[1].clone();
    assert_eq!(skeleton(&sent), skeleton(&want));
    assert_eq!(
        sent["tools"][0]["input_schema"],
        req["tools"][0]["input_schema"]
    );

    // No registered value is left in the content.
    let mut all = Vec::new();
    for (i, m) in sent["messages"].as_array().unwrap().iter().enumerate() {
        if i == 1 {
            continue; // the thinking turn, checked above
        }
        for b in m["content"].as_array().unwrap() {
            for k in ["text", "content", "input"] {
                strings(&b[k], &mut all);
            }
        }
    }
    strings(&sent["system"], &mut all);
    for s in &all {
        assert!(!s.contains(&v.name), "{s}");
        for w in v.short {
            assert!(!has_word(s, w), "{w} in {s}");
        }
    }
    assert!(
        out.report.replacements > 3000,
        "{}",
        out.report.replacements
    );

    // The same request again: the same bytes, from verdicts cached by hash (the PDF, the
    // screenshot, the thinking block).
    let cached = snap.redactor.verdicts().unwrap().len();
    assert_eq!(cached, 3);
    let again = prepare(&snap, Api::AnthropicMessages, &body).unwrap();
    assert_eq!(again.body, out.body);
    assert_eq!(snap.redactor.verdicts().unwrap().len(), cached);
}

#[test]
fn a_short_value_in_a_pdf_or_image_text_is_found() {
    // A seven-byte surname (below min_length) in the PDF's text and an image comment.
    let mut v = values();
    v.name = format!("Zq{}", random_value("")[..5].to_ascii_lowercase());
    assert_eq!(v.name.len(), 7);
    let (engine, _) = engine(&v);
    let snap = snapshot(&engine);
    let pdf = pdf_with_text(&format!("Invoice for {} due soon", v.name));
    let png = png_with_text(format!("Author: {}", v.name).as_bytes());
    let req = json!({"model": "m", "max_tokens": 10, "messages": [{"role": "user", "content": [
        {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": b64(&pdf)}},
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": b64(&png)}},
        {"type": "text", "text": "summarise"},
    ]}]});
    let out = prepare(
        &snap,
        Api::AnthropicMessages,
        &serde_json::to_vec(&req).unwrap(),
    )
    .unwrap();
    let sent: Value = serde_json::from_slice(&out.body).unwrap();
    let c = &sent["messages"][0]["content"];
    assert_eq!(
        c[0]["type"], "text",
        "the PDF gave way to its text: {}",
        c[0]
    );
    let text = c[0]["text"].as_str().unwrap();
    assert!(text.contains("Invoice for \u{27e6}scrim:name:"), "{text}");
    assert!(!text.contains(&v.name), "{text}");
    assert_eq!(
        c[1]["type"], "text",
        "the image gave way to a note: {}",
        c[1]
    );
    assert!(
        c[1]["text"]
            .as_str()
            .unwrap()
            .starts_with("[scrim held back an image")
    );
    assert!(
        !String::from_utf8_lossy(&out.body).contains("JVBER"),
        "no PDF bytes left"
    );

    // A clean screenshot leaves unchanged: its bytes are not checked for short values.
    let clean = png_with_text(b"Screenshot 1280x800");
    let req = json!({"model": "m", "max_tokens": 10, "messages": [{"role": "user", "content": [
        {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": b64(&clean)}}]}]});
    let out = prepare(
        &snap,
        Api::AnthropicMessages,
        &serde_json::to_vec(&req).unwrap(),
    )
    .unwrap();
    let sent: Value = serde_json::from_slice(&out.body).unwrap();
    assert_eq!(sent, req);
}

#[tokio::test(flavor = "multi_thread")]
async fn through_the_proxy() {
    let v = values();
    let (engine, _) = engine(&v);
    let up = FakeUpstream::start(Scripted::json(200, r#"{"type":"message","content":[]}"#)).await;
    let h = start(None, up, |_| {}).await;
    h.cell.store(snapshot(&engine));
    let body = serde_json::to_vec(&big_request(&v, 1000)).unwrap();
    let r = send(&h, "/anthropic/v1/messages", AUTH, body, false).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let got = &h.upstream.received()[0];
    let sent: Value = serde_json::from_slice(&got.body).expect("valid JSON");
    assert_eq!(sent["model"], "claude-opus-4-1");
    assert_eq!(
        got.headers["user-agent"],
        "claude-cli/2.1.0 (external, cli)"
    );
    let text = String::from_utf8_lossy(&got.body);
    assert!(!text.contains(&v.name));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    /// Ids, roles, names and numbers built from the registered words survive; the result is
    /// valid JSON with the same skeleton.
    #[test]
    fn ids_and_roles_survive(
        parts in prop::collection::vec(
            (prop::sample::select(vec!["user", "main", "3000", "x", "_", "-", "01", "Ab"]), 1..6usize),
            1..12,
        ),
        texts in prop::collection::vec(
            prop::collection::vec(prop::sample::select(vec!["user", "main", "3000", " ", "a", "\n", "\"", ":", "/"]), 0..10),
            1..12,
        ),
        number in prop::sample::select(vec![3000u64, 30001, 13000, 1]),
    ) {
        let v = values();
        let (engine, _) = engine(&v);
        let snap = snapshot(&engine);
        let mut messages = Vec::new();
        for (i, ((p, n), t)) in parts.iter().zip(texts.iter().cycle()).enumerate() {
            let id = format!("toolu_{}{i}", p.repeat(*n));
            let text: String = t.concat();
            messages.push(json!({"role": "assistant", "content": [
                {"type": "tool_use", "id": id, "name": format!("{p}_tool"), "input": {"n": number, "s": text}}]}));
            messages.push(json!({"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": id, "content": text}]}));
        }
        let req = json!({"model": "main", "max_tokens": number, "metadata": {"user_id": "user"}, "messages": messages});
        let out = prepare(&snap, Api::AnthropicMessages, &serde_json::to_vec(&req).unwrap()).unwrap();
        let sent: Value = serde_json::from_slice(&out.body).expect("valid JSON");
        prop_assert_eq!(skeleton(&sent), skeleton(&req));
        for m in sent["messages"].as_array().unwrap() {
            let b = &m["content"][0];
            let s = b["content"].as_str().or(b["input"]["s"].as_str()).unwrap();
            for w in v.short {
                prop_assert!(!has_word(s, w), "{} in {:?}", w, s);
            }
        }
    }
}
