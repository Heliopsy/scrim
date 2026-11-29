// SPDX-License-Identifier: AGPL-3.0-only

//! The workload both performance benches run: the redaction benchmark's secret sets and request
//! bodies (`scrim-redact/testdata/fixtures.rs`), an agent's next turn, a Claude Code style
//! conversation and an Anthropic stream, all generated from fixed seeds so every run, and every
//! build compared with another, measures the same bytes.
//!
//! `hot_paths` (the pull request comparison) and `latency_report` (the absolute numbers each
//! release publishes) include this module; each uses part of it.

#![allow(dead_code, reason = "shared by two benches, each using part of it")]

#[path = "../../../scrim-redact/testdata/fixtures.rs"]
pub mod fixtures;

use std::fmt::Write as _;
use std::sync::Arc;

use scrim_llm::core::CoreEngine;
use scrim_llm::engine::{
    BinaryPolicy, RestoreDecision, RestorePolicy, RestoreSite, SecretRef, Snapshot, ValueClass,
};
use scrim_redact as rc;
use serde_json::{Value, json};

/// Deterministic xorshift, so fixtures have the same shape on every run.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub(crate) fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

pub(crate) const WORDS: &[&str] = &[
    "const", "let", "return", "error", "config", "deploy", "func", "value", "the", "user", "file",
    "path", "read", "write", "test", "build", "server", "client", "token", "request", "fn", "impl",
    "match", "string", "result",
];

pub(crate) fn prose(rng: &mut Rng, bytes: usize) -> String {
    let mut s = String::with_capacity(bytes + 16);
    while s.len() < bytes {
        s.push_str(WORDS[rng.below(WORDS.len())]);
        s.push(if rng.below(12) == 0 { '\n' } else { ' ' });
    }
    s
}

/// A Claude Code style conversation of about `size` bytes, with a thinking block (a verbatim
/// span) per turn. With `values`, one of them is embedded in every ~4 KB tool result.
pub(crate) fn anthropic_body(values: &[String], rng: &mut Rng, size: usize) -> Vec<u8> {
    let mut messages = Vec::new();
    let mut total = 0;
    let mut turn = 0;
    while total < size {
        let mut out = prose(rng, 4096.min(size - total + 64));
        if !values.is_empty() {
            out.push_str(&values[rng.below(values.len())]);
        }
        total += out.len() + 200;
        let id = format!("toolu_{turn:08}");
        messages.push(json!({"role": "assistant", "content": [
            {"type": "thinking", "thinking": "Let me look at the file.", "signature": "EqQBCkgIARABGAIiQKsfY2s0bWVzaWduYXR1cmU="},
            {"type": "tool_use", "id": id, "name": "Read", "input": {"file_path": format!("/src/f{turn}.rs")}}
        ]}));
        messages.push(json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": id, "content": out}
        ]}));
        turn += 1;
    }
    serde_json::to_vec(&json!({
        "model": "claude-sonnet-4-5", "max_tokens": 32000, "stream": true,
        "system": [{"type": "text", "text": "You are Claude Code."}],
        "messages": messages,
    }))
    .unwrap()
}

/// An Anthropic stream of `events` events with one of `phs` in about one delta in five, split
/// into chunks at event boundaries and, for one event in four, inside the event.
pub(crate) fn stream_chunks(phs: &[String], rng: &mut Rng, events: usize) -> Vec<Vec<u8>> {
    let mut s = String::new();
    let mut n = 0;
    let mut index = 0;
    while n < events {
        let (start, dtype, field) = match rng.below(10) {
            0 => (
                r#"{"type":"thinking","thinking":"","signature":""}"#,
                "thinking_delta",
                "thinking",
            ),
            1 => (
                r#"{"type":"tool_use","id":"t","name":"Bash","input":{}}"#,
                "input_json_delta",
                "partial_json",
            ),
            _ => (r#"{"type":"text","text":""}"#, "text_delta", "text"),
        };
        let _ = write!(
            s,
            "event: content_block_start\ndata: {{\"type\":\"content_block_start\",\"index\":{index},\"content_block\":{start}}}\n\n"
        );
        n += 1;
        let deltas = 20 + rng.below(80);
        for d in 0..deltas {
            let len = 10 + rng.below(40);
            let mut t = prose(rng, len);
            if field == "partial_json" && d == 0 {
                t = format!("{{\"command\": \"{t}");
            }
            if rng.below(5) == 0 && !phs.is_empty() {
                t.push_str(&phs[rng.below(phs.len())]);
            }
            let v = serde_json::to_string(&t).unwrap();
            let _ = write!(
                s,
                "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":{index},\"delta\":{{\"type\":\"{dtype}\",\"{field}\":{v}}}}}\n\n"
            );
            n += 1;
        }
        let _ = write!(
            s,
            "event: content_block_stop\ndata: {{\"type\":\"content_block_stop\",\"index\":{index}}}\n\n"
        );
        n += 1;
        index += 1;
    }
    let b = s.into_bytes();
    let mut chunks = Vec::new();
    let mut pos = 0;
    while pos < b.len() {
        let end = b[pos..]
            .windows(2)
            .position(|w| w == b"\n\n")
            .map_or(b.len(), |p| pos + p + 2);
        if rng.below(4) == 0 && end - pos > 8 {
            let mid = pos + 1 + rng.below(end - pos - 1);
            chunks.push(b[pos..mid].to_vec());
            chunks.push(b[mid..end].to_vec());
        } else {
            chunks.push(b[pos..end].to_vec());
        }
        pos = end;
    }
    chunks
}

/// The redaction benchmark's secret set of `n` values (same seeds as `scrim-redact`'s bench).
pub(crate) fn secrets(n: usize) -> Vec<String> {
    fixtures::gen_secrets(20_261_120 + n as u64, n)
}

/// A core snapshot over `set`, built with the data plane's default configuration.
pub(crate) fn core(set: &[String], class: rc::ValueClass) -> Arc<rc::Snapshot> {
    let kr = Arc::new(rc::Keyring::new(
        rc::PlaceholderKey::new(1, &[0x5a; 32]).unwrap(),
    ));
    let entries = set
        .iter()
        .enumerate()
        .map(|(i, s)| {
            rc::Entry::new(
                i as u64,
                rc::RefSlug::new("secret").unwrap(),
                class,
                rc::SecretValue::from_slice(s.as_bytes()),
            )
        })
        .collect();
    Arc::new(rc::Snapshot::build(entries, kr, &rc::Config::default()).unwrap())
}

/// Resolves every placeholder the proxy offers, without recording anything.
pub(crate) struct ResolveAll;

impl RestorePolicy for ResolveAll {
    fn decide(&self, _: &RestoreSite<'_>, _: &SecretRef, _: ValueClass) -> RestoreDecision {
        RestoreDecision::Resolve
    }
}

/// The proxy's engine snapshot over `core`, as the data plane builds it.
pub(crate) fn engine(core: &Arc<rc::Snapshot>, n: usize) -> Snapshot {
    let refs = (0..n as u64).map(|i| (rc::EntryId(i), SecretRef::new(format!("bench#s{i}"))));
    CoreEngine::new(Arc::clone(core), refs).snapshot(1, Arc::new(ResolveAll), BinaryPolicy::Pass)
}

pub(crate) fn redact_bench_body(size: usize, n: usize, set: &[String], hits: bool) -> Vec<u8> {
    if hits {
        fixtures::gen_body(size as u64 + n as u64, size, set).0
    } else {
        fixtures::gen_body(size as u64, size, &[]).0
    }
}

/// Two consecutive requests of one conversation: turn N, about `size` bytes, and turn N+1,
/// which repeats it and adds one exchange (user text, assistant text and tool call, tool
/// result). As Claude Code sends them, the last content block of the last message carries the
/// `cache_control` marker, which moves to the new last message in turn N+1. Built from the
/// redaction benchmark's messages, with hits, and serialised compactly as SDKs do.
pub(crate) fn next_turn(n: usize, set: &[String], size: usize) -> (Vec<u8>, Vec<u8>) {
    let full = fixtures::gen_body(
        (size + (size >> 2)) as u64 + n as u64,
        size + (size >> 2),
        set,
    )
    .0;
    let mut doc: Value = serde_json::from_slice(&full).unwrap();
    let messages = doc["messages"].as_array().cloned().unwrap();
    let render = |doc: &mut Value, upto: usize| {
        let mut m = messages[..upto].to_vec();
        if let Some(last) = m
            .last_mut()
            .and_then(|x| x["content"].as_array_mut())
            .and_then(|c| c.last_mut())
        {
            last["cache_control"] = json!({"type": "ephemeral"});
        }
        doc["messages"] = Value::Array(m);
        serde_json::to_vec(doc).unwrap()
    };
    // Turn N ends with a tool result (a user message), like an agent loop's requests.
    let mut k = 3;
    while k + 3 <= messages.len() && render(&mut doc, k + 3).len() <= size {
        k += 3;
    }
    let prev = render(&mut doc, k);
    let next = render(&mut doc, (k + 3).min(messages.len()));
    (prev, next)
}
