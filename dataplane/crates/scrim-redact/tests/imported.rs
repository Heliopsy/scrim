//! Imported detection rules (gitleaks-format rules the control plane loaded).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::pedantic,
    unreachable_pub,
    missing_docs
)]

mod common;

use std::sync::Arc;

use common::fixtures::{BASE62, Rng};
use scrim_redact::*;

/// A synthetic token: `prefix` and `n` generated base62 characters. Never a real one.
fn token(seed: u64, prefix: &str, n: usize) -> String {
    format!("{prefix}{}", Rng::new(seed).string(BASE62, n))
}

fn rule(id: &str, regex: &str) -> ImportedRuleSpec {
    ImportedRuleSpec {
        id: id.into(),
        regex: regex.into(),
        ..Default::default()
    }
}

fn snapshot_with(
    rules: Vec<ImportedRuleSpec>,
    global: Vec<AllowlistSpec>,
) -> (Snapshot, Arc<ImportedRules>) {
    let imported = Arc::new(ImportedRules::compile(rules, &global));
    let cfg = Config {
        detectors: DetectorConfig {
            imported: Some(imported.clone()),
            ..Default::default()
        },
        ..Config::default()
    };
    (
        Snapshot::build(vec![], common::keyring(), &cfg).unwrap(),
        imported,
    )
}

/// The output and the detections, rule and replaced text.
fn run(s: &Snapshot, text: &str) -> (String, Vec<(String, String)>) {
    let mut hits = Vec::new();
    let mut out = Vec::new();
    s.redactor()
        .redact_with(text.as_bytes(), &mut out, &mut |h| {
            if let Hit::Detected { rule, start, end } = h {
                hits.push((rule.to_owned(), text[start..end].to_owned()));
            }
        })
        .unwrap();
    (String::from_utf8(out).unwrap(), hits)
}

const ACME: &str = r"acme_[A-Za-z0-9]{32}";

#[test]
fn imported_rule_redacts() {
    let (s, imp) = snapshot_with(vec![rule("acme-token", ACME)], vec![]);
    assert_eq!(imp.loaded(), 1);
    assert!(imp.skipped().is_empty());
    let tok = token(1, "acme_", 32);
    let text = format!(r#"{{"text":"deploy with {tok} please"}}"#);
    let (out, hits) = run(&s, &text);
    assert!(!out.contains(&tok), "token survived: {out}");
    assert!(
        out.contains("scrim:det-acme-token:"),
        "no det-acme-token placeholder: {out}"
    );
    assert_eq!(hits, vec![("acme-token".to_owned(), tok)]);
    // The guarded path too.
    let mut ws = Workspace::new();
    let sent = s.protect(text.as_bytes(), &mut ws).unwrap();
    assert!(!String::from_utf8_lossy(sent.bytes).contains("acme_"));
}

#[test]
fn without_imported_rules_output_is_unchanged() {
    let tok = token(2, "acme_", 32);
    let text = format!(r#"{{"text":"deploy with {tok}"}}"#);
    let plain = Snapshot::build(vec![], common::keyring(), &Config::default()).unwrap();
    let (out, hits) = run(&plain, &text);
    assert_eq!(out, text);
    assert!(hits.is_empty());
    // An empty set changes nothing either.
    let (s, _) = snapshot_with(vec![], vec![]);
    assert_eq!(run(&s, &text).0, text);
}

#[test]
fn group_switch_turns_imported_rules_off() {
    let imported = Arc::new(ImportedRules::compile(vec![rule("acme-token", ACME)], &[]));
    let cfg = Config {
        detectors: DetectorConfig {
            rules_enabled: false,
            imported: Some(imported),
            ..Default::default()
        },
        ..Config::default()
    };
    let s = Snapshot::build(vec![], common::keyring(), &cfg).unwrap();
    let text = format!("x {} y", token(3, "acme_", 32));
    assert_eq!(run(&s, &text).0, text);
}

#[test]
fn builtin_rule_keeps_priority() {
    let gh = token(4, "ghp_", 36);
    let (s, _) = snapshot_with(
        vec![rule("my-github", r"gh[pousr]_[A-Za-z0-9]{36}")],
        vec![],
    );
    let (_, hits) = run(&s, &format!("token {gh} end"));
    assert_eq!(hits, vec![("github-token".to_owned(), gh)]);
}

#[test]
fn secret_group_and_first_non_empty_group() {
    let v = token(5, "", 24);
    let text = format!(r#"acme_key = "{v}""#);
    // Explicit group 2.
    let mut r = rule("acme-key", r#"(acme)_key\s*=\s*"([A-Za-z0-9]{24})""#);
    r.secret_group = 2;
    let (s, _) = snapshot_with(vec![r], vec![]);
    let (out, hits) = run(&s, &text);
    assert_eq!(hits, vec![("acme-key".to_owned(), v.clone())]);
    assert!(out.starts_with(r#"acme_key = ""#), "{out}");
    // No secret group: the first non-empty group, as gitleaks does.
    let (s, _) = snapshot_with(
        vec![rule("acme-key", r#"acme_key\s*=\s*"()([A-Za-z0-9]{24})""#)],
        vec![],
    );
    assert_eq!(run(&s, &text).1, vec![("acme-key".to_owned(), v)]);
}

#[test]
fn entropy_bound_drops_low_entropy_secrets() {
    let mut r = rule("acme-token", ACME);
    r.entropy = 3.0;
    let (s, _) = snapshot_with(vec![r], vec![]);
    let low = format!("acme_{}", "ab".repeat(16));
    assert!(run(&s, &format!("x {low} y")).1.is_empty());
    let high = token(6, "acme_", 32);
    assert_eq!(run(&s, &format!("x {high} y")).1.len(), 1);
}

#[test]
fn generic_rules_need_a_digit() {
    let mut r = rule("generic-api-key", r"key=([A-Za-z0-9]{20,})");
    r.entropy = 1.0;
    let (s, _) = snapshot_with(vec![r], vec![]);
    // Letters only, then the same with a digit, both built here.
    let letters: String = ('a'..='z')
        .zip('A'..='Z')
        .flat_map(|(l, u)| [u, l])
        .take(24)
        .collect();
    assert!(run(&s, &format!("key={letters}")).1.is_empty());
    assert_eq!(run(&s, &format!("key={}7", &letters[..23])).1.len(), 1);
}

#[test]
fn keywords_gate_the_rule() {
    let mut r = rule("acme-token", r"[A-Za-z0-9]{32}");
    r.keywords = vec!["acme".into()];
    let (s, _) = snapshot_with(vec![r], vec![]);
    let v = token(7, "", 32);
    assert!(run(&s, &format!("nothing here {v}")).1.is_empty());
    // Any ASCII case.
    assert_eq!(run(&s, &format!("ACME key {v}")).1.len(), 1);
}

#[test]
fn rule_allowlists() {
    let tok = format!("acme_{}EXAMPLE", token(8, "", 25));
    // Stopword, any case, against the secret.
    let mut r = rule("acme-token", ACME);
    r.allowlists = vec![AllowlistSpec {
        stopwords: vec!["example".into()],
        ..Default::default()
    }];
    let (s, _) = snapshot_with(vec![r], vec![]);
    assert!(run(&s, &format!("x {tok} y")).1.is_empty());
    // Regex against the line.
    let mut r = rule("acme-token", ACME);
    r.allowlists = vec![AllowlistSpec {
        regexes: vec![r"(?i)test fixture".into()],
        target: AllowlistTarget::Line,
        ..Default::default()
    }];
    let (s, _) = snapshot_with(vec![r], vec![]);
    let t2 = token(9, "acme_", 32);
    assert!(run(&s, &format!("Test Fixture: {t2}\nnext")).1.is_empty());
    assert_eq!(run(&s, &format!("line one\n{t2} on line two")).1.len(), 1);
    // AND: both checks must hold.
    let mut r = rule("acme-token", ACME);
    r.allowlists = vec![AllowlistSpec {
        regexes: vec![r"^acme_".into()],
        stopwords: vec!["zzzzzz".into()],
        match_all: true,
        ..Default::default()
    }];
    let (s, _) = snapshot_with(vec![r], vec![]);
    assert_eq!(run(&s, &format!("x {t2} y")).1.len(), 1);
}

#[test]
fn global_allowlist_targets_rules() {
    let t = token(10, "acme_", 32);
    let u = token(11, "beta_", 32);
    let global = vec![AllowlistSpec {
        regexes: vec![r"^(acme|beta)_".into()],
        rules: vec!["acme-token".into()],
        ..Default::default()
    }];
    let (s, _) = snapshot_with(
        vec![
            rule("acme-token", ACME),
            rule("beta-token", r"beta_[A-Za-z0-9]{32}"),
        ],
        global,
    );
    let (_, hits) = run(&s, &format!("{t} and {u}"));
    assert_eq!(hits, vec![("beta-token".to_owned(), u)]);
}

#[test]
fn unsupported_and_pathological_rules_are_skipped() {
    let (s, imp) = snapshot_with(
        vec![
            rule("look", r"acme_(?=[a-z])[a-z]{8}"),
            rule("backref", r"(a)\1"),
            rule("huge", r"(?:\w{1,300}){1,300}"),
            rule("acme-token", ACME),
        ],
        vec![],
    );
    assert_eq!(imp.loaded(), 1);
    let reasons: Vec<(&str, &str)> = imp
        .skipped()
        .iter()
        .map(|k| (k.id.as_str(), k.reason.as_str()))
        .collect();
    assert_eq!(reasons.len(), 3, "{reasons:?}");
    assert!(
        reasons
            .iter()
            .any(|(id, why)| *id == "look" && why.contains("lookaround")),
        "{reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .any(|(id, why)| *id == "backref" && why.contains("backreference")),
        "{reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .any(|(id, why)| *id == "huge" && why.contains("too large")),
        "{reasons:?}"
    );
    let tok = token(12, "acme_", 32);
    assert_eq!(run(&s, &format!("x {tok}")).1.len(), 1);
}

#[test]
fn overlapping_imported_matches_take_the_leftmost_longest() {
    let tok = token(13, "acme_", 32);
    let (s, _) = snapshot_with(
        vec![
            rule("short", r"acme_[A-Za-z0-9]{8}"),
            rule("acme-token", ACME),
        ],
        vec![],
    );
    assert_eq!(
        run(&s, &format!("x {tok} y")).1,
        vec![("acme-token".to_owned(), tok)]
    );
}

#[test]
fn imported_rules_turn_the_segment_cache_off() {
    // A long conversation body, many `},{` cuts: redacted the same as a fresh snapshot would.
    let tok = token(14, "acme_", 32);
    let mut body = String::from("[");
    for i in 0..2000 {
        body.push_str(&format!(r#"{{"role":"user","content":"turn {i}"}},"#));
    }
    body.push_str(&format!(r#"{{"role":"user","content":"{tok}"}}]"#));
    let (s, _) = snapshot_with(vec![rule("acme-token", ACME)], vec![]);
    let mut out = Vec::new();
    for _ in 0..2 {
        out.clear();
        s.redactor()
            .redact_turn_with(body.as_bytes(), &mut out, &mut |_| {})
            .unwrap();
        assert!(!String::from_utf8_lossy(&out).contains(&tok));
    }
}

/// A placeholder already in the input (an earlier turn resent) is never matched again, so the
/// redaction of a resent conversation is the same bytes and the provider's prompt cache holds.
#[test]
fn placeholders_in_the_input_are_left_alone() {
    let (s, _) = snapshot_with(
        vec![rule(
            "generic-api-key",
            r"(?i)key\s*[:=]\s*([\w.=-]{10,150})",
        )],
        vec![],
    );
    let v = token(15, "", 24);
    let (once, hits) = run(&s, &format!("api key: {v} and key={v}"));
    assert_eq!(hits.len(), 2);
    assert!(!once.contains(&v), "{once}");
    let (twice, hits) = run(&s, &once);
    assert!(hits.is_empty(), "{hits:?}");
    assert_eq!(twice, once);
}
