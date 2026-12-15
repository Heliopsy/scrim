//! Redacting a valid JSON body leaves valid JSON: no replacement cuts a UTF-8 character or an
//! escape, whatever text surrounds the values.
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
use proptest::prelude::*;
use scrim_redact::*;

const PIECES: &[&str] = &[
    "Име",
    "ст",
    "с",
    "ПИН",
    "x",
    " ",
    "\n",
    "\"",
    "\\",
    "/",
    "😀",
    "é",
    "€",
    "0441",
    "1234",
    "d83d",
    "u0441",
    "\\u0441",
    "⟦",
    "⟧",
    "⟦scrim:s1:0129c6ff136715cd29⟧",
    ":",
    "=",
    "a",
    "A",
    "pass",
    "PASS",
    "Ivan",
    "ИВАН",
    "иван",
    "\t",
    "—",
    "№",
    "\u{a0}",
    "ab",
    "12",
];

fn piece() -> impl Strategy<Value = String> {
    prop::sample::select(PIECES).prop_map(str::to_owned)
}

fn value() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::collection::vec(prop::sample::select(b"0123456789abcdef".to_vec()), 1..6)
            .prop_map(|v| String::from_utf8(v).unwrap()),
        prop::collection::vec(piece(), 1..4).prop_map(|v| v.concat()),
        prop::sample::select(&["с", "Иван", "ИВАН", "é", "€", "1", "a", "x", "😀", "u0441"][..])
            .prop_map(str::to_owned),
    ]
}

fn check(values: &[String], text: &str, class: ValueClass) -> Result<(), TestCaseError> {
    // Values hold at least two letters or digits, or are one letter or digit, and no quote or
    // backslash (a value holding JSON syntax is a separate case).
    let refs: Vec<&[u8]> = values
        .iter()
        .filter(|v| {
            !v.contains(['"', '\\'])
                && (v.chars().filter(|c| c.is_alphanumeric()).count() >= 2
                    || (v.chars().count() == 1 && v.chars().all(char::is_alphanumeric)))
        })
        .map(|v| v.as_bytes())
        .collect();
    if refs.is_empty() {
        return Ok(());
    }
    // Both encodings Claude Code and other clients send: raw UTF-8 and \u escapes.
    let raw = serde_json::json!({"messages": [{"role": "user", "content": text}]}).to_string();
    let ascii: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii() {
                c.to_string()
            } else {
                let mut b = [0u16; 2];
                c.encode_utf16(&mut b)
                    .iter()
                    .map(|u| format!("\\u{u:04x}"))
                    .collect()
            }
        })
        .collect();
    for kind in [EngineKind::AhoCorasick, EngineKind::HashWindow] {
        let cfg = Config {
            engine: EngineChoice::Fixed(kind),
            ..no_detectors()
        };
        let s = snapshot_with(&refs, class, &cfg);
        for body in [&raw, &ascii] {
            let mut ws = Workspace::new();
            if let Ok(p) = s.protect(body.as_bytes(), &mut ws) {
                let out = p.bytes;
                prop_assert!(
                    std::str::from_utf8(out).is_ok(),
                    "{kind:?} {class:?} values {values:?}: invalid UTF-8 from {body}: {}",
                    String::from_utf8_lossy(out)
                );
                let parsed: Result<serde_json::Value, _> = serde_json::from_slice(out);
                prop_assert!(
                    parsed.is_ok(),
                    "{kind:?} {class:?} values {values:?}: invalid JSON {:?} from {body}: {}",
                    parsed.err(),
                    String::from_utf8_lossy(out)
                );
            }
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: std::env::var("JSON_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(2000), ..ProptestConfig::default() })]

    #[test]
    fn redacted_json_stays_valid(
        values in prop::collection::vec(value(), 1..4),
        pieces in prop::collection::vec(piece(), 0..40),
        display in any::<bool>(),
    ) {
        let class = if display { ValueClass::Display } else { ValueClass::Credential };
        // The values themselves appear in the text too.
        let mut text = String::new();
        for (i, p) in pieces.iter().enumerate() {
            text.push_str(p);
            if i % 5 == 0 { text.push_str(&values[i % values.len()]); }
        }
        check(&values, &text, class)?;
    }
}

/// The case from a session with Cyrillic text: the guard's fragment rule matched the value's first
/// bytes up to the lead byte of `€`, which a placeholder's `⟦` starts with too, and its repair cut
/// the `⟦` in two.
#[test]
fn fragment_ending_inside_a_character() {
    let cfg = no_detectors();
    let s = snapshot_with(&["иван€".as_bytes()], ValueClass::Credential, &cfg);
    let mut ws = Workspace::new();
    let p = s
        .protect("{\"m\":\"иваниван€\"}".as_bytes(), &mut ws)
        .unwrap();
    let out = std::str::from_utf8(p.bytes).expect("valid UTF-8");
    assert!(
        serde_json::from_str::<serde_json::Value>(out).is_ok(),
        "{out}"
    );
    assert!(!out.contains("иван€"), "{out}");
}

/// The minimal input `redacted_json_stays_valid` found in CI on scrim 3.2.0: a value nested in a
/// longer one (`ИВАН` in `aИВАН`) right after a JSON escape (`\n`). The replacement took the `n`
/// of the escape and left its backslash in front of the placeholder.
#[test]
fn nested_value_after_an_escape() {
    let values: [&[u8]; 2] = ["ИВАН".as_bytes(), "aИВАН".as_bytes()];
    for kind in [EngineKind::AhoCorasick, EngineKind::HashWindow] {
        let cfg = Config {
            engine: EngineChoice::Fixed(kind),
            ..no_detectors()
        };
        let s = snapshot_with(&values, ValueClass::Credential, &cfg);
        for body in [
            "{\"m\":\"\\nИВАН\"}",
            "{\"m\":\"\\n\\u0418\\u0412\\u0410\\u041d\"}",
            "{\"m\":\"x\\nИВАН\\tИВАН\\\\ИВАН\"}",
        ] {
            let mut ws = Workspace::new();
            let p = s.protect(body.as_bytes(), &mut ws).unwrap();
            let out = std::str::from_utf8(p.bytes).expect("valid UTF-8");
            let v: serde_json::Value =
                serde_json::from_str(out).unwrap_or_else(|e| panic!("{kind:?} {body}: {e}: {out}"));
            let m = v["m"].as_str().unwrap();
            assert!(!m.contains("ИВАН"), "{kind:?} {body}: {out}");
        }
    }
}
