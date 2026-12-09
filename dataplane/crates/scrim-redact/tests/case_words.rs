//! Case variants of a value are redacted, not left to the guard, and values below the floor are
//! redacted as whole words.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::pedantic,
    unreachable_pub,
    missing_docs
)]

mod common;

use common::fixtures::gen_secrets;
use common::*;
use scrim_redact::*;

const KINDS: [EngineKind; 2] = [EngineKind::AhoCorasick, EngineKind::HashWindow];

fn credential(values: &[&[u8]], config: &Config) -> Snapshot {
    snapshot_with(values, ValueClass::Credential, config)
}

/// Whether any ASCII case of `needle` occurs in `out` outside the placeholders.
fn exposed_any_case(values: &[&[u8]], out: &[u8], needle: &[u8]) -> bool {
    let low_out = out.to_ascii_lowercase();
    let low = needle.to_ascii_lowercase();
    let low_values: Vec<Vec<u8>> = values.iter().map(|v| v.to_vec()).collect();
    let refs: Vec<&[u8]> = low_values.iter().map(Vec::as_slice).collect();
    // Placeholders are lowercase but for the brackets: the lowercased output keeps them.
    exposed(&refs, &low_out, &low)
}

/// The production case: one value `postgres`, a Claude Code request carrying the whole
/// context, with more case variants than the guard repairs. It was refused
/// (`TooManyInterventions`); now the redactor replaces every variant and the guard finds
/// nothing.
#[test]
fn many_case_variants_are_redacted_not_refused() {
    for kind in KINDS {
        let cfg = Config {
            engine: EngineChoice::Fixed(kind),
            ..Config::default()
        };
        let s = credential(&[b"postgres"], &cfg);
        let body = format!(
            "{{\"m\":\"{}{}\"}}",
            "Postgres db. ".repeat(70),
            "POSTGRES_PASSWORD=postgres PostgreSQL eltpostgres pOsTgReS ".repeat(20),
        );
        let mut ws = Workspace::new();
        let p = s
            .protect(body.as_bytes(), &mut ws)
            .unwrap_or_else(|e| panic!("{kind:?}: refused: {e:?}"));
        assert_eq!(p.guard, GuardOutcome::Clean, "{kind:?}");
        assert_eq!(p.stats.credential, 70 + 5 * 20, "{kind:?}");
        assert!(
            !exposed_any_case(&[b"postgres"], p.bytes, b"postgres"),
            "{kind:?}: a case variant survived"
        );
        let out = std::str::from_utf8(p.bytes).unwrap();
        assert!(out.contains("\u{27e7}_PASSWORD="), "{kind:?}: {out:.200}");
        assert!(out.contains("\u{27e7}QL "), "{kind:?}");
        assert!(out.contains(" elt\u{27e6}"), "{kind:?}");
    }
}

/// The same with the hash-window engine's real workload: a large set, the value among them.
#[test]
fn case_variants_in_a_large_set() {
    let secrets = gen_secrets(7, 1000);
    let mut refs: Vec<&[u8]> = secrets.iter().map(|s| s.as_bytes()).collect();
    refs.push(b"postgres");
    let upper: Vec<String> = secrets
        .iter()
        .take(50)
        .map(|s| s.to_ascii_uppercase())
        .collect();
    for kind in KINDS {
        let cfg = Config {
            engine: EngineChoice::Fixed(kind),
            ..Config::default()
        };
        let s = credential(&refs, &cfg);
        let mut body = "Postgres db. ".repeat(100);
        for u in &upper {
            body.push_str(&format!(" \"{u}\" "));
        }
        let mut ws = Workspace::new();
        let p = s.protect(body.as_bytes(), &mut ws).unwrap();
        assert_eq!(p.guard, GuardOutcome::Clean, "{kind:?}");
        assert_eq!(p.stats.credential, 150, "{kind:?}");
        for v in refs.iter().take(50).chain([&&b"postgres"[..]]) {
            assert!(!exposed_any_case(&refs, p.bytes, v), "{kind:?}");
        }
    }
}

/// Values of four to seven bytes: any case, inside longer words too, as their exact bytes were.
#[test]
fn short_values_match_any_case_inside_words() {
    for kind in KINDS {
        let s = snapshot_with(&[b"test"], ValueClass::Display, &engine(kind));
        let p = String::from_utf8(ph(&s, b"test")).unwrap();
        let out = String::from_utf8(redact(&s, b"Testing TEST contest")).unwrap();
        assert_eq!(out, format!("{p}ing {p} con{p}"), "{kind:?}");
    }
}

/// Base64 is not text: the base64 of a value in another case is other bytes, left alone, while
/// the value's own base64 is replaced.
#[test]
fn base64_forms_keep_their_case() {
    let v = b"Secret-Value-0042";
    let full = common::fixtures::b64(v, false, true);
    let other = full.to_ascii_lowercase();
    assert_ne!(full, other);
    for kind in KINDS {
        let s = snapshot_with(&[v], ValueClass::Display, &engine(kind));
        let out = redact(&s, format!("x {other} y").as_bytes());
        assert_eq!(out, format!("x {other} y").as_bytes(), "{kind:?}");
        let out = redact(&s, format!("x {full} y").as_bytes());
        assert!(!contains(&out, full.as_bytes()), "{kind:?}");
    }
}

/// Two values equal but for case keep their own placeholders; other cases go to the first.
#[test]
fn values_equal_but_for_case_keep_their_placeholders() {
    for kind in KINDS {
        let s = snapshot_with(
            &[b"Hunter2-pass", b"hunter2-pass"],
            ValueClass::Display,
            &engine(kind),
        );
        let a = ph(&s, b"Hunter2-pass");
        let b = ph(&s, b"hunter2-pass");
        assert_ne!(a, b);
        assert_eq!(redact(&s, b"HUNTER2-PASS"), a, "{kind:?}");
    }
}

/// A value below the floor is replaced where it stands as a word, in any case and in its JSON
/// and percent forms, and nowhere inside a longer word.
#[test]
fn three_byte_value_is_redacted_as_a_word() {
    for kind in KINDS {
        let s = credential(&[b"abc", b"long enough value"], &engine(kind));
        assert_eq!(s.report().rejected, Vec::<EntryId>::new());
        assert_eq!(s.report().words, 1);
        assert_eq!(s.report().values, 2);
        let p = String::from_utf8(redact(&s, b"abc")).unwrap();
        assert!(p.starts_with('\u{27e6}'), "{kind:?}");
        let input = r#"{"pw":"abc","note":"fabric abcd xabc ABC (abc) a\nabc %20abc abc_x"}"#;
        let out = String::from_utf8(redact(&s, input.as_bytes())).unwrap();
        assert_eq!(
            out,
            format!(r#"{{"pw":"{p}","note":"fabric abcd xabc {p} ({p}) a\n{p} %20{p} {p}_x"}}"#),
            "{kind:?}"
        );
        // Not inside a longer value's match, and not inside a genuine placeholder.
        let long = String::from_utf8(redact(&s, b"long enough value")).unwrap();
        assert_eq!(
            String::from_utf8(redact(&s, format!("{long} abc").as_bytes())).unwrap(),
            format!("{long} {p}")
        );
        // The full outbound check: the guard leaves the word to the redactor.
        let mut ws = Workspace::new();
        let pr = s.protect(input.as_bytes(), &mut ws).unwrap();
        assert_eq!(pr.guard, GuardOutcome::Clean);
        assert_eq!(pr.bytes, out.as_bytes());
    }
}

/// One- and two-byte values and values with symbols at their edges.
#[test]
fn tiny_values_and_symbols() {
    for kind in KINDS {
        let s = snapshot_with(&[b"7", b"x!", b"\"q"], ValueClass::Display, &engine(kind));
        let seven = String::from_utf8(redact(&s, b"7")).unwrap();
        let xb = String::from_utf8(redact(&s, b"x!")).unwrap();
        let q = String::from_utf8(redact(&s, b"\"q")).unwrap();
        assert_eq!(
            String::from_utf8(redact(&s, b"port 7, 17, 7a; x!y yx! X!")).unwrap(),
            format!("port {seven}, 17, 7a; {xb}y yx! {xb}")
        );
        // The JSON form of a value with a quote.
        assert_eq!(
            String::from_utf8(redact(&s, br#"{"a":"\"q"}"#)).unwrap(),
            format!(r#"{{"a":"{q}"}}"#)
        );
    }
}

/// Only an empty value is rejected; the floor setting moves the whole-word limit.
#[test]
fn floor_moves_the_word_limit() {
    let s = Snapshot::build(
        entries(&[b"", b"abcde", b"pass"], ValueClass::Display),
        keyring(),
        &Config {
            min_len: 8,
            short_floor: 6,
            ..no_detectors()
        },
    )
    .unwrap();
    assert_eq!(s.report().rejected, vec![EntryId(1)]);
    assert_eq!(s.report().words, 2);
    let a = String::from_utf8(ph(&s, b"abcde")).unwrap();
    assert_eq!(
        String::from_utf8(redact(&s, b"abcdef abcde")).unwrap(),
        format!("abcdef {a}")
    );
    // The guard does not look for whole-word values inside words.
    let mut ws = Workspace::new();
    let p = s.protect(b"abcdef passport", &mut ws).unwrap();
    assert_eq!(p.guard, GuardOutcome::Clean);
    assert_eq!(p.bytes, b"abcdef passport");
}

/// A streaming caller holds back enough for a whole word.
#[test]
fn max_match_len_covers_words() {
    let s = snapshot_with(&[b"\"\"\""], ValueClass::Display, &no_detectors());
    assert!(s.redactor().max_match_len() >= 6);
    let mut spans = Vec::new();
    s.redactor()
        .find_matches(br#"a "\"\"\"" b"#, &mut |a, b, _| spans.push((a, b)))
        .unwrap();
    assert_eq!(spans, vec![(3, 9)]);
}
