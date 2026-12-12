//! Values of several words (a person's name, an address, a passphrase) are redacted by the
//! redactor wherever the guard would find them, so ordinary text that repeats a name is not left
//! to the guard's repair limit.
//!
//! The guard finds any run of at least half a value (at least the minimum length) as a fragment
//! (specs/redaction "Guard fragments"). For a single random token such a run is rare; for a name
//! it is the first name and the space after it, which text repeats all the time: a column of a
//! receipt padded with spaces, `Firstname, ...`, the first name next to another surname.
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

const KINDS: [EngineKind; 2] = [EngineKind::AhoCorasick, EngineKind::HashWindow];

/// A synthetic name in the four spellings of the production report: upper and title case, with
/// and without a comma. 13 and 14 bytes.
const NAMES: [&[u8]; 4] = [
    b"MARLOWE QUINN",
    b"Marlowe Quinn",
    b"MARLOWE, QUINN",
    b"Marlowe, Quinn",
];

fn config(kind: EngineKind) -> Config {
    Config {
        engine: EngineChoice::Fixed(kind),
        ..Config::default()
    }
}

/// Protects `text` inside a JSON string and asserts the guard had nothing left to do. Returns the
/// output and the redactor's count.
fn clean(s: &Snapshot, text: &str, what: &str) -> (String, u32) {
    let body = format!("{{\"m\":\"{text}\"}}");
    let mut ws = Workspace::new();
    let p = s
        .protect(body.as_bytes(), &mut ws)
        .unwrap_or_else(|e| panic!("{what}: refused: {e:?}"));
    assert_eq!(
        p.guard,
        GuardOutcome::Clean,
        "{what}: the guard repaired {:?}",
        p.findings.iter().map(|f| f.view).collect::<Vec<_>>()
    );
    (
        String::from_utf8(p.bytes.to_vec()).unwrap(),
        p.stats.total(),
    )
}

/// The production case: a conversation holding text extracted from receipts, the name in
/// padded columns and as `Name, ...`, more often than the guard repairs. It was refused
/// (`TooManyInterventions`); now the redactor replaces every occurrence.
#[test]
fn receipt_text_is_redacted_not_refused() {
    for kind in KINDS {
        let s = snapshot_with(&NAMES, ValueClass::Display, &config(kind));
        let receipt = concat!(
            "Receipt #2291-0042\\n",
            "Bill to         MARLOWE  QUINN            Paid with  Visa\\n",
            "                Marlowe     Quinn\\n",
            "MARLOWE,   QUINN       Amount   $4.00\\n",
            "Marlowe        \\n",
            "Marlowe, the account owner\\n",
            "Marlowe Smith  Quinn\\n",
        );
        let text = receipt.repeat(20);
        let (out, n) = clean(&s, &text, &format!("{kind:?}"));
        assert!(n >= 6 * 20, "{kind:?}: {n} replacements");
        let low = out.to_ascii_lowercase();
        assert!(!low.contains("marlowe"), "{kind:?}: a first name survived");
    }
}

/// Every form of a name the guard reads, one at a time.
#[test]
fn each_form_is_redacted_by_the_redactor() {
    let forms: &[(&str, &str)] = &[
        ("as stored", "Marlowe Quinn"),
        ("lower case", "marlowe quinn"),
        ("upper case", "MARLOWE QUINN"),
        ("two spaces", "Marlowe  Quinn"),
        ("a run of spaces", "MARLOWE        QUINN"),
        ("first name padded", "Marlowe          |"),
        ("first name before another word", "Marlowe paid"),
        ("first name before a line break", "Marlowe \\nQuinn"),
        ("comma without the space", "Marlowe,Quinn"),
        ("comma and two spaces", "MARLOWE,  QUINN"),
        ("comma before another word", "Marlowe, the owner"),
        ("inside a longer token", "xMarlowe Quinnx"),
        ("first name after another", "Quinn Marlowe Quinn"),
        ("part of the surname", "Marlowe Qu"),
    ];
    for kind in KINDS {
        let s = snapshot_with(&NAMES, ValueClass::Display, &config(kind));
        for (what, f) in forms {
            let (out, n) = clean(&s, &format!("note {f} end"), &format!("{kind:?} {what}"));
            assert!(n >= 1, "{kind:?} {what}: nothing replaced: {out}");
        }
    }
}

/// Text that holds none of a name's runs is left alone: the first name alone, or a name and a
/// line break with no space after the first name, is shorter than any run the guard finds.
#[test]
fn words_alone_are_left_alone() {
    for kind in KINDS {
        let s = snapshot_with(&NAMES, ValueClass::Display, &config(kind));
        for f in [
            "Marlowe",
            "Quinn",
            "Marlowe\\nQuinn",
            "Marlowe\\tQuinn",
            "QUINN MARLOWE",
        ] {
            let (out, n) = clean(&s, &format!("({f})"), f);
            assert_eq!(n, 0, "{kind:?} {f}: {out}");
        }
    }
}

/// A run of a name next to a whole other value: the whole value is replaced, and so is the run.
#[test]
fn runs_next_to_other_values() {
    for kind in KINDS {
        let s = snapshot_with(
            &[b"Jonathan Smithers", b"tok-9f8e7d6c5b4a3210"],
            ValueClass::Credential,
            &config(kind),
        );
        for f in [
            "Jonathan tok-9f8e7d6c5b4a3210",
            "tok-9f8e7d6c5b4a3210Jonathan Sm",
            "Jonathan Smithers Jonathan Smi",
        ] {
            let (out, n) = clean(&s, f, f);
            assert!(n >= 2, "{kind:?} {f}: {out}");
            assert!(!out.contains("tok-9f"), "{kind:?} {f}: {out}");
        }
    }
}

/// A run with the same bytes as another value: the other value's own form wins.
#[test]
fn own_forms_before_runs() {
    for kind in KINDS {
        let values: [&[u8]; 2] = [b"Marlowe Quinn", b"rlowe Qu"];
        let s = snapshot_with(&values, ValueClass::Display, &config(kind));
        let (out, n) = clean(&s, "x rlowe Qu x", "run equal to a value");
        assert_eq!(n, 1, "{kind:?}");
        let own = String::from_utf8(ph(&s, b"rlowe Qu")).unwrap();
        assert_eq!(out, format!("{{\"m\":\"x {own} x\"}}"), "{kind:?}");
    }
}

/// Non-ASCII names: the runs are cut on character boundaries, and their JSON `\uXXXX` forms are
/// redacted too.
#[test]
fn non_ascii_names() {
    for kind in KINDS {
        let s = snapshot_with(
            &["José Muñoz Pérez".as_bytes()],
            ValueClass::Display,
            &config(kind),
        );
        for f in [
            "José Muñoz",
            "JOSé MUñOZ",
            "Jos\\u00e9 Mu\\u00f1oz",
            "Muñoz Pérez",
        ] {
            let (out, n) = clean(&s, f, f);
            assert!(n >= 1, "{kind:?} {f}: {out}");
        }
    }
}

const WORDS: &[&str] = &[
    "Marlowe", "Quinn", "Jonathan", "Smithers", "Elm", "Street", "42", "Suite", "B",
];
const SEPS: &[&str] = &[
    " ", "  ", "     ", ", ", ",", "\\n", " \\n", "\\t", " | ", "-", "\u{a0}",
];

fn words(n: std::ops::Range<usize>) -> impl Strategy<Value = Vec<&'static str>> {
    prop::collection::vec(prop::sample::select(WORDS), n)
}

fn text() -> impl Strategy<Value = String> {
    prop::collection::vec(
        (
            prop::sample::select(WORDS),
            prop::sample::select(SEPS),
            any::<u8>(),
        ),
        1..40,
    )
    .prop_map(|v| {
        v.into_iter()
            .map(|(w, s, c)| {
                let w = match c % 3 {
                    0 => w.to_owned(),
                    1 => w.to_ascii_uppercase(),
                    _ => w.to_ascii_lowercase(),
                };
                format!("{w}{s}")
            })
            .collect()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Whatever text is made of a name's words, the guard finds nothing the redactor left: the
    /// redactor and the guard agree on what a run of a multi-word value is. Split fragments
    /// (runs shorter than the fragment rule that together cover a value, from several places of
    /// a request) are a request-wide count the guard keeps to itself, so they are off here.
    #[test]
    fn guard_finds_nothing_the_redactor_left(
        values in prop::collection::vec((words(2..4), prop::sample::select(&[" ", ", "][..])), 1..4),
        text in text(),
        kind in prop::sample::select(&KINDS[..]),
    ) {
        let values: Vec<String> = values.into_iter().map(|(w, sep)| w.join(sep)).collect();
        let refs: Vec<&[u8]> = values.iter().map(|v| v.as_bytes()).collect();
        let mut cfg = config(kind);
        cfg.transforms.split_fragments = false;
        let s = snapshot_with(&refs, ValueClass::Display, &cfg);
        let body = format!("{{\"m\":\"{text}\"}}");
        let mut ws = Workspace::new();
        let p = s.protect(body.as_bytes(), &mut ws).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        prop_assert_eq!(p.guard, GuardOutcome::Clean);
        prop_assert!(serde_json::from_slice::<serde_json::Value>(p.bytes).is_ok());
    }
}
