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

/// A run of one value that starts before another value's own form and overlaps it yields to
/// that form. In a table extracted from a PDF the name column is padded with spaces up to the
/// email column, so ` marlowe` (a run of `QUINLAN, MARLOWE`, from its space) starts one byte
/// before the email that spells the same name. Matched leftmost, the run took the email's first
/// word; the rest of the email, over half of it, went to the guard: one repair per row.
#[test]
fn own_form_wins_over_an_earlier_overlapping_run() {
    let name: &[u8] = b"QUINLAN, MARLOWE";
    let email: &[u8] = b"marlowe.quinlan.4f2a@corp.example";
    for (kind, parallel) in [KINDS, KINDS]
        .concat()
        .into_iter()
        .zip([false, false, true, true])
    {
        let mut cfg = config(kind);
        if parallel {
            // Matches found on several threads first, then consumed as a list.
            cfg.parallel_threads = 4;
            cfg.parallel_min_bytes = 1024;
        }
        let s = snapshot_with(&[name, email], ValueClass::Display, &cfg);
        let row = "QUINLAN, MARLOWE     marlowe.quinlan.4f2a@corp.example     Active\\n";
        let text = format!(
            "Name                 Email                                 State\\n{}",
            row.repeat(40)
        );
        let (out, n) = clean(&s, &text, &format!("{kind:?}"));
        let own = String::from_utf8(ph(&s, email)).unwrap();
        assert_eq!(out.matches(&own).count(), 40, "{kind:?}: {out}");
        assert!(n >= 80, "{kind:?}: {n} replacements");
        let low = out.to_ascii_lowercase();
        assert!(!low.contains("quinlan"), "{kind:?}: {out}");
        assert!(!low.contains("marlowe"), "{kind:?}: {out}");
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

/// The minimal input `guard_finds_nothing_the_redactor_left` found in CI: a value whose words
/// repeat (`Street, Smithers, Smithers`) and another that shares one of them
/// (`Smithers Marlowe`). In `Smithers, SMITHERS MARLOWE` a run of the first starts at 0 and is cut
/// where the second's own form starts; the bytes it leaves, `Smithers, `, are no run of the first
/// but a whole run of the second, and the guard found them as a fragment of it.
#[test]
fn bytes_before_a_cut_run_are_matched_again() {
    for (kind, parallel) in [KINDS, KINDS]
        .concat()
        .into_iter()
        .zip([false, false, true, true])
    {
        let mut cfg = config(kind);
        cfg.transforms.split_fragments = false;
        if parallel {
            cfg.parallel_threads = 4;
            cfg.parallel_min_bytes = 1024;
        }
        let s = snapshot_with(
            &[b"Street, Smithers, Smithers", b"Smithers Marlowe"],
            ValueClass::Display,
            &cfg,
        );
        let line = "Smithers, SMITHERS MARLOWEn/a\\n";
        let lines = if parallel { 80 } else { 1 };
        let what = format!("{kind:?} parallel={parallel}");
        let (out, n) = clean(&s, &line.repeat(lines), &what);
        assert_eq!(n, 2 * lines as u32, "{what}: {out}");
        assert!(
            !out.to_ascii_lowercase().contains("smithers"),
            "{what}: {out}"
        );
    }
}

/// A short value glued to another value (`42 42` right before `42.42.0000@corp.example`) is not
/// a whole word in the request, so the redactor leaves it; once the other value is a placeholder
/// the guard must judge it the same way, not as a word standing next to the placeholder.
#[test]
fn a_short_value_glued_to_a_replaced_value() {
    for kind in KINDS {
        let mut cfg = config(kind);
        cfg.transforms.split_fragments = false;
        let s = snapshot_with(
            &[b"42 42", b"42.42.0000@corp.example"],
            ValueClass::Display,
            &cfg,
        );
        for (text, short_left) in [
            ("Marlowe 42 4242.42.0000@corp.example", true),
            ("Marlowe 42.42.0000@corp.example42 42", true),
            ("Marlowe 42 42 42.42.0000@corp.example", false),
        ] {
            let body = format!("{{\"m\":\"{text}\"}}");
            let mut ws = Workspace::new();
            let p = s.protect(body.as_bytes(), &mut ws).unwrap();
            assert_eq!(p.guard, GuardOutcome::Clean, "{kind:?} {text}");
            let out = String::from_utf8_lossy(p.bytes);
            assert!(!out.contains("corp.example"), "{kind:?} {out}");
            assert_eq!(out.contains("42 42"), short_left, "{kind:?} {out}");
        }
    }
}

/// A whole value of several words before its own email: the value's second word and the email's
/// first spell the value again (`SUITE suite` of `Suite Suite`). That occurrence of the same value
/// does not win over the first; only another value's own form does.
#[test]
fn whole_value_before_its_email_keeps_its_place() {
    for kind in KINDS {
        let mut cfg = config(kind);
        cfg.transforms.split_fragments = false;
        let s = snapshot_with(
            &[b"Suite Suite", b"suite.suite.0000@corp.example"],
            ValueClass::Display,
            &cfg,
        );
        let (out, n) = clean(
            &s,
            "Marlowe SUITE SUITE suite.suite.0000@corp.example\\n",
            &format!("{kind:?}"),
        );
        assert_eq!(n, 2, "{kind:?}: {out}");
        assert!(
            !out.to_ascii_lowercase().contains("suite"),
            "{kind:?}: {out}"
        );
    }
}

/// A short value (`42 42`) whose last word is the first of an email value
/// (`42.marlowe.0000@corp.example`) yields to the email, as a run does: the guard finds no
/// fragment of a short value, but it does of the email's rest.
#[test]
fn short_value_yields_to_an_email() {
    for kind in KINDS {
        let mut cfg = config(kind);
        cfg.transforms.split_fragments = false;
        let s = snapshot_with(
            &[
                b"Marlowe Marlowe",
                b"Marlowe 42",
                b"42 42",
                b"42.marlowe.0000@corp.example",
            ],
            ValueClass::Display,
            &cfg,
        );
        let (out, _) = clean(
            &s,
            "Marlowe MARLOWE 42 42.marlowe.0000@corp.example\\n",
            &format!("{kind:?}"),
        );
        assert!(!out.contains("corp.example"), "{kind:?}: {out}");
    }
}

/// A value yields only to an own form that is replaced whole: `STREET street` (of
/// `Street Street`) starts inside `ELM STREET` but yields in turn to the email after it, so
/// `ELM STREET` keeps its place.
#[test]
fn no_yield_to_an_own_form_that_yields_in_turn() {
    for kind in KINDS {
        let mut cfg = config(kind);
        cfg.transforms.split_fragments = false;
        let s = snapshot_with(
            &[
                b"Street Street",
                b"Elm Street",
                b"street.elm.0000@corp.example",
            ],
            ValueClass::Display,
            &cfg,
        );
        let (out, n) = clean(
            &s,
            "Marlowe ELM STREET street.elm.0000@corp.example\\n",
            &format!("{kind:?}"),
        );
        assert_eq!(n, 2, "{kind:?}: {out}");
        assert!(
            !out.to_ascii_lowercase().contains("street"),
            "{kind:?}: {out}"
        );
    }
}

/// Found by `guard_finds_nothing_the_redactor_left` at 20000 cases, also on 3.2.1: `42 42`, a
/// value below the minimum length, is no whole word in `42 42n/a`, so the redactor does not
/// replace it there. The run `Street, 42` of `Marlowe, Street, 42` yielded to it all the same
/// and was left for the guard.
#[test]
fn no_yield_to_a_short_value_that_is_not_a_word() {
    for kind in KINDS {
        let mut cfg = config(kind);
        cfg.transforms.split_fragments = false;
        let s = snapshot_with(
            &[b"42 42", b"Marlowe, Street, 42"],
            ValueClass::Display,
            &cfg,
        );
        let (out, n) = clean(&s, "Street, 42 42n/a\\n", &format!("{kind:?}"));
        assert_eq!(n, 1, "{kind:?}: {out}");
        assert!(!out.contains("Street"), "{kind:?}: {out}");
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
    ///
    /// Some values also have an email that spells them (`marlowe.quinn.4f2a@corp.example` for
    /// `QUINN, MARLOWE`), as a value of its own, and the text holds table rows of a value padded
    /// up to its email: a run of the name that starts in the padding overlaps the email, whose
    /// own form wins.
    #[test]
    fn guard_finds_nothing_the_redactor_left(
        values in prop::collection::vec(
            (words(2..4), prop::sample::select(&[" ", ", "][..]), any::<bool>(), 0u16..),
            1..4,
        ),
        text in text(),
        rows in prop::collection::vec((any::<prop::sample::Index>(), 0usize..8, any::<u8>()), 0..6),
        kind in prop::sample::select(&KINDS[..]),
    ) {
        let mut emails = Vec::new();
        let names: Vec<String> = values
            .iter()
            .map(|(w, sep, email, tag)| {
                if *email {
                    let mut parts: Vec<String> = w.iter().map(|x| x.to_ascii_lowercase()).collect();
                    parts.reverse();
                    emails.push(format!("{}.{tag:04x}@corp.example", parts.join(".")));
                }
                w.join(sep)
            })
            .collect();
        let mut text = text;
        let pairs: Vec<(&String, Option<&String>)> = {
            let mut e = emails.iter();
            names
                .iter()
                .zip(values.iter())
                .map(|(n, v)| (n, if v.2 { e.next() } else { None }))
                .collect()
        };
        for (i, pad, c) in rows {
            let (n, e) = pairs[i.index(pairs.len())];
            let n = if c % 2 == 0 { n.to_ascii_uppercase() } else { n.clone() };
            let e = e.map_or("n/a", |e| e.as_str());
            text.push_str(&format!("{n}{}{e}{}\\n", " ".repeat(pad), " ".repeat(c as usize % 5)));
        }
        let mut values = names.clone();
        values.extend(emails);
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

/// The minimal input `guard_finds_nothing_the_redactor_left` found in CI on scrim 3.2.0: a value
/// whose words repeat (`Marlowe Marlowe`), its email, and a longer value made of the same word
/// (`Marlowe Marlowe Marlowe`), in the rows of a table where the name is glued to the email or
/// padded up to it. The redactor left bytes the guard then found.
#[test]
fn repeated_word_values_next_to_their_email() {
    let email = "marlowe.marlowe.0000@corp.example";
    let text = format!("Marlowe MARLOWE MARLOWE{email}\\nMARLOWE MARLOWE {email}\\n");
    for kind in KINDS {
        let mut cfg = config(kind);
        cfg.transforms.split_fragments = false;
        let s = snapshot_with(
            &[
                b"Marlowe Marlowe",
                b"Marlowe Marlowe Marlowe",
                email.as_bytes(),
            ],
            ValueClass::Display,
            &cfg,
        );
        let (out, _) = clean(&s, &text, &format!("{kind:?}"));
        assert!(!out.contains("corp.example"), "{kind:?}: {out}");
    }
}
