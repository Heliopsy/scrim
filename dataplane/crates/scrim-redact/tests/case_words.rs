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

/// `p` (a bracket placeholder) with case suffix `suffix`.
fn cased(p: &str, suffix: &str) -> String {
    format!("{}.{suffix}\u{27e7}", &p[..p.len() - '\u{27e7}'.len_utf8()])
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

/// Values of four to seven bytes: any case, only as whole words.
#[test]
fn short_values_match_any_case_as_whole_words() {
    for kind in KINDS {
        let s = snapshot_with(&[b"test"], ValueClass::Display, &engine(kind));
        let p = String::from_utf8(ph(&s, b"test")).unwrap();
        let out = String::from_utf8(redact(&s, b"Testing TEST contest test")).unwrap();
        assert_eq!(
            out,
            format!("Testing {} contest {p}", cased(&p, "u")),
            "{kind:?}"
        );
    }
}

/// The values a developer registers that read like ordinary words (`main`, `3000`, `admin`,
/// `dev`, `user`): replaced where they stand alone, never inside a longer word, number or
/// identifier, by the redactor and the guard alike. A path component stands alone (`/dev/`).
#[test]
fn short_values_are_left_inside_longer_words() {
    let values: [&[u8]; 5] = [b"main", b"3000", b"admin", b"dev", b"user"];
    for kind in KINDS {
        let s = snapshot_with(&values, ValueClass::Display, &engine(kind));
        let inside =
            r#"{"role":"x","text":"domain 130005 Administrator devops users toolu_01mainX"}"#;
        assert_eq!(redact(&s, inside.as_bytes()), inside.as_bytes(), "{kind:?}");
        let mut ws = Workspace::new();
        let p = s.protect(inside.as_bytes(), &mut ws).unwrap();
        assert_eq!(p.guard, GuardOutcome::Clean, "{kind:?}");
        assert_eq!(p.bytes, inside.as_bytes(), "{kind:?}");

        let alone = r#"{"text":"branch main, port 3000, admin and /dev/null: user\nmain"}"#;
        let out = String::from_utf8(redact(&s, alone.as_bytes())).unwrap();
        for v in values {
            let v = std::str::from_utf8(v).unwrap();
            let p = String::from_utf8(ph(&s, v.as_bytes())).unwrap();
            assert!(out.contains(&p), "{kind:?}: {v} not replaced in {out}");
        }
        let mut ws = Workspace::new();
        let p = s.protect(alone.as_bytes(), &mut ws).unwrap();
        assert_eq!(p.guard, GuardOutcome::Clean, "{kind:?}");
        assert_eq!(p.bytes, out.as_bytes(), "{kind:?}");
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
        let a = String::from_utf8(a).unwrap();
        assert_eq!(
            redact(&s, b"HUNTER2-PASS"),
            cased(&a, "u").as_bytes(),
            "{kind:?}"
        );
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
            format!(
                r#"{{"pw":"{p}","note":"fabric abcd xabc {} ({p}) a\n{p} %20{p} {p}_x"}}"#,
                cased(&p, "u")
            ),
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
            format!("port {seven}, 17, 7a; {xb}y yx! {}", cased(&xb, "u"))
        );
        // The JSON form of a value with a quote.
        assert_eq!(
            String::from_utf8(redact(&s, br#"{"a":"\"q"}"#)).unwrap(),
            format!(r#"{{"a":"{q}"}}"#)
        );
    }
}

/// Only an empty value is rejected; values below the minimum length are words, and the floor
/// keeps the guard off the shortest of them.
#[test]
fn floor_moves_the_guard_limit() {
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

/// What [`Resolver::resolve`] gives for every placeholder in `out`, spliced back: the text the
/// placeholders replaced, if each resolves to exactly those bytes.
fn resolve_all(s: &Snapshot, out: &[u8]) -> Vec<u8> {
    let mut back = Vec::new();
    let mut pos = 0;
    for (at, p) in find_placeholders(out) {
        back.extend_from_slice(&out[pos..at]);
        let r = s
            .resolver()
            .resolve(&out[at..at + p.len])
            .expect("every placeholder resolves");
        back.extend_from_slice(r.expose());
        pos = at + p.len;
    }
    back.extend_from_slice(&out[pos..]);
    back
}

/// A placeholder that replaced another case of the value resolves to that case: restoring a
/// tool call the model wrote gives back the bytes that were replaced.
#[test]
fn case_survives_the_round_trip() {
    let input = "echo $POSTGRES_PASSWORD; psql PostgreSQL pOsTgReS postgres Postgres-1";
    for kind in KINDS {
        let s = snapshot_with(&[b"postgres"], ValueClass::Display, &engine(kind));
        let out = redact(&s, input.as_bytes());
        assert!(
            !contains(&out.to_ascii_lowercase(), b"postgres"),
            "{kind:?}"
        );
        let text = std::str::from_utf8(&out).unwrap();
        let p = String::from_utf8(ph(&s, b"postgres")).unwrap();
        assert_eq!(
            text,
            format!(
                "echo ${}_PASSWORD; psql {}QL {} {p} {}-1",
                cased(&p, "u"),
                cased(&p, "18"),
                cased(&p, "aa"),
                cased(&p, "1"),
            ),
            "{kind:?}"
        );
        assert_eq!(resolve_all(&s, &out), input.as_bytes(), "{kind:?}");
        let mut back = String::new();
        restore_text(s.resolver(), &RestoreDisplay, text, &mut back);
        assert_eq!(back, input, "{kind:?}");
        // Streamed one byte at a time.
        let mut b = BlockRestorer::new();
        let mut streamed = String::new();
        for ch in text.chars() {
            b.push(
                s.resolver(),
                &RestoreDisplay,
                ch.encode_utf8(&mut [0; 4]),
                &mut streamed,
            );
        }
        b.finish(&mut streamed);
        assert_eq!(streamed, input, "{kind:?}");
    }
}

/// The case is the value's, read through the form that matched: JSON escapes and percent
/// escapes are decoded first, hex digits say nothing about it.
#[test]
fn case_is_read_through_the_form() {
    let v: &[u8] = b"pa\"ss/Word-x";
    for kind in KINDS {
        let s = snapshot_with(&[v], ValueClass::Display, &engine(kind));
        let p = String::from_utf8(ph(&s, v)).unwrap();
        for (text, seen) in [
            (r#"{"a":"PA\"SS/WORD-X"}"#, &b"PA\"SS/WORD-X"[..]),
            (r#"{"a":"Pa\"ss\/word-x"}"#, b"Pa\"ss/word-x"),
            ("q=PA%22SS%2fWORD-X&", b"PA\"SS/WORD-X"),
        ] {
            let out = redact(&s, text.as_bytes());
            let (at, ph_) = find_placeholders(&out).next().expect("replaced");
            let r = s
                .resolver()
                .resolve(&out[at..at + ph_.len])
                .unwrap_or_else(|| panic!("{kind:?} {text}: {}", String::from_utf8_lossy(&out)));
            assert_eq!(r.expose(), seen, "{kind:?} {text}");
        }
        let hex: String = v.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(
            redact(&s, format!("x {hex} y").as_bytes()),
            format!("x {p} y").as_bytes(),
            "{kind:?}"
        );
    }
}

/// The percent form of a cased placeholder resolves to the same case, percent-encoded where it
/// is restored; credentials are injected in the case the model saw.
#[test]
fn percent_form_and_injection_keep_the_case() {
    let s = snapshot_with(&[b"postgres"], ValueClass::Credential, &no_detectors());
    let out = String::from_utf8(redact(&s, b"POSTGRES")).unwrap();
    let pct = percent_form(&out);
    assert_eq!(
        s.resolver().resolve(pct.as_bytes()).unwrap().expose(),
        b"POSTGRES"
    );
    let mut injected = Vec::new();
    let n = s.resolver().substitute_into(
        format!("u={pct}&p={out}").as_bytes(),
        &mut injected,
        &|_| true,
    );
    assert_eq!(n, 2);
    assert_eq!(injected, b"u=POSTGRES&p=POSTGRES");
}

/// A format-preserving placeholder has no room for a case: another case of a shaped value gets
/// the bracket placeholder with the suffix, which resolves to it; the value's own bytes keep
/// the shaped placeholder.
#[test]
fn shaped_values_take_the_bracket_form_for_another_case() {
    let v: &[u8] = b"ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z";
    let e = Entry::new(
        1,
        RefSlug::new("gh").unwrap(),
        ValueClass::Credential,
        SecretValue::from_slice(v),
    )
    .with_shape(true);
    let s = Snapshot::build(vec![e], keyring(), &no_detectors()).unwrap();
    let own = redact(&s, v);
    assert!(own.starts_with(b"ghp_"), "shaped");
    let upper = v.to_ascii_uppercase();
    let out = redact(&s, &upper);
    assert!(out.starts_with("\u{27e6}scrim:gh:".as_bytes()));
    assert!(out.ends_with(".u\u{27e7}".as_bytes()));
    assert_eq!(
        s.resolver().resolve(&out).unwrap().expose(),
        upper.as_slice()
    );
    assert_eq!(s.resolver().resolve(&own).unwrap().expose(), v);
}

/// An altered suffix gives the value in another case or nothing: it never names letters the
/// value does not have, and a forged one is no genuine placeholder to hide text in.
#[test]
fn altered_case_suffix_resolves_to_the_value_or_nothing() {
    let s = snapshot_with(
        &[b"postgres", b"1234-5678"],
        ValueClass::Display,
        &no_detectors(),
    );
    let p = String::from_utf8(ph(&s, b"postgres")).unwrap();
    let digits = String::from_utf8(ph(&s, b"1234-5678")).unwrap();
    for suffix in ["u", "l", "1", "8", "ff", "5a", "c3"] {
        let r = s.resolver().resolve(cased(&p, suffix).as_bytes()).unwrap();
        assert!(r.expose().eq_ignore_ascii_case(b"postgres"), "{suffix}");
    }
    // Bit 8 and up: postgres has eight letters.
    for suffix in ["1ff", "001", "ffffffffffffffff"] {
        assert!(
            s.resolver().resolve(cased(&p, suffix).as_bytes()).is_none(),
            "{suffix}"
        );
    }
    // No letters, no suffix.
    for suffix in ["u", "l", "1"] {
        assert!(
            s.resolver()
                .resolve(cased(&digits, suffix).as_bytes())
                .is_none(),
            "{suffix}"
        );
    }
    // Text inside a forged placeholder is not shielded: a value there is still replaced.
    let forged = cased(&p, "100");
    assert!(s.resolver().covering(forged.as_bytes(), 3, 5).is_none());
    let genuine = cased(&p, "1");
    assert!(s.resolver().covering(genuine.as_bytes(), 3, 5).is_some());
    assert_eq!(redact(&s, genuine.as_bytes()), genuine.as_bytes());
}

/// A short value made of hex digits is not replaced inside a JSON `\uXXXX` escape: `с`
/// is the letter `с`, it does not hold the text `0441`, and a placeholder there leaves an
/// invalid escape the provider refuses (`400 invalid unicode code point`). The value standing
/// as its own word is still replaced.
#[test]
fn hex_value_inside_a_json_unicode_escape() {
    for kind in KINDS {
        let cfg = Config {
            engine: EngineChoice::Fixed(kind),
            ..Config::default()
        };
        for value in [&b"0441"[..], b"d83d", b"8080", b"0415", b"1"] {
            let s = credential(&[value], &cfg);
            let v = std::str::from_utf8(value).unwrap();
            // A high surrogate needs its pair to be valid JSON.
            let esc = if v.starts_with("d8") {
                format!("\\u{v}\\ude00")
            } else {
                format!("\\u{v}")
            };
            let esc = if v.len() == 4 { esc } else { String::new() };
            let body = format!(
                "{{\"m\":\"\\u0418\\u043c\\u0435 \\u0441\\u0442 \\ud83d\\ude00 {esc} PIN {v} x\\u0415\\u0413\\u041d\"}}"
            );
            assert!(
                serde_json::from_str::<serde_json::Value>(&body).is_ok(),
                "test input: {body}"
            );
            let mut ws = Workspace::new();
            let p = s
                .protect(body.as_bytes(), &mut ws)
                .unwrap_or_else(|e| panic!("{kind:?} {v}: refused: {e:?}"));
            let out = std::str::from_utf8(p.bytes).unwrap();
            let parsed: Result<serde_json::Value, _> = serde_json::from_str(out);
            assert!(
                parsed.is_ok(),
                "{kind:?} {v}: output is not valid JSON: {out}"
            );
            assert!(
                out.contains(" PIN \u{27e6}"),
                "{kind:?} {v}: the standalone value was not replaced: {out}"
            );
        }
    }
}
