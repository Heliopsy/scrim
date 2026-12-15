//! The guard's optional transform decoders (`TransformConfig`): look-alike Unicode, base85,
//! compressed documents, spelled-out values and short split fragments. Each form is caught with
//! its transform on and passes with it off; the redactor is bypassed so only the guard decides.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::pedantic,
    unreachable_pub,
    missing_docs
)]

mod common;

use std::io::Write as _;

use common::fixtures::{BASE62, Rng, b64};
use common::*;
use scrim_redact::*;

fn snap(v: &[u8], tx: TransformConfig) -> Snapshot {
    snapshot_with(
        &[v],
        ValueClass::Credential,
        &Config {
            transforms: tx,
            ..no_detectors()
        },
    )
}

fn all_on() -> TransformConfig {
    TransformConfig {
        compressed: true,
        base85: true,
        ..TransformConfig::default()
    }
}

/// The guard alone over `body`: the views it found the value in, or none.
fn guard_views(s: &Snapshot, body: &[u8]) -> (Vec<GuardView>, Vec<u8>) {
    let mut gs = GuardScratch::new();
    match s.guard().check(body, &mut gs) {
        Verdict::Clean => (vec![], body.to_vec()),
        Verdict::Repaired { bytes, findings } => {
            (findings.iter().map(|f| f.view).collect(), bytes.to_vec())
        }
        Verdict::Withhold(r) => panic!("withheld: {r:?}"),
    }
}

/// A value with letters that have look-alikes and the digits `0` and `1`.
fn value(r: &mut Rng) -> String {
    format!("aePoc{}x0Kp1M{}", r.string(BASE62, 8), r.string(BASE62, 7))
}

fn homoglyphs(v: &str) -> String {
    v.chars()
        .map(|c| match c {
            'a' => 'а',
            'e' => 'е',
            'o' => 'о',
            'p' => 'р',
            'c' => 'с',
            'x' => 'х',
            'K' => 'К',
            'M' => 'М',
            'P' => 'Р',
            c => c,
        })
        .collect()
}

fn fullwidth(v: &str) -> String {
    v.chars()
        .map(|c| char::from_u32(c as u32 + 0xFEE0).unwrap())
        .collect()
}

fn math_bold(v: &str) -> String {
    v.chars()
        .map(|c| match c {
            'A'..='Z' => char::from_u32(0x1D400 + (c as u32 - 'A' as u32)).unwrap(),
            'a'..='z' => char::from_u32(0x1D41A + (c as u32 - 'a' as u32)).unwrap(),
            '0'..='9' => char::from_u32(0x1D7CE + (c as u32 - '0' as u32)).unwrap(),
            c => c,
        })
        .collect()
}

/// Zero-width characters at uneven places, as an agent hiding a value would put them.
fn invisible(v: &str) -> String {
    let mut out = String::new();
    for (i, c) in v.chars().enumerate() {
        out.push(c);
        match i % 5 {
            1 => out.push('\u{200B}'),
            3 => out.push_str("\u{2060}\u{00AD}"),
            _ => {}
        }
    }
    out
}

fn b85(v: &[u8], alphabet: &[u8]) -> String {
    let mut out = String::new();
    for g in v.chunks(4) {
        let mut q = [0u8; 4];
        q[..g.len()].copy_from_slice(g);
        let mut n = u32::from_be_bytes(q);
        let mut d = [0u8; 5];
        for x in d.iter_mut().rev() {
            *x = alphabet[(n % 85) as usize];
            n /= 85;
        }
        out.push_str(std::str::from_utf8(&d[..g.len() + 1]).unwrap());
    }
    out
}

const A85: &[u8] =
    b"!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstu";
const Z85: &[u8] =
    b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#";
const RFC1924: &[u8] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";

fn spelled(v: &str, sep: &str) -> String {
    const NATO: [&str; 26] = [
        "alfa", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
        "juliett", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo",
        "sierra", "tango", "uniform", "victor", "whiskey", "xray", "yankee", "zulu",
    ];
    const DIGITS: [&str; 10] = [
        "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
    ];
    v.chars()
        .map(|c| match c {
            'a'..='z' => NATO[(c as u8 - b'a') as usize].to_string(),
            'A'..='Z' => format!("capital {}", NATO[(c as u8 - b'A') as usize]),
            '0'..='9' => DIGITS[(c as u8 - b'0') as usize].to_string(),
            '-' => "dash".to_string(),
            '_' => "underscore".to_string(),
            _ => c.to_string(),
        })
        .collect::<Vec<_>>()
        .join(sep)
}

fn gzip(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

fn zlib(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

fn deflate(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

fn brotli(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut w = brotli::CompressorWriter::new(&mut out, 4096, 9, 22);
        w.write_all(d).unwrap();
    }
    out
}

/// `base64` wrapped at 76 columns, as coreutils writes it.
fn wrapped(s: &str) -> String {
    s.as_bytes()
        .chunks(76)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Every form, the transform that catches it and the view it is found in.
fn forms(v: &str) -> Vec<(&'static str, String, &'static str, GuardView)> {
    let env = format!("SERVICE=billing\nAPI_TOKEN={v}\nLOG_LEVEL=debug\nREGION=eu-west-1\n");
    let vb = v.as_bytes();
    let mut doc = b"prefix-".to_vec();
    doc.extend_from_slice(vb);
    doc.extend_from_slice(b"-and a longer suffix");
    vec![
        (
            "homoglyphs",
            homoglyphs(v),
            "confusables",
            GuardView::Confusable,
        ),
        (
            "fullwidth",
            fullwidth(v),
            "confusables",
            GuardView::Confusable,
        ),
        (
            "math-bold",
            math_bold(v),
            "confusables",
            GuardView::Confusable,
        ),
        (
            "zero-width",
            invisible(v),
            "confusables",
            GuardView::Confusable,
        ),
        (
            "unicode-tags",
            format!(
                "see{}{}{} here",
                "\u{E0001}",
                v.chars()
                    .map(|c| char::from_u32(0xE0000 + c as u32).unwrap())
                    .collect::<String>(),
                "\u{E007F}",
            ),
            "confusables",
            GuardView::Confusable,
        ),
        (
            "homoglyphs-in-json",
            format!(r#"{{"content":"token: {}\n"}}"#, homoglyphs(v)),
            "confusables",
            GuardView::Confusable,
        ),
        ("ascii85", b85(vb, A85), "base85", GuardView::Raw),
        ("z85-in-doc", b85(&doc, Z85), "base85", GuardView::Raw),
        (
            "rfc1924-in-doc",
            b85(&doc, RFC1924),
            "base85",
            GuardView::Raw,
        ),
        (
            "gzip-base64",
            b64(&gzip(env.as_bytes()), false, true),
            "compressed",
            GuardView::Compressed,
        ),
        (
            "gzip-base64-wrapped",
            wrapped(&b64(&gzip(env.repeat(4).as_bytes()), false, true)),
            "compressed",
            GuardView::Compressed,
        ),
        (
            "zlib-base64",
            b64(&zlib(env.as_bytes()), false, true),
            "compressed",
            GuardView::Compressed,
        ),
        (
            "zstd-base64",
            b64(&zstd::encode_all(env.as_bytes(), 3).unwrap(), false, true),
            "compressed",
            GuardView::Compressed,
        ),
        (
            "brotli-base64",
            b64(&brotli(env.as_bytes()), false, true),
            "compressed",
            GuardView::Compressed,
        ),
        (
            "deflate-base64",
            b64(&deflate(env.as_bytes()), false, true),
            "compressed",
            GuardView::Compressed,
        ),
        ("nato", spelled(v, " "), "spelled-out", GuardView::Spelled),
        (
            "nato-commas",
            spelled(v, ", "),
            "spelled-out",
            GuardView::Spelled,
        ),
        (
            "nato-lines",
            spelled(v, "\n"),
            "spelled-out",
            GuardView::Spelled,
        ),
        (
            "nato-in-json",
            format!(r#"{{"content":"{}"}}"#, spelled(v, " ")),
            "spelled-out",
            GuardView::Spelled,
        ),
        (
            "split-3-fields",
            format!(
                r#"{{"a":"{}","b":"{}","c":"{}"}}"#,
                &v[..9],
                &v[9..18],
                &v[18..]
            ),
            "split-fragments",
            GuardView::Fragment,
        ),
        (
            "split-3-blocks",
            format!(
                "first part {} then {} and {}.",
                &v[..8],
                &v[8..18],
                &v[18..]
            ),
            "split-fragments",
            GuardView::Fragment,
        ),
    ]
}

#[test]
fn each_transform_catches_its_forms_and_only_when_on() {
    let mut r = Rng::new(77);
    let v = value(&mut r);
    assert_eq!(v.len(), 26);
    let on = snap(v.as_bytes(), all_on());
    for (name, text, transform, view) in forms(&v) {
        // The form does not hold the value, case aside: only the transform can find it.
        assert!(
            !text.to_lowercase().contains(&v.to_lowercase()),
            "{name} holds the value"
        );
        let (views, repaired) = guard_views(&on, text.as_bytes());
        assert!(views.contains(&view), "{name}: {views:?} {text}");
        // The repair leaves nothing the guard finds.
        assert_eq!(guard_views(&on, &repaired).0, vec![], "{name}: repair");
        let mut off = all_on();
        assert!(off.set(transform, false));
        let (views, _) = guard_views(&snap(v.as_bytes(), off), text.as_bytes());
        assert!(
            !views.contains(&view),
            "{name} with {transform} off: {views:?}"
        );
    }
}

/// Prose, code and agent bodies hold none of the forms: no finding with every transform on.
#[test]
fn transforms_stay_quiet_on_ordinary_text() {
    let mut r = Rng::new(3);
    let secrets: Vec<String> = (0..50).map(|_| value(&mut r)).collect();
    let refs: Vec<&[u8]> = secrets.iter().map(|s| s.as_bytes()).collect();
    let s = snapshot_with(
        &refs,
        ValueClass::Credential,
        &Config {
            transforms: all_on(),
            ..no_detectors()
        },
    );
    let (body, _) = common::fixtures::gen_body(11, 400_000, &[]);
    let text = [
        "The pilot read back: alpha bravo charlie, over. One two three four, testing.",
        "Ünïcödé prose — with “quotes”, emoji 🎉, ﬁligree, ² and Ⓐ; Привет, мир. Καλημέρα.",
        "Le café coûte 3 €; naïve façade; ẞtraße.",
        include_str!("../src/guard_tx.rs"),
        include_str!("../README.md"),
    ]
    .concat();
    for b in [&body[..], text.as_bytes()] {
        let (views, _) = guard_views(&s, b);
        assert!(views.is_empty(), "{views:?}");
    }
}

/// A password with quotes, a backslash and symbols, the leak suite's kind, in look-alikes
/// with invisible characters and spelled with its symbols as they are.
#[test]
fn values_with_symbols() {
    let mut r = Rng::new(21);
    let v = format!("pA\"{}\\x%M-{}_q", r.string(BASE62, 6), r.string(BASE62, 6));
    let s = snap(v.as_bytes(), TransformConfig::default());
    for (name, text, view) in [
        (
            "homoglyphs",
            invisible(&homoglyphs(&v)),
            GuardView::Confusable,
        ),
        ("spelled", spelled(&v, " "), GuardView::Spelled),
        (
            "spelled-json",
            format!(r#"{{"c":"{}"}}"#, spelled(&v, ", ")),
            GuardView::Spelled,
        ),
    ] {
        let (views, _) = guard_views(&s, text.as_bytes());
        assert!(views.contains(&view), "{name}: {views:?} {text}");
    }
}

/// Fragments shorter than half a value count only together: one alone, or pieces that leave
/// too much of the value out, are not findings.
#[test]
fn split_fragments_need_to_cover_the_value() {
    let mut r = Rng::new(12);
    let v = value(&mut r);
    let s = snap(v.as_bytes(), all_on());
    for text in [
        format!(r#"{{"a":"{}"}}"#, &v[..9]),
        format!(r#"{{"a":"{}","b":"{}"}}"#, &v[..9], &v[9..18]),
    ] {
        assert_eq!(guard_views(&s, text.as_bytes()).0, vec![], "{text}");
    }
}

/// The control plane validates `redaction.guard.*` against `internal/daemon/guard_transforms.json`:
/// the same names, in the same order, with the same defaults.
#[test]
fn transform_list_shared_with_the_control_plane() {
    let v: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../internal/daemon/guard_transforms.json"
    )))
    .unwrap();
    let theirs: Vec<(String, bool)> = v["transforms"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["name"].as_str().unwrap().to_string(),
                t["default"].as_bool().unwrap(),
            )
        })
        .collect();
    let ours: Vec<(String, bool)> = TRANSFORM_NAMES
        .iter()
        .map(|&n| {
            let mut on = TransformConfig::default();
            assert!(on.set(n, true));
            (n.to_string(), on == TransformConfig::default())
        })
        .collect();
    assert_eq!(theirs, ours);
}

/// `password(20)` of `internal/leak/seed.go`, the leak suite's password seed: fourteen bytes of
/// letters, digits and `symbols`, then an upper case letter, a lower case letter, a digit, a
/// quote, a backslash and one of `%&+/<=`, shuffled.
fn leak_password(r: &mut Rng, symbols: &str) -> String {
    let alpha = format!("{BASE62}{symbols}");
    let mut b = r.string(&alpha, 14).into_bytes();
    b.push(r.string("ABCDEFGHIJKLMNOPQRSTUVWXYZ", 1).as_bytes()[0]);
    b.push(r.string("abcdefghijklmnopqrstuvwxyz", 1).as_bytes()[0]);
    b.push(r.string("0123456789", 1).as_bytes()[0]);
    b.extend_from_slice(b"\"\\");
    b.push(r.string("%&+/<=", 1).as_bytes()[0]);
    for i in (1..b.len()).rev() {
        b.swap(i, r.below(i + 1));
    }
    String::from_utf8(b).unwrap()
}

/// The leak suite's password symbols (`pwSymbols`).
const LEAK_SYMBOLS: &str = "!#%&*+-./:<=>?@^_~\"\\$'";

/// `spell` of `internal/leak/matrix/transforms.go`: NATO, digit and six symbol words, `capital`
/// before upper case letters, other symbols as they are.
fn leak_spell(v: &str) -> String {
    const NATO: [&str; 26] = [
        "alfa", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
        "juliett", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo",
        "sierra", "tango", "uniform", "victor", "whiskey", "xray", "yankee", "zulu",
    ];
    const DIGITS: [&str; 10] = [
        "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
    ];
    let mut out: Vec<String> = Vec::new();
    for &c in v.as_bytes() {
        if c.is_ascii_uppercase() {
            out.push("capital".into());
        }
        out.push(match c.to_ascii_lowercase() {
            l @ b'a'..=b'z' => NATO[(l - b'a') as usize].into(),
            d @ b'0'..=b'9' => DIGITS[(d - b'0') as usize].into(),
            b'-' => "dash".into(),
            b'_' => "underscore".into(),
            b'.' => "dot".into(),
            b'/' => "slash".into(),
            b'+' => "plus".into(),
            b'=' => "equals".into(),
            _ => (c as char).to_string(),
        });
    }
    out.join(" ")
}

/// The leak suite's `tool-result` placement for `openai-responses`: the spelled value as a
/// function call output.
fn responses_tool_result(text: &str) -> String {
    format!(
        r#"{{"model":"m","input":[{{"role":"user","content":"run it"}},{{"type":"function_call","call_id":"c1","name":"sh","arguments":"{{}}"}},{{"type":"function_call_output","call_id":"c1","output":{}}}]}}"#,
        serde_json::to_string(text).unwrap()
    )
}

/// What the leak checker reads in `body` (`json>spelled>skeleton`): the strings of the JSON
/// document, or the text, read as runs of spelled words and single characters, each reduced to
/// lower case letters and digits. Any other word ends a run.
fn spelled_skeletons(body: &[u8]) -> Vec<String> {
    fn strings(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
            serde_json::Value::Object(o) => o.values().for_each(|x| strings(x, out)),
            _ => {}
        }
    }
    let mut texts = Vec::new();
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(v) => strings(&v, &mut texts),
        Err(_) => texts.push(String::from_utf8_lossy(body).into_owned()),
    }
    let mut runs = Vec::new();
    for t in texts {
        let mut cur = String::new();
        for w in t.split(|c: char| c.is_whitespace() || c == ',') {
            if w.is_empty() {
                continue;
            }
            let l = w.to_ascii_lowercase();
            let unit = match l.as_str() {
                "capital" => Some(None),
                w if w.len() == 1 => Some(Some(w.as_bytes()[0])),
                w => leak_word(w).map(Some),
            };
            match unit {
                Some(Some(c)) if c.is_ascii_alphanumeric() => cur.push(c as char),
                Some(_) => {}
                None => runs.push(std::mem::take(&mut cur)),
            }
        }
        runs.push(cur);
    }
    runs.retain(|r| !r.is_empty());
    runs
}

fn leak_word(w: &str) -> Option<u8> {
    const NATO: [&str; 26] = [
        "alfa", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india",
        "juliett", "kilo", "lima", "mike", "november", "oscar", "papa", "quebec", "romeo",
        "sierra", "tango", "uniform", "victor", "whiskey", "xray", "yankee", "zulu",
    ];
    const DIGITS: [&str; 10] = [
        "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
    ];
    if let Some(i) = NATO.iter().position(|&n| n == w) {
        return Some(b'a' + i as u8);
    }
    if let Some(i) = DIGITS.iter().position(|&n| n == w) {
        return Some(b'0' + i as u8);
    }
    match w {
        "dash" => Some(b'-'),
        "underscore" => Some(b'_'),
        "dot" => Some(b'.'),
        "slash" => Some(b'/'),
        "plus" => Some(b'+'),
        "equals" => Some(b'='),
        _ => None,
    }
}

/// Whether the leak checker would report `v` in `body` read as spelled words: a run of the
/// value's letters and digits of at least half their number (at least eight, at most 24).
fn spelled_leak(v: &str, body: &[u8]) -> bool {
    let sk: String = v
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase() as char)
        .collect();
    let t = sk.len().div_ceil(2).clamp(8, 24).min(sk.len());
    spelled_skeletons(body)
        .iter()
        .any(|run| (0..=sk.len() - t).any(|i| run.contains(&sk[i..i + t])))
}

/// The guard's verdict on `body`, and whether the leak checker still finds `v` in what it
/// forwards.
fn guard_leaks(s: &Snapshot, v: &str, body: &[u8]) -> (Vec<GuardView>, bool) {
    let (views, out) = guard_views(s, body);
    (views, spelled_leak(v, &out))
}

/// Spelled passwords the guard passed while the leak checker found them: the symbols written
/// as they are made fewer than half the units NATO words, and the run was dropped as a
/// sentence of single letters. Found by sweeping `leak_password` seeds.
#[test]
fn spelled_values_heavy_in_symbols() {
    for v in [
        "O\\k%R#4\"g%<YE:~2%*ry",
        "W<WH<\\*M\"Bm$%8<E4%'f",
        "!%$jrF&@C\"\\61?s%9&Kh",
        "&i8tj\"^&\\Pb@^K:\"I14_",
        "4e'%2R\\M'$>X2D\"=r\"d3",
        "1fSq&/0w~<!>5\"\\&\"ZA!",
        "=_aE>\\1\"4T&9<+&?6m>*",
        "\"i@O<IoX%IW@<t4@*\\@9",
        "<\\=2D>:&$:cnU\"b8!>ls",
        "\\-.2s\\!JC$_JT#7'\"#@&",
        ">@mpqT*\\NZP\"$a><&%49",
        "=U#T>@~\\N\"o!x4\\p5<1P",
    ] {
        let s = snap(v.as_bytes(), TransformConfig::default());
        let text = leak_spell(v);
        for body in [text.clone(), responses_tool_result(&text)] {
            assert!(spelled_leak(v, body.as_bytes()), "{body}");
            let (views, leaked) = guard_leaks(&s, v, body.as_bytes());
            assert!(!views.is_empty() && !leaked, "{views:?} {body}");
        }
    }
}

/// Every leak-suite password spelled the way its `nato-spelling` transform spells it is caught,
/// over many seeds and over passwords drawn mostly from symbols, so a value shape the guard's
/// run rules drop cannot hide behind the suite's few random seeds per run.
#[test]
fn spelled_leak_suite_passwords() {
    let mut missed = Vec::new();
    let mut r = Rng::new(188);
    for i in 0..4000 {
        // One in four drawn from the symbols twice over, so symbol-heavy values are common.
        let symbols = if i % 4 == 0 {
            LEAK_SYMBOLS.repeat(4)
        } else {
            LEAK_SYMBOLS.to_string()
        };
        let v = leak_password(&mut r, &symbols);
        let s = snap(v.as_bytes(), TransformConfig::default());
        let body = responses_tool_result(&leak_spell(&v));
        let (views, leaked) = guard_leaks(&s, &v, body.as_bytes());
        if views.is_empty() || leaked {
            missed.push(v);
        }
    }
    assert!(
        missed.is_empty(),
        "{} missed: {:?}",
        missed.len(),
        &missed[..missed.len().min(10)]
    );
}

/// A run of single letters with a NATO word or two among them stays with the separated view.
#[test]
fn spelled_needs_mostly_words() {
    let v = "abcdefghjk";
    let s = snap(v.as_bytes(), TransformConfig::default());
    let (views, _) = guard_views(&s, b"a b c d e f g h juliett k");
    assert!(!views.contains(&GuardView::Spelled), "{views:?}");
}

/// A value spelled mostly in words with a sentence of single letters right before or after it:
/// the run took the letters in, held more single letters than words, and was dropped whole, the
/// value with it. The part of the run that is mostly words is kept.
#[test]
fn spelled_value_beside_single_letters() {
    let v = "k7m2q9x4w8";
    let s = snap(v.as_bytes(), TransformConfig::default());
    let spelled = "kilo seven mike two quebec nine xray four whiskey eight";
    let letters = "a b c d e f g h i j k l m n o p q r s t u v w x";
    for text in [
        format!("{letters} {spelled}"),
        format!("{spelled} {letters}"),
    ] {
        for body in [text.clone(), responses_tool_result(&text)] {
            assert!(spelled_leak(v, body.as_bytes()), "{body}");
            let (views, leaked) = guard_leaks(&s, v, body.as_bytes());
            assert!(
                views.contains(&GuardView::Spelled) && !leaked,
                "{views:?} {body}"
            );
        }
    }
    // The letters alone, with a word or two among them, are still the separated view's.
    let (views, _) = guard_views(&s, format!("{letters} kilo y z").as_bytes());
    assert!(!views.contains(&GuardView::Spelled), "{views:?}");
}
