//! Encoded forms of a value that the redactor matches in raw request bytes (design D2).
//!
//! The redactor never decodes the request; instead every value is compiled together with the
//! byte strings it turns into under the encodings agents and their tools commonly apply.

use std::fmt;
use zeroize::Zeroizing;

/// Base64 alphabet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum B64Alphabet {
    /// RFC 4648 section 4 (`+`, `/`).
    Standard,
    /// RFC 4648 section 5 (`-`, `_`).
    UrlSafe,
}

/// One encoded form of a value. Reported in [`crate::Hit`] so audits can name the encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Variant {
    /// The value's own bytes.
    Raw,
    /// JSON string content, minimal escaping (`"`, `\`, control characters).
    Json,
    /// JSON with `/` escaped as `\/` (PHP, some Java encoders).
    JsonSlash,
    /// JSON with non-ASCII escaped as lowercase `\uXXXX` (Python `ensure_ascii`).
    JsonAscii,
    /// JSON with non-ASCII escaped as lowercase `\uXXXX` and `/` as `\/` (PHP default).
    JsonAsciiSlash,
    /// JSON with every `\u` escape in uppercase hex.
    JsonAsciiUpper,
    /// JSON with `<`, `>`, `&`, U+2028 and U+2029 escaped (Go `encoding/json`).
    JsonHtml,
    /// JSON with `<`, `>`, `&`, `=`, `'`, U+2028 and U+2029 escaped (Gson).
    JsonHtmlGson,
    /// JSON text embedded in JSON strings, escaped `depth` times (2 or more). The inner levels
    /// use one of the single-level styles above, the outer levels one of minimal, Go HTML-safe
    /// or `\uXXXX` non-ASCII escaping.
    JsonNested {
        /// Escaping levels, 2 to [`MAX_JSON_DEPTH`].
        depth: u8,
    },
    /// The stable inner substring of the value base64-encoded at byte offset `offset` (0 to 2)
    /// inside a longer stream: every character whose six bits come only from the value.
    Base64 {
        /// Alphabet.
        alphabet: B64Alphabet,
        /// Byte offset of the value within its 3-byte group.
        offset: u8,
    },
    /// The complete base64 encoding of the value on its own (used for short values, which are not
    /// matched as inner fragments).
    Base64Whole {
        /// Alphabet.
        alphabet: B64Alphabet,
        /// Whether `=` padding is included.
        padded: bool,
    },
    /// Lowercase hexadecimal.
    HexLower,
    /// Uppercase hexadecimal.
    HexUpper,
    /// Percent-encoding of everything but RFC 3986 unreserved characters, `%2F` style.
    UrlUpper,
    /// As [`Variant::UrlUpper`] with lowercase hex digits, `%2f` style.
    UrlLower,
    /// `application/x-www-form-urlencoded`: space as `+`, uppercase hex.
    UrlForm,
    /// Percent-encoding that keeps `/` (Python `urllib.parse.quote`).
    UrlKeepSlash,
    /// Percent-encoding that keeps `!'()*` (JavaScript `encodeURIComponent`).
    UrlComponent,
    /// A longer value around the match of a value nested in it (`test` inside `sk-test-...`),
    /// in a form the redactor does not compile (a wrapped hex dump, `xxd`): the guard's decoders
    /// found it in the input, and the whole span gets the longer value's placeholder. Never a
    /// compiled pattern.
    Enclosing,
    /// A run of a value of several words, raw or JSON-escaped, as long as the guard's fragment
    /// rule needs (half the value, at least the minimum length): the first name and the space
    /// after it, for a name.
    Fragment,
}

impl Variant {
    /// Whether the form keeps the value's characters as they are, JSON escapes aside (raw and
    /// every JSON form), so its match is bounded by the text around it.
    pub(crate) fn is_textual(self) -> bool {
        matches!(
            self,
            Self::Raw
                | Self::Json
                | Self::JsonSlash
                | Self::JsonAscii
                | Self::JsonAsciiSlash
                | Self::JsonAsciiUpper
                | Self::JsonHtml
                | Self::JsonHtmlGson
                | Self::JsonNested { .. }
        )
    }
}

impl Variant {
    /// Whether the form is one of the percent-encodings.
    pub(crate) fn is_url(self) -> bool {
        matches!(
            self,
            Self::UrlUpper
                | Self::UrlLower
                | Self::UrlForm
                | Self::UrlKeepSlash
                | Self::UrlComponent
        )
    }
}

impl fmt::Display for Variant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Raw => "raw",
            Self::Json => "json",
            Self::JsonSlash => "json-slash",
            Self::JsonAscii => "json-ascii",
            Self::JsonAsciiSlash => "json-ascii-slash",
            Self::JsonAsciiUpper => "json-ascii-upper",
            Self::JsonHtml => "json-html",
            Self::JsonHtmlGson => "json-html-gson",
            Self::JsonNested { depth } => return write!(f, "json-nested-{depth}"),
            Self::Base64 {
                alphabet: B64Alphabet::Standard,
                offset,
            } => return write!(f, "base64-{offset}"),
            Self::Base64 {
                alphabet: B64Alphabet::UrlSafe,
                offset,
            } => return write!(f, "base64url-{offset}"),
            Self::Base64Whole {
                alphabet: B64Alphabet::Standard,
                padded: true,
            } => "base64-whole-padded",
            Self::Base64Whole {
                alphabet: B64Alphabet::Standard,
                padded: false,
            } => "base64-whole",
            Self::Base64Whole {
                alphabet: B64Alphabet::UrlSafe,
                padded: true,
            } => "base64url-whole-padded",
            Self::Base64Whole {
                alphabet: B64Alphabet::UrlSafe,
                padded: false,
            } => "base64url-whole",
            Self::HexLower => "hex",
            Self::HexUpper => "hex-upper",
            Self::Enclosing => "enclosing",
            Self::Fragment => "fragment",
            Self::UrlUpper => "url",
            Self::UrlLower => "url-lower",
            Self::UrlForm => "url-form",
            Self::UrlKeepSlash => "url-keep-slash",
            Self::UrlComponent => "url-component",
        };
        f.write_str(s)
    }
}

const LHEX: &[u8; 16] = b"0123456789abcdef";
const UHEX: &[u8; 16] = b"0123456789ABCDEF";
const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
struct JsonStyle {
    slash: bool,
    ascii: bool,
    upper: bool,
    html: bool,
    gson: bool,
}

/// Appends `s` as JSON string content (without quotes), minimal escaping.
///
/// This is the encoder the stream restorer uses to re-encode restored text.
pub fn json_escape_into(out: &mut Vec<u8>, s: &[u8]) {
    json_escape_styled(out, s, JsonStyle::default());
}

fn push_u4(out: &mut Vec<u8>, x: u32, upper: bool) {
    let h = if upper { UHEX } else { LHEX };
    out.extend_from_slice(b"\\u");
    for sh in [12, 8, 4, 0] {
        out.push(h[((x >> sh) & 15) as usize]);
    }
}

fn json_escape_styled(out: &mut Vec<u8>, s: &[u8], st: JsonStyle) {
    // Non-ASCII handling needs whole characters; invalid UTF-8 is copied as is.
    let text = if st.ascii || st.html {
        std::str::from_utf8(s).ok()
    } else {
        None
    };
    if let Some(text) = text {
        for ch in text.chars() {
            let c = ch as u32;
            if c < 0x80 {
                json_escape_ascii(out, c as u8, st);
            } else if st.ascii || (st.html && (c == 0x2028 || c == 0x2029)) {
                if c >= 0x10000 {
                    let r = c - 0x10000;
                    push_u4(out, 0xD800 + (r >> 10), st.upper);
                    push_u4(out, 0xDC00 + (r & 0x3FF), st.upper);
                } else {
                    push_u4(out, c, st.upper);
                }
            } else {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
        return;
    }
    for &c in s {
        if c < 0x80 {
            json_escape_ascii(out, c, st);
        } else {
            out.push(c);
        }
    }
}

fn json_escape_ascii(out: &mut Vec<u8>, c: u8, st: JsonStyle) {
    match c {
        b'"' => out.extend_from_slice(b"\\\""),
        b'\\' => out.extend_from_slice(b"\\\\"),
        b'/' if st.slash => out.extend_from_slice(b"\\/"),
        b'\n' => out.extend_from_slice(b"\\n"),
        b'\r' => out.extend_from_slice(b"\\r"),
        b'\t' => out.extend_from_slice(b"\\t"),
        0x08 => out.extend_from_slice(b"\\b"),
        0x0c => out.extend_from_slice(b"\\f"),
        b'<' | b'>' | b'&' if st.html => push_u4(out, u32::from(c), st.upper),
        b'=' | b'\'' if st.gson => push_u4(out, u32::from(c), st.upper),
        0..0x20 => push_u4(out, u32::from(c), st.upper),
        _ => out.push(c),
    }
}

/// What a match of form `variant` stands for: `form` decoded, escape letters and hex digits in
/// either case. `None` for the forms whose letters are not the value's (hex, base64: their case
/// says nothing about the value's) and for bytes that do not decode.
pub(crate) fn decode(variant: Variant, form: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    match variant {
        Variant::Raw => Some(Zeroizing::new(form.to_vec())),
        Variant::Json
        | Variant::JsonSlash
        | Variant::JsonAscii
        | Variant::JsonAsciiSlash
        | Variant::JsonAsciiUpper
        | Variant::JsonHtml
        | Variant::JsonHtmlGson => json_unescape(form),
        Variant::JsonNested { depth } => {
            let mut cur = json_unescape(form)?;
            for _ in 1..depth {
                cur = json_unescape(&cur)?;
            }
            Some(cur)
        }
        Variant::UrlUpper
        | Variant::UrlLower
        | Variant::UrlKeepSlash
        | Variant::UrlComponent
        | Variant::UrlForm => percent_decode(form, variant == Variant::UrlForm),
        _ => None,
    }
}

fn hex_digit(c: u8) -> Option<u32> {
    char::from(c).to_digit(16)
}

fn hex4(b: &[u8]) -> Option<u32> {
    b.iter().try_fold(0, |a, &c| Some(a << 4 | hex_digit(c)?))
}

/// One level of JSON string unescaping (escape letters in either case).
fn json_unescape(s: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\\' {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let e = s.get(i + 1)?.to_ascii_lowercase();
        i += 2;
        let c = match e {
            b'"' | b'\\' | b'/' => u32::from(e),
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => u32::from(b'\n'),
            b'r' => u32::from(b'\r'),
            b't' => u32::from(b'\t'),
            b'u' => {
                let hi = hex4(s.get(i..i + 4)?)?;
                i += 4;
                if (0xD800..0xDC00).contains(&hi) {
                    if s.get(i) != Some(&b'\\') || !matches!(s.get(i + 1), Some(b'u' | b'U')) {
                        return None;
                    }
                    let lo = hex4(s.get(i + 2..i + 6)?)?;
                    if !(0xDC00..0xE000).contains(&lo) {
                        return None;
                    }
                    i += 6;
                    0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                } else {
                    hi
                }
            }
            _ => return None,
        };
        let mut buf = [0u8; 4];
        out.extend_from_slice(char::from_u32(c)?.encode_utf8(&mut buf).as_bytes());
    }
    Some(out)
}

/// Percent-decoding (hex digits in either case); `plus` reads `+` as a space.
fn percent_decode(s: &[u8], plus: bool) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'%' => {
                let h = hex_digit(*s.get(i + 1)?)?;
                let l = hex_digit(*s.get(i + 2)?)?;
                out.push(u8::try_from(h << 4 | l).ok()?);
                i += 3;
            }
            b'+' if plus => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Some(out)
}

/// The stable inner base64 substring of `v` placed at byte offset `k` of a stream.
fn b64_stable(alpha: &[u8; 64], v: &[u8], k: usize) -> Vec<u8> {
    let total = k + v.len();
    let mut full = Vec::with_capacity(total.div_ceil(3) * 4);
    let mut i = 0;
    let byte = |j: usize| if j < k { 0 } else { v[j - k] };
    while i < total {
        let n = (total - i).min(3);
        let b0 = u32::from(byte(i));
        let b1 = if n > 1 { u32::from(byte(i + 1)) } else { 0 };
        let b2 = if n > 2 { u32::from(byte(i + 2)) } else { 0 };
        let x = (b0 << 16) | (b1 << 8) | b2;
        for q in 0..=n {
            full.push(alpha[((x >> (18 - 6 * q)) & 63) as usize]);
        }
        i += 3;
    }
    // Characters fully inside the value's bits: from ceil(8k/6) to floor(8(k+len)/6).
    let js = (8 * k).div_ceil(6);
    let je = (8 * total) / 6;
    if je <= js {
        return Vec::new();
    }
    full[js..je].to_vec()
}

fn b64_whole(alpha: &[u8; 64], v: &[u8], padded: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len().div_ceil(3) * 4);
    for ch in v.chunks(3) {
        let b0 = u32::from(ch[0]);
        let b1 = ch.get(1).map_or(0, |&b| u32::from(b));
        let b2 = ch.get(2).map_or(0, |&b| u32::from(b));
        let x = (b0 << 16) | (b1 << 8) | b2;
        for q in 0..=ch.len() {
            out.push(alpha[((x >> (18 - 6 * q)) & 63) as usize]);
        }
        if padded {
            out.extend(std::iter::repeat_n(b'=', 3 - ch.len()));
        }
    }
    out
}

fn hex(v: &[u8], upper: bool) -> Vec<u8> {
    let h = if upper { UHEX } else { LHEX };
    let mut out = Vec::with_capacity(v.len() * 2);
    for &b in v {
        out.push(h[usize::from(b >> 4)]);
        out.push(h[usize::from(b & 15)]);
    }
    out
}

#[derive(Clone, Copy)]
enum UrlStyle {
    Upper,
    Lower,
    Form,
    KeepSlash,
    Component,
}

fn url(v: &[u8], style: UrlStyle) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() * 3);
    for &c in v {
        let keep = c.is_ascii_alphanumeric()
            || matches!(c, b'-' | b'.' | b'_' | b'~')
            || (matches!(style, UrlStyle::KeepSlash) && c == b'/')
            || (matches!(style, UrlStyle::Component)
                && matches!(c, b'!' | b'\'' | b'(' | b')' | b'*'));
        if keep {
            out.push(c);
        } else if c == b' ' && matches!(style, UrlStyle::Form) {
            out.push(b'+');
        } else {
            let h = if matches!(style, UrlStyle::Lower) {
                LHEX
            } else {
                UHEX
            };
            out.extend_from_slice(&[b'%', h[usize::from(c >> 4)], h[usize::from(c & 15)]]);
        }
    }
    out
}

/// Deepest JSON string nesting `redaction.json_depth` accepts.
pub const MAX_JSON_DEPTH: usize = 4;
/// Default `redaction.json_depth`.
pub const DEFAULT_JSON_DEPTH: usize = 3;

const MIN: JsonStyle = JsonStyle {
    slash: false,
    ascii: false,
    upper: false,
    html: false,
    gson: false,
};

/// Single-level JSON styles, in variant order: minimal (`serde_json`, JavaScript `JSON.stringify`),
/// `\/` (some Java), `\uXXXX` non-ASCII (Python `ensure_ascii`), PHP, upper-case `\u`, Go
/// `encoding/json`, Gson.
const SINGLE: [(Variant, JsonStyle); 7] = [
    (Variant::Json, MIN),
    (Variant::JsonSlash, JsonStyle { slash: true, ..MIN }),
    (Variant::JsonAscii, JsonStyle { ascii: true, ..MIN }),
    (
        Variant::JsonAsciiSlash,
        JsonStyle {
            ascii: true,
            slash: true,
            ..MIN
        },
    ),
    (
        Variant::JsonAsciiUpper,
        JsonStyle {
            ascii: true,
            upper: true,
            ..MIN
        },
    ),
    (Variant::JsonHtml, JsonStyle { html: true, ..MIN }),
    (
        Variant::JsonHtmlGson,
        JsonStyle {
            html: true,
            gson: true,
            ..MIN
        },
    ),
];

/// Styles of the outer levels of nested JSON: the serialisers agents write request bodies and
/// tool results with (Rust and JavaScript, Go, Python).
const OUTER: [JsonStyle; 3] = [
    MIN,
    JsonStyle { html: true, ..MIN },
    JsonStyle { ascii: true, ..MIN },
];

/// Bytes some JSON style escapes: a value without any of them reads the same at every depth.
fn json_sensitive(v: &[u8]) -> bool {
    v.iter().any(|&c| {
        !(0x20..0x80).contains(&c)
            || matches!(c, b'"' | b'\\' | b'/' | b'<' | b'>' | b'&' | b'=' | b'\'')
    })
}

/// Pushes the forms of `v` as JSON text nested in JSON strings, two to `depth` levels deep: the
/// tool-call `arguments` string holding JSON, a tool result whose text is `JSON.stringify` of an
/// object holding a JSON string, an MCP text block wrapping a JSON result.
///
/// A nesting is written by two programs at most: the inner levels in any single-level style (the
/// model or the tool), the outer levels in one of [`OUTER`] (the agent). So the forms are every
/// `inner^k outer^(d-k)` for `1 <= k < d`. Other mixes are left to the guard, which unescapes up to
/// the same depth. Styles only differ on the bytes they escape, so most combinations collapse into
/// the same bytes and the caller's deduplication keeps one.
fn nested_json(v: &[u8], depth: usize, push: &mut impl FnMut(Variant, Vec<u8>)) {
    let depth = depth.min(MAX_JSON_DEPTH);
    if depth < 2 || !json_sensitive(v) {
        return;
    }
    for (_, inner) in SINGLE {
        // inner^k for k = 1 .. depth - 1.
        let mut runs: Vec<Vec<u8>> = Vec::with_capacity(depth - 1);
        runs.push(json_variant(v, inner));
        while runs.len() < depth - 1 {
            let next = json_variant(&runs[runs.len() - 1], inner);
            runs.push(next);
        }
        for outer in OUTER {
            for (k, run) in runs.iter().enumerate() {
                let mut cur = run.clone();
                for d in k + 2..=depth {
                    let next = json_variant(&cur, outer);
                    zeroize::Zeroize::zeroize(&mut cur);
                    cur = next;
                    push(
                        Variant::JsonNested {
                            depth: u8::try_from(d).unwrap_or(u8::MAX),
                        },
                        cur.clone(),
                    );
                }
                zeroize::Zeroize::zeroize(&mut cur);
            }
        }
        for mut r in runs {
            zeroize::Zeroize::zeroize(&mut r);
        }
    }
}

fn json_variant(v: &[u8], st: JsonStyle) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() + 8);
    json_escape_styled(&mut out, v, st);
    out
}

/// Longest value whose runs are compiled ([`fragment_forms`]): a name, an address, a short
/// passphrase. Longer text with spaces is not what a person repeats word by word, and each byte
/// of length is one more pattern.
pub(crate) const MAX_WORDED_LEN: usize = 64;

/// Whether `v` is a value of several words: at most [`MAX_WORDED_LEN`] bytes of printable text
/// (no control character, so no PEM block or other multi-line value) with a space between two
/// other bytes. Its words are ordinary text, so runs of it turn up in ordinary text (`Marlowe `
/// of `Marlowe Quinn` before any other surname), where the guard finds them as fragments.
pub(crate) fn worded(v: &[u8]) -> bool {
    (3..=MAX_WORDED_LEN).contains(&v.len())
        && !v.iter().any(|&c| c < 0x20 || c == 0x7f)
        && v[1..v.len() - 1].contains(&b' ')
}

/// The runs of `v` that the guard counts as fragments, as patterns: from every character
/// boundary, the shortest run of at least `min` bytes that ends on one, short of the whole value,
/// raw and in each single-level JSON style (the guard looks for fragments in the once-unescaped
/// text). Duplicates removed. Matched leftmost and without overlap, these leave no run of `min`
/// bytes behind: such a run starts with one of them.
pub(crate) fn fragment_forms(v: &[u8], min: usize) -> Vec<Zeroizing<Vec<u8>>> {
    let boundary = |i: usize| i == v.len() || v[i] & 0xC0 != 0x80;
    let mut out: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    let mut push = |b: Vec<u8>| {
        let b = Zeroizing::new(b);
        if !out.iter().any(|x| **x == *b) {
            out.push(b);
        }
    };
    for s in (0..v.len()).filter(|&s| boundary(s)) {
        let Some(e) = (s + min..=v.len()).find(|&e| boundary(e)) else {
            break;
        };
        if e - s >= v.len() {
            break;
        }
        let run = &v[s..e];
        push(run.to_vec());
        for (_, st) in SINGLE {
            push(json_variant(run, st));
        }
    }
    out
}

/// Every encoded form of `v` that the redactor matches, in a fixed order, duplicates removed
/// (the first variant producing given bytes wins). `short` selects the short-value rule: verbatim
/// and whole encodings only, never inner base64 fragments. `json_depth` is the deepest JSON string
/// nesting compiled (see [`nested_json`]).
pub(crate) fn variants(v: &[u8], short: bool, json_depth: usize) -> Vec<(Variant, Vec<u8>)> {
    use B64Alphabet::{Standard, UrlSafe};
    let mut out: Vec<(Variant, Vec<u8>)> = Vec::with_capacity(32);
    let mut push = |k: Variant, mut b: Vec<u8>| {
        if !b.is_empty() && !out.iter().any(|(_, x)| *x == b) {
            out.push((k, b));
        } else {
            zeroize::Zeroize::zeroize(&mut b);
        }
    };
    push(Variant::Raw, v.to_vec());
    for (k, st) in SINGLE {
        push(k, json_variant(v, st));
    }
    nested_json(v, json_depth, &mut push);
    if short {
        for (alphabet, table) in [(Standard, B64_STD), (UrlSafe, B64_URL)] {
            for padded in [true, false] {
                push(
                    Variant::Base64Whole { alphabet, padded },
                    b64_whole(table, v, padded),
                );
            }
        }
    } else {
        for (alphabet, table) in [(Standard, B64_STD), (UrlSafe, B64_URL)] {
            for offset in 0..3u8 {
                push(
                    Variant::Base64 { alphabet, offset },
                    b64_stable(table, v, usize::from(offset)),
                );
            }
        }
    }
    push(Variant::HexLower, hex(v, false));
    push(Variant::HexUpper, hex(v, true));
    push(Variant::UrlUpper, url(v, UrlStyle::Upper));
    push(Variant::UrlLower, url(v, UrlStyle::Lower));
    push(Variant::UrlForm, url(v, UrlStyle::Form));
    push(Variant::UrlKeepSlash, url(v, UrlStyle::KeepSlash));
    push(Variant::UrlComponent, url(v, UrlStyle::Component));
    out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::pedantic
)]
mod tests {
    use super::*;

    fn get(v: &[u8], short: bool, k: Variant) -> Option<Vec<u8>> {
        variants(v, short, DEFAULT_JSON_DEPTH)
            .into_iter()
            .find(|(x, _)| *x == k)
            .map(|(_, b)| b)
    }

    fn std_b64(data: &[u8]) -> Vec<u8> {
        b64_whole(B64_STD, data, true)
    }

    #[test]
    fn json_forms() {
        let v = "a/\"\\\n\u{1}é😀<=".as_bytes();
        assert_eq!(
            get(v, false, Variant::Json).unwrap(),
            b"a/\\\"\\\\\\n\\u0001\xc3\xa9\xf0\x9f\x98\x80<="
        );
        assert_eq!(
            get(v, false, Variant::JsonSlash).unwrap(),
            "a\\/\\\"\\\\\\n\\u0001é😀<=".as_bytes()
        );
        assert_eq!(
            get(v, false, Variant::JsonAscii).unwrap(),
            b"a/\\\"\\\\\\n\\u0001\\u00e9\\ud83d\\ude00<="
        );
        assert_eq!(
            get(v, false, Variant::JsonAsciiSlash).unwrap(),
            b"a\\/\\\"\\\\\\n\\u0001\\u00e9\\ud83d\\ude00<="
        );
        assert_eq!(
            get(v, false, Variant::JsonAsciiUpper).unwrap(),
            b"a/\\\"\\\\\\n\\u0001\\u00E9\\uD83D\\uDE00<="
        );
        assert_eq!(
            get(v, false, Variant::JsonHtml).unwrap(),
            "a/\\\"\\\\\\n\\u0001é😀\\u003c=".as_bytes()
        );
        assert_eq!(
            get(v, false, Variant::JsonHtmlGson).unwrap(),
            "a/\\\"\\\\\\n\\u0001é😀\\u003c\\u003d".as_bytes()
        );
        assert_eq!(
            get(b"p\"w", false, Variant::JsonNested { depth: 2 }).unwrap(),
            b"p\\\\\\\"w"
        );
    }

    #[test]
    fn plain_value_dedups() {
        // A base62 value has identical raw, JSON and URL forms: only one survives.
        let vs = variants(b"Zyxwvu0123456789", false, DEFAULT_JSON_DEPTH);
        let kinds: Vec<_> = vs.iter().map(|(k, _)| *k).collect();
        assert_eq!(kinds[0], Variant::Raw);
        assert!(!kinds.contains(&Variant::Json));
        assert!(!kinds.contains(&Variant::UrlUpper));
        assert!(kinds.contains(&Variant::HexLower));
        assert!(kinds.contains(&Variant::HexUpper));
    }

    #[test]
    fn base64_stable_inner_at_every_offset() {
        let v = b"s3cr3t-v@lue-with/odd+bytes\xff";
        for offset in 0..3u8 {
            for (alphabet, table) in [
                (B64Alphabet::Standard, B64_STD),
                (B64Alphabet::UrlSafe, B64_URL),
            ] {
                let inner = b64_stable(table, v, usize::from(offset));
                for pre in [0usize, 3, 6] {
                    for post in [0usize, 1, 2, 5] {
                        let mut stream = vec![b'x'; pre + usize::from(offset)];
                        stream.extend_from_slice(v);
                        stream.extend(std::iter::repeat_n(b'y', post));
                        let enc = b64_whole(table, &stream, true);
                        assert!(
                            enc.windows(inner.len()).any(|w| w == inner.as_slice()),
                            "{alphabet:?} offset {offset} pre {pre} post {post}"
                        );
                    }
                }
                assert!(!inner.is_empty());
            }
        }
    }

    #[test]
    fn base64_whole_for_short() {
        assert_eq!(std_b64(b"hunter2"), b"aHVudGVyMg==");
        let vs = variants(b"hunter2", true, DEFAULT_JSON_DEPTH);
        assert!(vs.iter().any(
            |(k, b)| matches!(k, Variant::Base64Whole { padded: true, .. }) && b == b"aHVudGVyMg=="
        ));
        assert!(vs.iter().any(
            |(k, b)| matches!(k, Variant::Base64Whole { padded: false, .. }) && b == b"aHVudGVyMg"
        ));
        assert!(!vs.iter().any(|(k, _)| matches!(k, Variant::Base64 { .. })));
    }

    #[test]
    fn hex_and_url() {
        assert_eq!(
            get(b"a/b c+\xff", false, Variant::HexLower).unwrap(),
            b"612f6220632bff"
        );
        assert_eq!(
            get(b"a/b c+\xff", false, Variant::HexUpper).unwrap(),
            b"612F6220632BFF"
        );
        assert_eq!(
            get(b"a/b c+'", false, Variant::UrlUpper).unwrap(),
            b"a%2Fb%20c%2B%27"
        );
        assert_eq!(
            get(b"a/b c+'", false, Variant::UrlLower).unwrap(),
            b"a%2fb%20c%2b%27"
        );
        assert_eq!(
            get(b"a/b c+'", false, Variant::UrlForm).unwrap(),
            b"a%2Fb+c%2B%27"
        );
        assert_eq!(
            get(b"a/b c+'", false, Variant::UrlKeepSlash).unwrap(),
            b"a/b%20c%2B%27"
        );
        assert_eq!(
            get(b"a/b c+'", false, Variant::UrlComponent).unwrap(),
            b"a%2Fb%20c%2B'"
        );
    }

    #[test]
    fn edge_lengths() {
        for len in 1..=12 {
            let v: Vec<u8> = (0..len).map(|i| b'A' + i as u8).collect();
            for short in [false, true] {
                for (k, b) in variants(&v, short, DEFAULT_JSON_DEPTH) {
                    assert!(!b.is_empty(), "{k} len {len}");
                }
            }
            // An offset-2 inner substring exists for every length >= 1 once at least one full
            // character fits; for length 1 at offset 1 or 2 it may legitimately be empty and is
            // then dropped.
            let inner2 = b64_stable(B64_STD, &v, 2);
            assert_eq!(inner2.len(), (8 * (2 + len)) / 6 - 16usize.div_ceil(6));
        }
    }

    fn nested(v: &[u8], depth: usize) -> Vec<(u8, Vec<u8>)> {
        variants(v, false, depth)
            .into_iter()
            .filter_map(|(k, b)| match k {
                Variant::JsonNested { depth } => Some((depth, b)),
                _ => None,
            })
            .collect()
    }

    fn has(v: &[u8], depth: usize, form: &[u8]) -> bool {
        variants(v, false, depth).iter().any(|(_, b)| b == form)
    }

    /// `s` as JSON string content written by serde_json (also what `JSON.stringify` writes).
    fn serde_inner(s: &str) -> String {
        let q = serde_json::to_string(s).unwrap();
        q[1..q.len() - 1].to_string()
    }

    #[test]
    fn nested_forms_of_common_serialisers() {
        let v = "pw\"q\\<k/é";
        // serde_json or JSON.stringify at every level.
        let two = serde_inner(&serde_inner(v));
        let three = serde_inner(&two);
        assert_eq!(two, r#"pw\\\"q\\\\<k/é"#);
        assert!(has(v.as_bytes(), 3, two.as_bytes()));
        assert!(has(v.as_bytes(), 3, three.as_bytes()));
        // `\u` escapes are spelled with U so this file stays free of them.
        let u = |s: &str| s.replace('U', concat!("\\", "u"));
        // Go encoding/json outside JSON.stringify: the outer level escapes `<`.
        assert!(has(v.as_bytes(), 2, u(r#"pw\\\"q\\\\U003ck/é"#).as_bytes()));
        // Python json.dumps outside serde_json: the outer level escapes the non-ASCII letter.
        assert!(has(v.as_bytes(), 2, u(r#"pw\\\"q\\\\<k/U00e9"#).as_bytes()));
        // Go inside, serde_json outside: the inner escape of `<` gets its backslash escaped.
        assert!(has(
            v.as_bytes(),
            2,
            u(r#"pw\\\"q\\\\\U003ck/é"#).as_bytes()
        ));
        // PHP inside (escaped slash and non-ASCII), serde_json at both outer levels.
        let php = u(r#"pw\"q\\<k\/U00e9"#);
        assert!(has(
            v.as_bytes(),
            3,
            serde_inner(&serde_inner(&php)).as_bytes()
        ));
        // Python inside, Go at both outer levels.
        let py = u(r#"pw\"q\\<k/U00e9"#);
        let go = |s: &str| serde_inner(s).replace('<', &u("U003c"));
        assert!(has(v.as_bytes(), 3, go(&go(&py)).as_bytes()));
    }

    #[test]
    fn nested_depth_is_bounded_by_config() {
        let v = b"a\"b\\c-value";
        let d = |depth| {
            let mut ds: Vec<u8> = nested(v, depth).iter().map(|(d, _)| *d).collect();
            ds.dedup();
            ds
        };
        assert_eq!(d(2), vec![2]);
        assert_eq!(d(3), vec![2, 3]);
        assert_eq!(d(4), vec![2, 3, 4]);
        // Only `"` and `\`: every style escapes them alike, one form per depth.
        assert_eq!(nested(v, 4).len(), 3);
    }

    #[test]
    fn nested_dedups_identical_escapes() {
        // Nothing any JSON style escapes: no JSON or nested form at all.
        assert!(nested(b"Zyxwvu0123456789", 4).is_empty());
        assert!(
            !variants(b"Zyxwvu0123456789", false, 4)
                .iter()
                .any(|(k, _)| matches!(k, Variant::Json | Variant::JsonNested { .. }))
        );
        // No form is listed twice, whatever the value holds.
        for v in [
            "pw\"q\\<k=&x'/é\u{2028}\n\u{1}😀".as_bytes(),
            b"only/slashes/here",
            b"tag<b>&amp;",
        ] {
            let vs = variants(v, false, 4);
            let mut bytes: Vec<&Vec<u8>> = vs.iter().map(|(_, b)| b).collect();
            bytes.sort();
            let n = bytes.len();
            bytes.dedup();
            assert_eq!(bytes.len(), n);
        }
    }

    #[test]
    fn nested_counts() {
        // Nested forms per value at the default depth (the crate README quotes these).
        let count = |v: &[u8]| nested(v, DEFAULT_JSON_DEPTH).len();
        assert_eq!(count(b"Zyxwvu0123456789"), 0);
        assert_eq!(count(b"pw\"with\\quote12"), 2);
        assert_eq!(count(b"pw\"q\\<k=&x'/12"), 15);
        assert_eq!(count("pw\"q\\<k=&x'/é12".as_bytes()), 43);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig { cases: 512, ..Default::default() })]

        /// serde_json applied two and three times is always compiled, and every nested form
        /// decodes back to the value at its depth.
        #[test]
        fn nested_forms_round_trip(v in "[a-z\"\\\\/<>&='\u{e9}\u{2028}\n\u{1}]{1,16}") {
            let two = serde_inner(&serde_inner(&v));
            let three = serde_inner(&two);
            let vs = variants(v.as_bytes(), false, 3);
            if two.as_bytes() != v.as_bytes() {
                proptest::prop_assert!(vs.iter().any(|(_, b)| *b == two.as_bytes()));
                proptest::prop_assert!(vs.iter().any(|(_, b)| *b == three.as_bytes()));
            }
            for (k, b) in &vs {
                if let Variant::JsonNested { depth } = k {
                    let mut s = String::from_utf8(b.clone()).unwrap();
                    for _ in 0..*depth {
                        s = serde_json::from_str::<String>(&format!("\"{s}\"")).unwrap();
                    }
                    proptest::prop_assert_eq!(s.as_bytes(), v.as_bytes());
                }
            }
        }
    }
}

/// The span to replace for a match at `hay[start..end]` so that no JSON string escape is cut, or
/// `None` when the match lies inside the hex digits of one `\uXXXX` escape.
///
/// The digits of `\u0441` spell no text: the escape is one character (Cyrillic es), and a
/// placeholder in place of `0441` would leave `\u` before it, which no JSON parser accepts. A
/// match that starts inside the digits and runs past the escape is text all the same (`c9d0e1f2`
/// in `\uc9d0e1f2`: the bytes are on the wire, and the character is U+C9D0, the value's first
/// four digits), so it takes the escape in whole. So does a two-byte escape (`\\`, `\"`, `\n`)
/// that the match starts or ends inside, so the value is still replaced and the escape does not
/// lose its backslash or its character; and a `\u` escape that is half of a surrogate pair takes
/// the other half, so no lone surrogate is left beside the placeholder. An escape starts at a
/// backslash preceded by an even run of backslashes. Outside JSON the same bytes count the same
/// way, which at most widens a replacement by an escape.
pub(crate) fn align_to_escapes(hay: &[u8], start: usize, end: usize) -> Option<(usize, usize)> {
    let end = end.min(hay.len());
    let mut s = start;
    if let Some((p, pe)) = escape_holding(hay, start) {
        if hay.get(p + 1) == Some(&b'u') && end <= pe {
            return None;
        }
        s = p;
    }
    let e = escape_holding(hay, end).map_or(end, |(_, pe)| pe);
    Some(whole_pairs(hay, s, e))
}

/// `hay[start..end]` widened to whole JSON escapes and whole UTF-8 characters, for a repair that
/// must replace what it found: a value found inside the digits of `\u0441` takes the escape.
pub(crate) fn widen_to_whole(hay: &[u8], start: usize, end: usize) -> (usize, usize) {
    let cont = |b: u8| b & 0xC0 == 0x80;
    let mut s = escape_holding(hay, start).map_or(start, |(p, _)| p);
    let mut e = escape_holding(hay, end.min(hay.len())).map_or(end.min(hay.len()), |(_, pe)| pe);
    while s > 0 && s < hay.len() && cont(hay[s]) {
        s -= 1;
    }
    while e < hay.len() && cont(hay[e]) {
        e += 1;
    }
    whole_pairs(hay, s, e)
}

/// `hay[s..e]`, whose ends are not inside an escape, widened by the other half of a surrogate
/// pair whose first half ends it (`\ud83d` before `\ude00`) or whose second half starts it.
fn whole_pairs(hay: &[u8], mut s: usize, mut e: usize) -> (usize, usize) {
    let unit = |p: usize| -> Option<u16> {
        let d = hay.get(p..p + 6)?;
        let starts = d.starts_with(b"\\u")
            && d[2..].iter().all(u8::is_ascii_hexdigit)
            && hay[..p].iter().rev().take_while(|&&c| c == b'\\').count() % 2 == 0;
        if !starts {
            return None;
        }
        u16::from_str_radix(std::str::from_utf8(&d[2..]).ok()?, 16).ok()
    };
    let high = |x: u16| (0xD800..0xDC00).contains(&x);
    let low = |x: u16| (0xDC00..0xE000).contains(&x);
    if s >= 6 && unit(s).is_some_and(low) && unit(s - 6).is_some_and(high) {
        s -= 6;
    }
    if e >= 6 && unit(e - 6).is_some_and(high) && unit(e).is_some_and(low) {
        e += 6;
    }
    (s, e)
}

/// The escape that holds byte `q` past its backslash, as (backslash, end of the escape). An escape
/// starts at a backslash preceded by an even run of backslashes; only the 5 bytes before `q` can
/// start one that holds it.
fn escape_holding(hay: &[u8], q: usize) -> Option<(usize, usize)> {
    (q.saturating_sub(5)..q.min(hay.len())).find_map(|p| {
        let starts =
            hay[p] == b'\\' && hay[..p].iter().rev().take_while(|&&c| c == b'\\').count() % 2 == 0;
        let len = if hay.get(p + 1) == Some(&b'u') { 6 } else { 2 };
        (starts && p + len > q).then_some((p, (p + len).min(hay.len())))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod escape_alignment_tests {
    use super::align_to_escapes as a;
    use super::{MAX_WORDED_LEN, fragment_forms, worded};
    use zeroize::Zeroizing;

    #[test]
    fn spans_and_escapes() {
        let h = br"a \u0441 b \n c \\u0441 d \\\u0441";
        // "0441" and "u0441" inside \u0441 spell no text.
        assert_eq!(a(h, 4, 8), None);
        assert_eq!(a(h, 3, 8), None);
        // The whole escape is replaced as it is.
        assert_eq!(a(h, 2, 8), Some((2, 8)));
        // "n" after the backslash of \n takes the backslash too.
        assert_eq!(a(h, 12, 13), Some((11, 13)));
        // A match ending on that backslash takes its character.
        assert_eq!(a(h, 9, 12), Some((9, 13)));
        // After an escaped backslash, u0441 is text.
        assert_eq!(a(h, 18, 23), Some((18, 23)));
        // A match starting on the second backslash of \\ takes the first.
        assert_eq!(a(h, 27, 34), Some((26, 34)));
        // Plain text.
        assert_eq!(a(h, 0, 1), Some((0, 1)));
    }

    #[test]
    fn matches_running_out_of_a_u_escape() {
        let h = br"a \uc9d0e1f2 b";
        // Inside the digits: no text.
        assert_eq!(a(h, 4, 8), None);
        // From inside the digits past the escape: the escape goes with it.
        assert_eq!(a(h, 4, 12), Some((2, 12)));
        assert_eq!(a(h, 3, 12), Some((2, 12)));
        // A surrogate pair is taken whole from either half.
        let p = br"x\ud83d\ude00c9d0 y\ud83d\ude00z";
        assert_eq!(a(p, 9, 17), Some((1, 17)));
        assert_eq!(super::widen_to_whole(p, 9, 17), (1, 17));
        // A match ending inside the first half takes the second.
        assert_eq!(a(p, 18, 22), Some((18, 31)));
        // Halves that do not pair stay alone.
        let q = br"x\ude00\ud83dc9d0";
        assert_eq!(a(q, 9, 17), Some((7, 17)));
    }

    #[test]
    fn widened_repairs() {
        use super::widen_to_whole as w;
        let h = br"a \u0441 b \n c";
        assert_eq!(w(h, 4, 8), (2, 8));
        assert_eq!(w(h, 12, 13), (11, 13));
        assert_eq!(w(h, 9, 12), (9, 13));
        let u = "xи€y".as_bytes();
        // Inside и (bytes 1..3) and € (bytes 3..6).
        assert_eq!(w(u, 2, 4), (1, 6));
        assert_eq!(w(u, 0, 1), (0, 1));
    }

    #[test]
    fn worded_values() {
        assert!(worded(b"Marlowe Quinn"));
        assert!(worded(b"Marlowe, Quinn"));
        assert!(worded("José Muñoz".as_bytes()));
        // One word, a space only at an edge, control characters (a PEM block), too long.
        assert!(!worded(b"MarloweQuinn"));
        assert!(!worded(b" MarloweQuinn"));
        assert!(!worded(b"MarloweQuinn "));
        assert!(!worded(b"-----BEGIN KEY-----\nabc def\n-----END KEY-----"));
        assert!(!worded(b"Marlowe\tQuinn x"));
        let mut long = vec![b'a'; MAX_WORDED_LEN];
        long[10] = b' ';
        assert!(worded(&long));
        long.push(b'a');
        assert!(!worded(&long));
    }

    fn texts(v: &[Zeroizing<Vec<u8>>]) -> Vec<String> {
        v.iter()
            .map(|b| String::from_utf8(b.to_vec()).unwrap())
            .collect()
    }

    #[test]
    fn fragment_runs() {
        // Every run of eight bytes of a 13-byte name, short of the whole name.
        let f = texts(&fragment_forms(b"Marlowe Quinn", 8));
        assert_eq!(
            f,
            [
                "Marlowe ", "arlowe Q", "rlowe Qu", "lowe Qui", "owe Quin", "we Quinn"
            ]
        );
        // As long as the value: nothing (the whole value is compiled on its own).
        assert_eq!(fragment_forms(b"Marlowe Quinn", 13).len(), 0);
        // JSON-sensitive bytes add their escaped forms; runs end on character boundaries.
        let f = texts(&fragment_forms("Jos\u{e9} \"M\" Mu".as_bytes(), 8));
        assert!(f.contains(&"Jos\u{e9} \"M".to_owned()), "{f:?}");
        assert!(f.contains(&"Jos\\u00e9 \\\"M".to_owned()), "{f:?}");
        assert!(f.contains(&"Jos\u{e9} \\\"M".to_owned()), "{f:?}");
        // Runs start and end on character boundaries (`texts` decodes each as UTF-8): a run
        // ending inside é takes all of it.
        let f = texts(&fragment_forms("abcdefg\u{e9}hijklmnop".as_bytes(), 8));
        assert_eq!(f[0], "abcdefg\u{e9}");
        // "bcdefgé" is eight bytes already; "hijklmno" is the first run after é.
        assert!(f.contains(&"bcdefg\u{e9}".to_owned()), "{f:?}");
        assert!(f.contains(&"hijklmno".to_owned()), "{f:?}");
        assert!(f.contains(&"abcdefg\\u00e9".to_owned()), "{f:?}");
    }
}
