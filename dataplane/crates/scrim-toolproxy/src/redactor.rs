//! The seam to the redaction core, and streaming redaction over it.
//!
//! The tool proxy does not own value matching. It asks a [`Redactor`] for the matches in a byte
//! slice and replaces them; the data plane passes the `scrim-redact` core here as
//! [`CoreRedactor`]. [`ValueRedactor`] is a small exact matcher over the credential values and a
//! few encodings, used for values the proxy captures itself before the core has them, and enough
//! to keep the proxy fail-closed on its own.
//!
//! [`StreamRedactor`] makes any redactor work over a stream: it holds back the last
//! `max_match_len - 1` bytes of each chunk, so a value split across chunks is still found, and
//! searches the held bytes after the stream's preceding bytes, so a value matched only as a
//! whole word is judged by its real neighbours, not by a chunk edge.

use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use base64::Engine as _;

use crate::secret::SecretValue;

/// A match: `haystack[start..end]` is replaced by `replacement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedactMatch {
    /// Start offset, inclusive.
    pub start: usize,
    /// End offset, exclusive.
    pub end: usize,
    /// Placeholder bytes to write instead.
    pub replacement: Arc<[u8]>,
}

/// Redaction failed. The caller withholds the data.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("redaction failed: {0}")]
pub struct RedactError(pub String);

/// Finds known values in bytes.
///
/// Implementations return non-overlapping matches in ascending order, leftmost-longest, and never
/// a match longer than [`Redactor::max_match_len`]. They must be deterministic: the same input
/// gives the same matches.
pub trait Redactor: Send + Sync + 'static {
    /// Whether the set of known values has loaded. The proxy refuses traffic until it has.
    fn is_ready(&self) -> bool {
        true
    }

    /// Length in bytes of the longest sequence this redactor can match. Zero when it holds no
    /// values.
    fn max_match_len(&self) -> usize;

    /// Appends the matches in `haystack` to `out`.
    fn find(&self, haystack: &[u8], out: &mut Vec<RedactMatch>) -> Result<(), RedactError>;
}

/// Redacts `input` fully. Returns `None` when nothing matched, so the caller can keep the original
/// bytes untouched.
pub fn redact_all(r: &dyn Redactor, input: &[u8]) -> Result<Option<(Vec<u8>, usize)>, RedactError> {
    let mut matches = Vec::new();
    r.find(input, &mut matches)?;
    if matches.is_empty() {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(input.len());
    let mut at = 0;
    for m in &matches {
        if m.start < at || m.end > input.len() || m.start >= m.end {
            return Err(RedactError(
                "redactor returned overlapping or out-of-range matches".into(),
            ));
        }
        out.extend_from_slice(&input[at..m.start]);
        out.extend_from_slice(&m.replacement);
        at = m.end;
    }
    out.extend_from_slice(&input[at..]);
    Ok(Some((out, matches.len())))
}

/// Applies several redactors in order (for example the redaction core, then values captured by
/// this proxy that the core has not received yet).
#[derive(Clone, Default)]
pub struct RedactorChain(pub Vec<Arc<dyn Redactor>>);

impl RedactorChain {
    /// Redacts `input` through every stage. `None` when nothing matched.
    pub fn redact_all(&self, input: &[u8]) -> Result<Option<(Vec<u8>, usize)>, RedactError> {
        let mut cur: Option<Vec<u8>> = None;
        let mut total = 0;
        for r in &self.0 {
            let src = cur.as_deref().unwrap_or(input);
            if let Some((out, n)) = redact_all(r.as_ref(), src)? {
                total += n;
                cur = Some(out);
            }
        }
        Ok(cur.map(|c| (c, total)))
    }

    /// Whether every stage is ready.
    pub fn is_ready(&self) -> bool {
        self.0.iter().all(|r| r.is_ready())
    }

    /// One [`StreamRedactor`] per stage, to be fed in sequence.
    pub fn stream(&self) -> Vec<StreamRedactor> {
        self.0
            .iter()
            .map(|r| StreamRedactor::new(r.clone()))
            .collect()
    }
}

/// Streaming wrapper around a [`Redactor`] with a holdback of `max_match_len - 1` bytes.
pub struct StreamRedactor {
    inner: Arc<dyn Redactor>,
    pending: Vec<u8>,
    /// The input bytes just before `pending`, already emitted: searched with it so a match at
    /// its start sees what precedes it (a whole word after `x` is no word). Up to twice the
    /// longest match.
    before: Vec<u8>,
    /// `before` then `pending`, the haystack of one search.
    hay: Vec<u8>,
    replaced: usize,
}

impl StreamRedactor {
    /// Wraps `inner`.
    pub fn new(inner: Arc<dyn Redactor>) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            before: Vec::new(),
            hay: Vec::new(),
            replaced: 0,
        }
    }

    /// Number of replacements made so far.
    pub fn replaced(&self) -> usize {
        self.replaced
    }

    /// Feeds a chunk and appends every byte that can no longer be part of a match to `out`.
    pub fn push(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<(), RedactError> {
        self.pending.extend_from_slice(chunk);
        let max = self.inner.max_match_len();
        if max == 0 {
            out.append(&mut self.pending);
            return Ok(());
        }
        let len = self.pending.len();
        if len < max {
            return Ok(());
        }
        // Every match starting before `boundary` lies wholly inside `pending`, because no match is
        // longer than `max`. Matches starting at or after it may still grow and wait.
        let boundary = len - (max - 1);
        let matches = self.find_pending()?;
        let mut at = 0;
        for m in matches.iter().filter(|m| m.start < boundary) {
            if m.start < at || m.end > len || m.start >= m.end {
                return Err(RedactError(
                    "redactor returned overlapping or out-of-range matches".into(),
                ));
            }
            out.extend_from_slice(&self.pending[at..m.start]);
            out.extend_from_slice(&m.replacement);
            at = m.end;
            self.replaced += 1;
        }
        let emit_to = boundary.max(at);
        out.extend_from_slice(&self.pending[at..emit_to]);
        self.before.extend_from_slice(&self.pending[..emit_to]);
        let keep = 2 * max;
        if self.before.len() > keep {
            let cut = self.before.len() - keep;
            wipe(&mut self.before[..cut]);
            self.before.drain(..cut);
        }
        wipe(&mut self.pending[..emit_to]);
        self.pending.drain(..emit_to);
        Ok(())
    }

    /// Flushes the held-back tail at the end of the stream.
    pub fn finish(&mut self, out: &mut Vec<u8>) -> Result<(), RedactError> {
        let matches = self.find_pending()?;
        let mut at = 0;
        for m in &matches {
            if m.start < at || m.end > self.pending.len() || m.start >= m.end {
                return Err(RedactError(
                    "redactor returned overlapping or out-of-range matches".into(),
                ));
            }
            out.extend_from_slice(&self.pending[at..m.start]);
            out.extend_from_slice(&m.replacement);
            at = m.end;
            self.replaced += 1;
        }
        out.extend_from_slice(&self.pending[at..]);
        wipe(&mut self.pending);
        self.pending.clear();
        wipe(&mut self.before);
        self.before.clear();
        Ok(())
    }

    /// The matches in `pending`, searched after `before`. A match the stream already passed
    /// (inside `before`) is dropped. One that starts in `before` and runs into `pending` cannot
    /// come from the whole stream, where every match starting there was applied whole; it can
    /// only come from cutting `before` short, and then `pending` is searched on its own, which
    /// at worst replaces a short value next to the cut.
    fn find_pending(&mut self) -> Result<Vec<RedactMatch>, RedactError> {
        let mut matches = Vec::new();
        if self.before.is_empty() {
            self.inner.find(&self.pending, &mut matches)?;
            return Ok(matches);
        }
        let skip = self.before.len();
        self.hay.clear();
        self.hay.extend_from_slice(&self.before);
        self.hay.extend_from_slice(&self.pending);
        let found = self.inner.find(&self.hay, &mut matches);
        wipe(&mut self.hay);
        self.hay.clear();
        found?;
        if matches.iter().any(|m| m.start < skip && m.end > skip) {
            matches.clear();
            self.inner.find(&self.pending, &mut matches)?;
            return Ok(matches);
        }
        matches.retain(|m| m.start >= skip);
        for m in &mut matches {
            m.start -= skip;
            m.end -= skip;
        }
        Ok(matches)
    }
}

/// Overwrites bytes that held stream data with zeros.
fn wipe(b: &mut [u8]) {
    zeroize::Zeroize::zeroize(b);
}

/// The redaction core behind the seam: every replacement the current `scrim-redact` snapshot
/// makes (all encoded variants and the fallback detectors). Not ready until the data plane has
/// stored the first snapshot; each call loads the snapshot once, so a rebuild swapped in
/// meanwhile applies from the next call.
pub struct CoreRedactor {
    handle: Arc<scrim_redact::SnapshotHandle>,
}

impl CoreRedactor {
    /// Wraps the data plane's snapshot holder.
    pub fn new(handle: Arc<scrim_redact::SnapshotHandle>) -> Self {
        Self { handle }
    }
}

impl Redactor for CoreRedactor {
    fn is_ready(&self) -> bool {
        self.handle.is_ready()
    }

    fn max_match_len(&self) -> usize {
        self.handle
            .load()
            .map_or(0, |s| s.redactor().max_match_len())
    }

    fn find(&self, haystack: &[u8], out: &mut Vec<RedactMatch>) -> Result<(), RedactError> {
        let snap = self.handle.load().map_err(|e| RedactError(e.to_string()))?;
        snap.redactor()
            .find_matches(haystack, &mut |start, end, placeholder| {
                out.push(RedactMatch {
                    start,
                    end,
                    replacement: Arc::from(placeholder),
                });
            })
            .map_err(|e| RedactError(e.to_string()))
    }
}

/// Exact matcher over a list of values and their common encodings (raw, JSON-escaped,
/// percent-encoded, base64 standard and URL-safe). A stand-in for the redaction core: it does not
/// cover base64 at every alignment or hex, which `scrim-redact` does.
pub struct ValueRedactor {
    ac: Option<AhoCorasick>,
    replacements: Vec<Arc<[u8]>>,
    max_len: usize,
}

impl ValueRedactor {
    /// A matcher that matches nothing.
    pub fn empty() -> Self {
        Self {
            ac: None,
            replacements: Vec::new(),
            max_len: 0,
        }
    }

    /// Builds a matcher. Each entry is a value and the placeholder that replaces it. Fails only
    /// when the pattern set exceeds the automaton's size limits.
    pub fn new<'a>(
        entries: impl IntoIterator<Item = (&'a SecretValue, &'a [u8])>,
    ) -> Result<Self, RedactError> {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut replacements = Vec::new();
        for (value, placeholder) in entries {
            let v = value.expose();
            if v.is_empty() {
                continue;
            }
            let ph: Arc<[u8]> = Arc::from(placeholder);
            let mut variants = vec![v.to_vec(), json_escape(v), percent_component(v)];
            let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(v);
            let b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
            variants.push(b64.into_bytes());
            variants.push(b64url.into_bytes());
            variants.sort();
            variants.dedup();
            for var in variants {
                patterns.push(var);
                replacements.push(ph.clone());
            }
        }
        let max_len = patterns.iter().map(Vec::len).max().unwrap_or(0);
        let ac = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&patterns)
                    .map_err(|e| RedactError(format!("building the value matcher failed: {e}")))?,
            )
        };
        Ok(Self {
            ac,
            replacements,
            max_len,
        })
    }
}

impl Redactor for ValueRedactor {
    fn max_match_len(&self) -> usize {
        self.max_len
    }

    fn find(&self, haystack: &[u8], out: &mut Vec<RedactMatch>) -> Result<(), RedactError> {
        if let Some(ac) = &self.ac {
            for m in ac.find_iter(haystack) {
                out.push(RedactMatch {
                    start: m.start(),
                    end: m.end(),
                    replacement: self.replacements[m.pattern().as_usize()].clone(),
                });
            }
        }
        Ok(())
    }
}

/// JSON string-content escaping (quotes, backslash, control characters). Non-ASCII stays as is.
pub(crate) fn json_escape(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() + 2);
    for &b in v {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            b if b < 0x20 => out.extend_from_slice(format!("\\u{b:04x}").as_bytes()),
            b => out.push(b),
        }
    }
    out
}

/// Percent-encodes everything except RFC 3986 unreserved characters.
pub(crate) fn percent_component(v: &[u8]) -> Vec<u8> {
    percent_encoding::percent_encode(v, crate::inject::COMPONENT)
        .to_string()
        .into_bytes()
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

    fn redactor(values: &[(&str, &str)]) -> Arc<dyn Redactor> {
        let vals: Vec<(SecretValue, Vec<u8>)> = values
            .iter()
            .map(|(v, p)| (SecretValue::new(*v), p.as_bytes().to_vec()))
            .collect();
        Arc::new(ValueRedactor::new(vals.iter().map(|(v, p)| (v, p.as_slice()))).unwrap())
    }

    #[test]
    fn whole_buffer() {
        let r = redactor(&[("s3cr3t-value-1", "⟦P1⟧")]);
        let (out, n) = redact_all(r.as_ref(), b"a s3cr3t-value-1 b")
            .unwrap()
            .unwrap();
        assert_eq!(out, "a ⟦P1⟧ b".as_bytes());
        assert_eq!(n, 1);
        assert!(redact_all(r.as_ref(), b"nothing here").unwrap().is_none());
    }

    #[test]
    fn encoded_variants() {
        let r = redactor(&[("pa\"ss/word+1", "<P>")]);
        let cases: &[&[u8]] = &[
            br#"{"x":"pa\"ss/word+1"}"#,
            b"q=pa%22ss%2Fword%2B1",
            b"cGEic3Mvd29yZCsx",
        ];
        for c in cases {
            let (out, _) = redact_all(r.as_ref(), c).unwrap().expect("matched");
            assert!(
                String::from_utf8_lossy(&out).contains("<P>"),
                "{}",
                String::from_utf8_lossy(c)
            );
        }
    }

    #[test]
    fn stream_matches_whole_buffer_for_every_split() {
        let r = redactor(&[("abcdefgh-secret", "[A]"), ("zz-other-secret-zz", "[B]")]);
        let input = b"xx abcdefgh-secret yy zz-other-secret-zz abcdefgh-secretabcdefgh-secret end";
        let (expected, _) = redact_all(r.as_ref(), input).unwrap().unwrap();
        for split in 0..input.len() {
            for split2 in split..input.len() {
                let mut s = StreamRedactor::new(r.clone());
                let mut out = Vec::new();
                s.push(&input[..split], &mut out).unwrap();
                s.push(&input[split..split2], &mut out).unwrap();
                s.push(&input[split2..], &mut out).unwrap();
                s.finish(&mut out).unwrap();
                assert_eq!(out, expected, "split at {split}/{split2}");
                assert_eq!(s.replaced(), 4);
            }
        }
    }

    #[test]
    fn byte_by_byte_stream() {
        let r = redactor(&[("abcdefgh-secret", "[A]")]);
        let input = b"abcdefgh-secre abcdefgh-secret";
        let mut s = StreamRedactor::new(r.clone());
        let mut out = Vec::new();
        for b in input {
            s.push(std::slice::from_ref(b), &mut out).unwrap();
        }
        s.finish(&mut out).unwrap();
        assert_eq!(out, b"abcdefgh-secre [A]");
    }

    #[test]
    fn core_redactor_streams_like_whole_buffer() {
        use scrim_redact as core;
        let handle = Arc::new(core::SnapshotHandle::new());
        let r: Arc<dyn Redactor> = Arc::new(CoreRedactor::new(handle.clone()));
        assert!(!r.is_ready());
        assert!(r.find(b"x", &mut Vec::new()).is_err());
        let kr = Arc::new(core::Keyring::new(
            core::PlaceholderKey::new(1, &[3; 32]).unwrap(),
        ));
        let entries = vec![core::Entry::new(
            1,
            core::RefSlug::new("tok").unwrap(),
            core::ValueClass::Credential,
            core::SecretValue::from_slice(b"core-secret-value-1"),
        )];
        handle.store(Arc::new(
            core::Snapshot::build(entries, kr, &core::Config::default()).unwrap(),
        ));
        assert!(r.is_ready());
        let input = b"a core-secret-value-1 b Y29yZS1zZWNyZXQtdmFsdWUtMQ c";
        let (expected, n) = redact_all(r.as_ref(), input).unwrap().unwrap();
        assert_eq!(n, 2);
        assert!(!String::from_utf8_lossy(&expected).contains("core-secret"));
        for split in 0..input.len() {
            let mut s = StreamRedactor::new(r.clone());
            let mut out = Vec::new();
            s.push(&input[..split], &mut out).unwrap();
            s.push(&input[split..], &mut out).unwrap();
            s.finish(&mut out).unwrap();
            assert_eq!(out, expected, "split at {split}");
        }
    }

    fn core_with(values: &[&[u8]], detectors: bool) -> Arc<dyn Redactor> {
        use scrim_redact as core;
        let handle = Arc::new(core::SnapshotHandle::new());
        let kr = Arc::new(core::Keyring::new(
            core::PlaceholderKey::new(1, &[3; 32]).unwrap(),
        ));
        let entries = values
            .iter()
            .enumerate()
            .map(|(i, v)| {
                core::Entry::new(
                    i as u64 + 1,
                    core::RefSlug::new(&format!("v{i}")).unwrap(),
                    core::ValueClass::Credential,
                    core::SecretValue::from_slice(v),
                )
            })
            .collect();
        let config = core::Config {
            detectors: core::DetectorConfig {
                rules_enabled: detectors,
                ..Default::default()
            },
            ..core::Config::default()
        };
        handle.store(Arc::new(
            core::Snapshot::build(entries, kr, &config).unwrap(),
        ));
        Arc::new(CoreRedactor::new(handle))
    }

    /// Values below the floor are whole words: a chunk edge next to one must not make it look
    /// like one (`xabc` cut before `abc`, `abcd` cut after `abc`), nor hide one.
    #[test]
    fn whole_words_stream_like_whole_buffer() {
        let input: &[u8] =
            b"abc xabc abcd ABC fabric (abc) a\\nabc %20abc abc_x 9abc abc9 long-value-1abc abc";
        for (values, detectors) in [
            (&[&b"abc"[..]][..], false),
            (&[b"abc", b"long-value-1"], false),
            (&[b"abc", b"long-value-1"], true),
        ] {
            let r = core_with(values, detectors);
            let (expected, _) = redact_all(r.as_ref(), input).unwrap().unwrap();
            for split in 0..=input.len() {
                for split2 in split..=input.len() {
                    let mut s = StreamRedactor::new(r.clone());
                    let mut out = Vec::new();
                    s.push(&input[..split], &mut out).unwrap();
                    s.push(&input[split..split2], &mut out).unwrap();
                    s.push(&input[split2..], &mut out).unwrap();
                    s.finish(&mut out).unwrap();
                    assert_eq!(
                        String::from_utf8_lossy(&out),
                        String::from_utf8_lossy(&expected),
                        "{} values, split at {split}/{split2}",
                        values.len()
                    );
                }
            }
            let mut s = StreamRedactor::new(r.clone());
            let mut out = Vec::new();
            for b in input {
                s.push(std::slice::from_ref(b), &mut out).unwrap();
            }
            s.finish(&mut out).unwrap();
            assert_eq!(out, expected, "byte by byte");
        }
    }

    #[test]
    fn chain_applies_in_order() {
        let chain = RedactorChain(vec![
            redactor(&[("first-secret", "[1]")]),
            redactor(&[("second-secret", "[2]")]),
        ]);
        let (out, n) = chain
            .redact_all(b"first-secret second-secret")
            .unwrap()
            .unwrap();
        assert_eq!(out, b"[1] [2]");
        assert_eq!(n, 2);
    }
}
