//! Multi-pattern matching over raw request bytes (design D2, D13).
//!
//! Two engines implement [`Engine`] with identical semantics: non-overlapping, leftmost-longest
//! matches over one fixed pattern set. That is, scanning from a position, the match that starts
//! first wins, among those the longest, and scanning resumes at its end.
//!
//! * [`AcEngine`]: Aho-Corasick (`aho-corasick` crate). Its SIMD prefilter makes it the fastest
//!   choice for small sets, but only up to 64 patterns per automaton. Sets of up to
//!   [`PACKED_MAX`] patterns use the packed Teddy searcher directly; larger ones up to
//!   [`AC_PART`]` * `[`AC_MAX_PARTS`] patterns are split and merged. With one automaton it is the
//!   reference implementation in tests.
//! * [`HashWindowEngine`]: every pattern of at least [`WINDOW`] bytes is indexed by its first
//!   eight bytes. A gram filter over the five-byte grams at offsets 0 to 3 of every pattern is
//!   probed at every fourth input position; each gram hit tests the eight-byte windows it can
//!   belong to against a blocked Bloom filter (one word per window, two bits), so the per-byte
//!   cost does not grow with the set. A filter hit is looked up exactly in a prefix table that points into the
//!   lexicographically sorted patterns sharing that prefix; the longest pattern that is a prefix
//!   of the input there is found by binary search for the predecessor plus a walk up precomputed
//!   "longest proper prefix" links. Patterns shorter than [`WINDOW`] (short values) go to a small
//!   Aho-Corasick tier, and the two tiers are merged with the same leftmost-longest rule.

use aho_corasick::{AhoCorasick, Input, MatchKind, Span, packed};
use zeroize::Zeroizing;

use crate::error::BuildError;
use crate::variants::Variant;

/// Window width of the hash-window engine, in bytes.
pub(crate) const WINDOW: usize = 8;

const NONE: u32 = u32::MAX;

/// Metadata of one compiled pattern.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PatInfo {
    off: u32,
    len: u32,
    /// The pattern's forms: `alts[alt..alt + nalt]`.
    alt: u32,
    nalt: u32,
    /// Whether one of the forms takes any ASCII case: then every occurrence of the folded
    /// pattern is a match, and no form has to be compared.
    any_fold: bool,
}

/// One form a pattern stands for: an encoded form of one value.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Alt {
    off: u32,
    /// Index of the owning entry in the snapshot.
    pub owner: u32,
    /// Which encoded form this is.
    pub variant: Variant,
    /// Matched in any ASCII case (values the guard reads case-insensitively); otherwise only
    /// byte for byte.
    pub fold: bool,
}

/// The deduplicated pattern set. Pattern bytes are secret-equivalent and wiped on drop.
///
/// Patterns are stored ASCII-lowercased, one per distinct lowercased byte string. Each stands
/// for one or more forms ([`Alt`]): a form with `fold` matches the pattern in any ASCII case, one
/// without only in its own bytes. Both engines report a match only where some form of the
/// pattern matches ([`PatternSet::accepts`]); [`PatternSet::resolve`] says which.
pub(crate) struct PatternSet {
    arena: Zeroizing<Vec<u8>>,
    /// Exact bytes of the forms.
    alt_arena: Zeroizing<Vec<u8>>,
    pub info: Vec<PatInfo>,
    alts: Vec<Alt>,
    any_fold: bool,
}

/// One form added to a [`PatternSetBuilder`].
struct Item {
    off: u32,
    len: u32,
    owner: u32,
    variant: Variant,
    fold: bool,
}

/// Collects forms in order; [`PatternSetBuilder::build`] groups them by their lowercased bytes.
pub(crate) struct PatternSetBuilder {
    arena: Zeroizing<Vec<u8>>,
    items: Vec<Item>,
}

impl PatternSetBuilder {
    pub(crate) fn new() -> Self {
        Self {
            arena: Zeroizing::new(Vec::new()),
            items: Vec::new(),
        }
    }

    /// Adds a form. An empty form is ignored; a form whose bytes an earlier form already has is
    /// dropped at build (the earlier entry wins).
    pub(crate) fn push(&mut self, bytes: &[u8], owner: u32, variant: Variant, fold: bool) {
        if bytes.is_empty() {
            return;
        }
        let off = self.arena.len() as u32;
        self.arena.extend_from_slice(bytes);
        self.items.push(Item {
            off,
            len: bytes.len() as u32,
            owner,
            variant,
            fold,
        });
    }

    fn bytes(&self, i: &Item) -> &[u8] {
        &self.arena[i.off as usize..(i.off + i.len) as usize]
    }

    pub(crate) fn build(self) -> PatternSet {
        // Group by lowercased bytes, keeping the order forms were added in within a group and
        // numbering patterns by their first form.
        let mut order: Vec<u32> = (0..self.items.len() as u32).collect();
        order.sort_by(|&a, &b| {
            let (x, y) = (
                self.bytes(&self.items[a as usize]),
                self.bytes(&self.items[b as usize]),
            );
            cmp_fold(x, y).then(a.cmp(&b))
        });
        let mut groups: Vec<Vec<u32>> = Vec::new();
        for &i in &order {
            let b = self.bytes(&self.items[i as usize]);
            match groups.last_mut() {
                Some(g)
                    if self
                        .bytes(&self.items[g[0] as usize])
                        .eq_ignore_ascii_case(b) =>
                {
                    g.push(i);
                }
                _ => groups.push(vec![i]),
            }
        }
        groups.sort_by_key(|g| g[0]);
        let mut set = PatternSet {
            arena: Zeroizing::new(Vec::with_capacity(self.arena.len())),
            alt_arena: Zeroizing::new(Vec::new()),
            info: Vec::with_capacity(groups.len()),
            alts: Vec::new(),
            any_fold: false,
        };
        for g in groups {
            let first = self.bytes(&self.items[g[0] as usize]);
            let off = set.arena.len() as u32;
            set.arena.extend(first.iter().map(u8::to_ascii_lowercase));
            let alt = set.alts.len() as u32;
            let mut any_fold = false;
            for &i in &g {
                let it = &self.items[i as usize];
                let b = self.bytes(it);
                // The same bytes as an earlier form: the earlier entry wins, as for values,
                // unless only this one takes other cases.
                if set.alts[alt as usize..].iter().any(|a| {
                    (a.fold || !it.fold)
                        && &set.alt_arena[a.off as usize..a.off as usize + b.len()] == b
                }) {
                    continue;
                }
                let aoff = set.alt_arena.len() as u32;
                set.alt_arena.extend_from_slice(b);
                set.alts.push(Alt {
                    off: aoff,
                    owner: it.owner,
                    variant: it.variant,
                    fold: it.fold,
                });
                any_fold |= it.fold;
            }
            set.any_fold |= any_fold;
            set.info.push(PatInfo {
                off,
                len: first.len() as u32,
                alt,
                nalt: set.alts.len() as u32 - alt,
                any_fold,
            });
        }
        set
    }
}

/// Orders byte strings as their ASCII-lowercased forms.
fn cmp_fold(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.iter()
        .map(u8::to_ascii_lowercase)
        .cmp(b.iter().map(u8::to_ascii_lowercase))
}

impl PatternSet {
    /// The pattern's bytes, ASCII-lowercased.
    #[inline]
    pub(crate) fn get(&self, i: u32) -> &[u8] {
        let p = &self.info[i as usize];
        &self.arena[p.off as usize..(p.off + p.len) as usize]
    }

    pub(crate) fn len(&self) -> usize {
        self.info.len()
    }

    /// Whether some pattern matches in any ASCII case: then the Aho-Corasick engine searches the
    /// lowercased input.
    pub(crate) fn any_fold(&self) -> bool {
        self.any_fold
    }

    fn alts(&self, i: u32) -> &[Alt] {
        let p = &self.info[i as usize];
        &self.alts[p.alt as usize..(p.alt + p.nalt) as usize]
    }

    fn alt_bytes(&self, a: &Alt, len: usize) -> &[u8] {
        &self.alt_arena[a.off as usize..a.off as usize + len]
    }

    /// Whether `text` is form `a`'s own bytes (not another case of them).
    #[inline]
    pub(crate) fn exact(&self, a: &Alt, text: &[u8]) -> bool {
        self.alt_bytes(a, text.len()) == text
    }

    /// Whether `text`, which equals pattern `i` in ASCII case, is a match of one of its forms.
    #[inline]
    pub(crate) fn accepts(&self, i: u32, text: &[u8]) -> bool {
        let p = &self.info[i as usize];
        p.any_fold
            || self
                .alts(i)
                .iter()
                .any(|a| self.alt_bytes(a, text.len()) == text)
    }

    /// The form a match of pattern `i` over `text` stands for: the form with exactly these bytes,
    /// else the first that takes any case.
    #[inline]
    pub(crate) fn resolve(&self, i: u32, text: &[u8]) -> Alt {
        let alts = self.alts(i);
        if let [a] = alts {
            return *a;
        }
        alts.iter()
            .find(|a| self.alt_bytes(a, text.len()) == text)
            .or_else(|| alts.iter().find(|a| a.fold))
            .copied()
            .unwrap_or(alts[0])
    }
}

/// One match: `[start, end)` in the haystack and the pattern index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Match {
    pub start: usize,
    pub end: usize,
    pub pattern: u32,
}

/// Per-search state. Lives on the caller's stack; no allocation.
#[derive(Debug, Default)]
pub(crate) struct Cursor {
    pos: usize,
    /// Cached next short-tier match (hash-window engine only). `Some(None)` means "none left".
    #[allow(clippy::option_option)]
    short: Option<Option<Match>>,
    /// Cached next match per Aho-Corasick part (split engine only), same encoding.
    #[allow(clippy::option_option)]
    parts: [Option<Option<Match>>; AC_MAX_PARTS],
}

impl Cursor {
    /// Moves the search position forward to `pos`.
    pub(crate) fn seek(&mut self, pos: usize) {
        self.pos = self.pos.max(pos);
    }
}

/// The bytes an engine searches: the input, and the input ASCII-lowercased where the engine asks
/// for it ([`Engine::lowers`]; otherwise the input again). Both have the same length.
#[derive(Clone, Copy)]
pub(crate) struct Hay<'a> {
    pub raw: &'a [u8],
    pub low: &'a [u8],
}

impl<'a> Hay<'a> {
    /// Input that needs no lowercased copy.
    pub(crate) fn raw(raw: &'a [u8]) -> Self {
        Self { raw, low: raw }
    }

    /// The first `end` bytes.
    pub(crate) fn prefix(self, end: usize) -> Self {
        Self {
            raw: &self.raw[..end],
            low: &self.low[..end],
        }
    }

    pub(crate) fn len(self) -> usize {
        self.raw.len()
    }
}

/// Writes `src` ASCII-lowercased over the start of `dst`, growing it if it is shorter, and
/// returns that part. `dst` keeps its length between calls, so a reused buffer is written once
/// per byte (no copy then a second pass); the caller zeroes what it used.
pub(crate) fn lower_into<'a>(src: &[u8], dst: &'a mut Vec<u8>) -> &'a [u8] {
    if dst.len() < src.len() {
        dst.resize(src.len(), 0);
    }
    let low = &mut dst[..src.len()];
    for (d, s) in low.iter_mut().zip(src) {
        *d = s.to_ascii_lowercase();
    }
    low
}

/// A matching engine over a [`PatternSet`]. Implementations must return the same matches:
/// non-overlapping, leftmost-longest, over the patterns some form of which matches there
/// ([`PatternSet::accepts`]).
pub(crate) trait Engine: Send + Sync {
    /// Next match at or after the cursor; advances the cursor.
    fn next(&self, set: &PatternSet, hay: Hay<'_>, cur: &mut Cursor) -> Option<Match>;

    /// Whether [`Engine::next`] reads [`Hay::low`].
    fn lowers(&self) -> bool;
}

/// The leftmost-longest match at or after `from` whose pattern [`PatternSet::accepts`] it.
/// `find(from, end)` gives the leftmost-longest match of the lowercased patterns in the input's
/// `[from, end)`, in any case. A candidate no form accepts is followed by the longest shorter
/// candidate at the same start, found by searching again with the input cut just before the
/// candidate's end; with none left, the search resumes one byte further. Candidates come before
/// accepted matches, so this is the leftmost-longest accepted match.
#[inline]
fn checked(
    set: &PatternSet,
    raw: &[u8],
    mut from: usize,
    mut find: impl FnMut(usize, usize) -> Option<Match>,
) -> Option<Match> {
    loop {
        let m = find(from, raw.len())?;
        if set.accepts(m.pattern, &raw[m.start..m.end]) {
            return Some(m);
        }
        let mut end = m.end - 1;
        while end > m.start {
            match find(m.start, end) {
                Some(c) if c.start == m.start => {
                    if set.accepts(c.pattern, &raw[c.start..c.end]) {
                        return Some(c);
                    }
                    end = c.end - 1;
                }
                _ => break,
            }
        }
        from = m.start + 1;
        if from >= raw.len() {
            return None;
        }
    }
}

fn build_ac<'a>(
    pats: impl IntoIterator<Item = &'a [u8]>,
    fold: bool,
) -> Result<AhoCorasick, BuildError> {
    AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostLongest)
        .ascii_case_insensitive(fold)
        .build(pats)
        .map_err(|_| BuildError::Automaton)
}

/// Patterns per Aho-Corasick automaton when the set is split. The crate's SIMD (Teddy)
/// prefilter only applies up to 64 patterns; past that throughput drops by an order of
/// magnitude, so small sets are split into several automata of at most 64 patterns each and
/// their matches merged.
pub(crate) const AC_PART: usize = 64;
/// Most parts a split engine uses; larger sets get one automaton.
pub(crate) const AC_MAX_PARTS: usize = 4;

/// Most patterns searched with one packed (Teddy) searcher instead of split automata. The
/// `aho-corasick` crate's packed searcher takes up to 128 patterns; its automata only use Teddy
/// up to 64, a heuristic limit that the packed builder lets us lift. Measured on the benchmark's
/// 10-secret set (73 patterns, see the crate README): one Teddy pass beats two split automata.
pub(crate) const PACKED_MAX: usize = 128;

/// Aho-Corasick engine: one packed (Teddy) searcher for up to [`PACKED_MAX`] patterns where the
/// CPU supports it, else one automaton over the whole set, or up to [`AC_MAX_PARTS`] automata of
/// [`AC_PART`] patterns whose leftmost-longest matches are merged.
///
/// Teddy has no case-insensitive mode, so the automata hold the lowercased patterns and search
/// the lowercased input ([`Hay::low`]) when some form takes any case or holds an upper-case
/// letter; matches of forms that do not take any case are then checked against the input.
pub(crate) struct AcEngine {
    packed: Option<packed::Searcher>,
    parts: Vec<(AhoCorasick, Vec<u32>)>,
    /// Searches [`Hay::low`] and checks matches; otherwise every pattern is its only form.
    lower: bool,
}

impl AcEngine {
    pub(crate) fn build(set: &PatternSet) -> Result<Self, BuildError> {
        let ids: Vec<u32> = (0..set.len() as u32).collect();
        let lower = set.any_fold() || set.alts.len() != set.len() || {
            let low: &[u8] = &set.arena;
            set.alt_arena.len() != low.len() || *set.alt_arena != *low
        };
        if set.len() <= PACKED_MAX {
            let mut b = packed::Config::new()
                .match_kind(packed::MatchKind::LeftmostLongest)
                .heuristic_pattern_limits(false)
                .builder();
            b.extend(ids.iter().map(|&i| set.get(i)));
            if let Some(p) = b.build() {
                return Ok(Self {
                    packed: Some(p),
                    parts: Vec::new(),
                    lower,
                });
            }
        }
        let chunk = if set.len() <= AC_PART * AC_MAX_PARTS {
            AC_PART
        } else {
            set.len().max(1)
        };
        let parts = ids
            .chunks(chunk)
            .map(|c| Ok((build_ac(c.iter().map(|&i| set.get(i)), false)?, c.to_vec())))
            .collect::<Result<Vec<_>, BuildError>>()?;
        Ok(Self {
            packed: None,
            parts,
            lower,
        })
    }

    /// Leftmost-longest match of one automaton's patterns in `hay[from..end]`, unchecked.
    #[inline]
    fn find_part(
        ac: &AhoCorasick,
        ids: &[u32],
        hay: &[u8],
        from: usize,
        end: usize,
    ) -> Option<Match> {
        ac.find(Input::new(&hay[..end]).span(from..end))
            .map(|m| Match {
                start: m.start(),
                end: m.end(),
                pattern: ids[m.pattern().as_usize()],
            })
    }

    /// The next match of one automaton (or of the packed searcher, `part` `None`) at or after
    /// `from`, checked where the input was lowercased.
    #[inline]
    fn next_in(
        &self,
        set: &PatternSet,
        hay: Hay<'_>,
        part: Option<&(AhoCorasick, Vec<u32>)>,
        from: usize,
    ) -> Option<Match> {
        let search = if self.lower { hay.low } else { hay.raw };
        let find = |from: usize, end: usize| {
            if let Some((ac, ids)) = part {
                return Self::find_part(ac, ids, search, from, end);
            }
            // Pattern ids are the set's indices: the builder got them in order.
            self.packed
                .as_ref()?
                .find_in(&search[..end], Span::from(from..end))
                .map(|m| Match {
                    start: m.start(),
                    end: m.end(),
                    pattern: m.pattern().as_u32(),
                })
        };
        if self.lower {
            checked(set, hay.raw, from, find)
        } else {
            find(from, search.len())
        }
    }
}

impl Engine for AcEngine {
    fn next(&self, set: &PatternSet, hay: Hay<'_>, cur: &mut Cursor) -> Option<Match> {
        if cur.pos >= hay.len() {
            return None;
        }
        if self.packed.is_some() {
            let m = self.next_in(set, hay, None, cur.pos)?;
            cur.pos = m.end;
            return Some(m);
        }
        if let [part] = self.parts.as_slice() {
            let m = self.next_in(set, hay, Some(part), cur.pos)?;
            cur.pos = m.end;
            return Some(m);
        }
        // Merge: the leftmost start wins, then the longest. Each part's next match stays valid
        // while it starts at or after the cursor.
        let mut best: Option<Match> = None;
        for (k, part) in self.parts.iter().enumerate() {
            let m = match cur.parts[k] {
                Some(Some(m)) if m.start >= cur.pos => Some(m),
                Some(None) => None,
                _ => {
                    let m = self.next_in(set, hay, Some(part), cur.pos);
                    cur.parts[k] = Some(m);
                    m
                }
            };
            if let Some(m) = m
                && best.is_none_or(|b| m.start < b.start || (m.start == b.start && m.end > b.end))
            {
                best = Some(m);
            }
        }
        let m = best?;
        cur.pos = m.end;
        Some(m)
    }

    fn lowers(&self) -> bool {
        self.lower
    }
}

/// Hash-window engine (design D13).
///
/// It reads the input as it is and takes any ASCII case itself: the filters and the prefix table
/// are keyed on bytes with bit 5 cleared (`CASE`), which both cases of a letter share, and a
/// candidate is compared in ASCII case and then checked against its forms.
pub(crate) struct HashWindowEngine {
    /// Filter over the five-byte grams at offsets 0 to 3 of every long pattern: probed at every
    /// fourth input position only, it says where a window check can succeed.
    gram_bloom: Vec<u64>,
    gram_shift: u32,
    bloom: Vec<u64>,
    word_shift: u32,
    table: PrefixTable,
    /// Pattern indices of long patterns in the order of their bytes with bit 5 cleared.
    sorted: Vec<u32>,
    /// For `sorted[i]`, the index in `sorted` of its longest proper prefix pattern (bit 5
    /// cleared), or `NONE`. Patterns equal with bit 5 cleared link to each other in order.
    parent: Vec<u32>,
    /// Short tier: patterns shorter than [`WINDOW`], with their pattern indices, matched in any
    /// ASCII case and checked.
    short: Option<(AhoCorasick, Vec<u32>)>,
}

const K1: u64 = 0x9E37_79B9_7F4A_7C15;

/// Clears bit 5 of every byte: both cases of an ASCII letter (and a few pairs of other bytes)
/// become one key.
const CASE: u64 = 0xDFDF_DFDF_DFDF_DFDF;

#[inline]
fn mix(x: u64) -> u64 {
    x.wrapping_mul(K1)
}

/// Probe stride and gram length of the hash-window engine's gram filter: a pattern of
/// [`WINDOW`] bytes holds a gram at each of the offsets `0..GRAM_STRIDE`.
const GRAM_STRIDE: usize = 4;
const GRAM_LEN: usize = WINDOW - GRAM_STRIDE + 1;

/// The five bytes of `b` at `p`, little-endian, with bit 5 cleared (the mask that keeps five
/// bytes does it at no cost).
#[inline]
fn load_gram(b: &[u8], p: usize) -> u64 {
    if let Some(&[a, b, c, d, e, f, g, h]) = b.get(p..p + 8) {
        u64::from_le_bytes([a, b, c, d, e, f, g, h]) & 0xDF_DFDF_DFDF
    } else {
        let mut w = [0u8; 8];
        w[..GRAM_LEN].copy_from_slice(&b[p..p + GRAM_LEN]);
        u64::from_le_bytes(w) & 0xDF_DFDF_DFDF
    }
}

/// The eight bytes at the start of `b`, with bit 5 cleared.
#[inline]
fn load8(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) & CASE
}

/// Orders byte strings by their bytes with bit 5 cleared.
fn cmp_case(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    // Eight bytes at a time, big-endian so the first differing byte decides.
    let mut ca = a.chunks_exact(8);
    let mut cb = b.chunks_exact(8);
    for (x, y) in ca.by_ref().zip(cb.by_ref()) {
        let x = u64::from_be_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]]) & CASE;
        let y = u64::from_be_bytes([y[0], y[1], y[2], y[3], y[4], y[5], y[6], y[7]]) & CASE;
        if x != y {
            return x.cmp(&y);
        }
    }
    let i = a.len().min(b.len()) / 8 * 8;
    a[i..]
        .iter()
        .map(|c| c & 0xDF)
        .cmp(b[i..].iter().map(|c| c & 0xDF))
}

/// Whether `a` and `b` (of one length) are equal with bit 5 of every byte cleared: a cheap
/// rejection before [`<[u8]>::eq_ignore_ascii_case`].
fn eq_case(a: &[u8], b: &[u8]) -> bool {
    let mut ca = a.chunks_exact(8);
    let mut cb = b.chunks_exact(8);
    for (x, y) in ca.by_ref().zip(cb.by_ref()) {
        let x = u64::from_le_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]]);
        let y = u64::from_le_bytes([y[0], y[1], y[2], y[3], y[4], y[5], y[6], y[7]]);
        if (x ^ y) & CASE != 0 {
            return false;
        }
    }
    ca.remainder()
        .iter()
        .zip(cb.remainder())
        .all(|(x, y)| (x ^ y) & 0xDF == 0)
}

/// Whether `a` starts with `p`, bit 5 of every byte cleared.
fn starts_case(a: &[u8], p: &[u8]) -> bool {
    a.len() >= p.len() && a.iter().zip(p).all(|(x, y)| (x ^ y) & 0xDF == 0)
}

impl HashWindowEngine {
    pub(crate) fn build(set: &PatternSet) -> Result<Self, BuildError> {
        let mut long: Vec<u32> = Vec::new();
        let mut short: Vec<u32> = Vec::new();
        for i in 0..set.len() as u32 {
            if set.get(i).len() >= WINDOW {
                long.push(i);
            } else {
                short.push(i);
            }
        }
        long.sort_unstable_by(|&a, &b| cmp_case(set.get(a), set.get(b)).then(a.cmp(&b)));

        // Longest-proper-prefix links via a stack over the sorted order.
        let mut parent = vec![NONE; long.len()];
        let mut stack: Vec<u32> = Vec::new();
        for (i, &p) in long.iter().enumerate() {
            let pb = set.get(p);
            while let Some(&top) = stack.last() {
                if starts_case(pb, set.get(long[top as usize])) {
                    break;
                }
                stack.pop();
            }
            if let Some(&top) = stack.last() {
                parent[i] = top;
            }
            stack.push(i as u32);
        }

        // Prefix ranges over the sorted order.
        let mut ranges: Vec<(u64, u32, u32)> = Vec::new();
        for (i, &p) in long.iter().enumerate() {
            let k = load8(set.get(p));
            match ranges.last_mut() {
                Some(r) if r.0 == k => r.2 = i as u32 + 1,
                _ => ranges.push((k, i as u32, i as u32 + 1)),
            }
        }

        // Blocked Bloom filter: ~32 bits per distinct prefix, at least 64 words.
        let words = (ranges.len() * 32 / 64).next_power_of_two().max(64);
        let wbits = words.trailing_zeros();
        let word_shift = 64 - wbits;
        let mut bloom = vec![0u64; words];
        for &(k, _, _) in &ranges {
            let h = mix(k);
            bloom[(h >> word_shift) as usize] |= bloom_mask(h);
        }

        // Gram filter: ~16 bits per distinct gram, at least 64 words.
        let mut grams: Vec<u64> = long
            .iter()
            .flat_map(|&p| {
                let b = set.get(p);
                (0..GRAM_STRIDE).map(move |o| load_gram(b, o))
            })
            .collect();
        grams.sort_unstable();
        grams.dedup();
        let gwords = (grams.len() / 4).next_power_of_two().max(64);
        let gram_shift = 64 - gwords.trailing_zeros();
        let mut gram_bloom = vec![0u64; gwords];
        for &g in &grams {
            let h = mix(g);
            gram_bloom[(h >> gram_shift) as usize] |= bloom_mask(h);
        }

        let table = PrefixTable::build(&ranges);
        let short = if short.is_empty() {
            None
        } else {
            let ac = build_ac(short.iter().map(|&i| set.get(i)), true)?;
            Some((ac, short))
        };
        Ok(Self {
            gram_bloom,
            gram_shift,
            bloom,
            word_shift,
            table,
            sorted: long,
            parent,
            short,
        })
    }

    /// Longest long pattern matching at the start of `text`, given its first eight bytes `key`.
    #[inline(never)]
    fn verify(&self, set: &PatternSet, key: u64, text: &[u8]) -> Option<u32> {
        let (lo, hi) = self.table.get(key)?;
        let bucket = &self.sorted[lo as usize..hi as usize];
        // Predecessor: last pattern <= text, bit 5 cleared.
        let pp = bucket.partition_point(|&p| {
            let pb = set.get(p);
            let n = pb.len().min(text.len());
            match cmp_case(&pb[..n], &text[..n]) {
                std::cmp::Ordering::Less => true,
                std::cmp::Ordering::Greater => false,
                std::cmp::Ordering::Equal => pb.len() <= text.len(),
            }
        });
        if pp == 0 {
            return None;
        }
        // Up the chain, longest first: every pattern that is a prefix of the text with bit 5
        // cleared is on it.
        let mut c = lo + pp as u32 - 1;
        while c != NONE {
            let p = self.sorted[c as usize];
            let pb = set.get(p);
            if text.len() >= pb.len()
                && eq_case(&text[..pb.len()], pb)
                && text[..pb.len()].eq_ignore_ascii_case(pb)
                && set.accepts(p, &text[..pb.len()])
            {
                return Some(p);
            }
            c = self.parent[c as usize];
        }
        None
    }
    /// First position in `[from, last]` (inclusive) where a long pattern starts.
    #[inline]
    fn scan_long(&self, set: &PatternSet, hay: &[u8], from: usize, last: usize) -> Option<Match> {
        if hay.len() < WINDOW || from > last {
            return None;
        }
        let stop = last.min(hay.len() - WINDOW);
        if from > stop {
            return None;
        }
        // A long pattern starting at `i` holds, at offset `(4 - i % 4) % 4`, a gram that starts
        // at a multiple of four. So grams are probed at those positions only, and each filter hit
        // checks the (up to) four windows it can belong to, in order. Probes go in order and
        // each start belongs to exactly one probe, so the first window that verifies is the
        // leftmost match.
        let mut q = from.next_multiple_of(GRAM_STRIDE);
        let q_last = stop.next_multiple_of(GRAM_STRIDE);
        while q <= q_last && q + GRAM_LEN <= hay.len() {
            let g = load_gram(hay, q);
            let h = mix(g);
            let m = bloom_mask(h);
            if self.gram_bloom[(h >> self.gram_shift) as usize] & m == m
                && let Some(found) = self.windows_at(set, hay, q, from, stop)
            {
                return Some(found);
            }
            q += GRAM_STRIDE;
        }
        None
    }

    /// The leftmost match starting in `[max(from, q - 3), min(q, stop)]`.
    #[inline(never)]
    fn windows_at(
        &self,
        set: &PatternSet,
        hay: &[u8],
        q: usize,
        from: usize,
        stop: usize,
    ) -> Option<Match> {
        for i in q.saturating_sub(GRAM_STRIDE - 1).max(from)..=q.min(stop) {
            let x = load8(&hay[i..]);
            let h = mix(x);
            let m = bloom_mask(h);
            if self.bloom[(h >> self.word_shift) as usize] & m == m
                && let Some(p) = self.verify(set, x, &hay[i..])
            {
                return Some(Match {
                    start: i,
                    end: i + set.get(p).len(),
                    pattern: p,
                });
            }
        }
        None
    }
}

/// The two filter bits of `h`. Looked up rather than shifted: a variable shift is three
/// micro-ops on x86-64 without BMI2, and this runs once per input byte.
#[inline]
fn bloom_mask(h: u64) -> u64 {
    BIT[((h >> 20) & 63) as usize] | BIT[((h >> 26) & 63) as usize]
}

static BIT: [u64; 64] = {
    let mut t = [0u64; 64];
    let mut i = 0;
    while i < 64 {
        t[i] = 1 << i;
        i += 1;
    }
    t
};

impl Engine for HashWindowEngine {
    fn next(&self, set: &PatternSet, hay: Hay<'_>, cur: &mut Cursor) -> Option<Match> {
        let hay = hay.raw;
        if cur.pos >= hay.len() {
            return None;
        }
        let short = match &self.short {
            None => None,
            Some((ac, ids)) => match cur.short {
                Some(Some(m)) if m.start >= cur.pos => Some(m),
                Some(None) => None,
                _ => {
                    let m = checked(set, hay, cur.pos, |from, end| {
                        AcEngine::find_part(ac, ids, hay, from, end)
                    });
                    cur.short = Some(m);
                    m
                }
            },
        };
        let last = short.map_or(usize::MAX, |s| s.start);
        let long = self.scan_long(set, hay, cur.pos, last);
        let m = match (long, short) {
            (Some(l), Some(s)) => {
                if l.start < s.start || (l.start == s.start && l.end >= s.end) {
                    l
                } else {
                    s
                }
            }
            (Some(l), None) => l,
            (None, Some(s)) => s,
            (None, None) => {
                cur.pos = hay.len();
                return None;
            }
        };
        cur.pos = m.end;
        Some(m)
    }

    fn lowers(&self) -> bool {
        false
    }
}

/// Open-addressing map from an eight-byte prefix to a range of `sorted`.
struct PrefixTable {
    keys: Vec<u64>,
    lo: Vec<u32>,
    hi: Vec<u32>,
    mask: usize,
}

impl PrefixTable {
    fn build(ranges: &[(u64, u32, u32)]) -> Self {
        let cap = (ranges.len() * 2).next_power_of_two().max(16);
        let mut t = Self {
            keys: vec![0; cap],
            lo: vec![0; cap],
            hi: vec![0; cap],
            mask: cap - 1,
        };
        for &(k, lo, hi) in ranges {
            let mut s = Self::slot(k) & t.mask;
            while t.hi[s] != 0 {
                s = (s + 1) & t.mask;
            }
            t.keys[s] = k;
            t.lo[s] = lo;
            t.hi[s] = hi;
        }
        t
    }

    #[inline]
    fn slot(k: u64) -> usize {
        // Different bits from the Bloom filter's, so filter false positives spread out here.
        (k.wrapping_mul(0xD6E8_FEB8_6659_FD93) >> 32) as usize
    }

    #[inline]
    fn get(&self, k: u64) -> Option<(u32, u32)> {
        let mut s = Self::slot(k) & self.mask;
        loop {
            if self.hi[s] == 0 {
                return None;
            }
            if self.keys[s] == k {
                return Some((self.lo[s], self.hi[s]));
            }
            s = (s + 1) & self.mask;
        }
    }
}

/// Which engine a snapshot uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineKind {
    /// Aho-Corasick over all patterns.
    AhoCorasick,
    /// Hash-window prefilter with exact verification.
    HashWindow,
}

/// Engine selection in [`crate::Config`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineChoice {
    /// Aho-Corasick up to [`crate::Config::engine_threshold`] patterns, hash-window above.
    Auto,
    /// Always this engine.
    Fixed(EngineKind),
}

pub(crate) fn build_engine(
    set: &PatternSet,
    kind: EngineKind,
) -> Result<Box<dyn Engine>, BuildError> {
    Ok(match kind {
        EngineKind::AhoCorasick => Box::new(AcEngine::build(set)?),
        EngineKind::HashWindow => Box::new(HashWindowEngine::build(set)?),
    })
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

    fn set(pats: &[&[u8]]) -> PatternSet {
        let mut b = PatternSetBuilder::new();
        for (i, p) in pats.iter().enumerate() {
            b.push(p, i as u32, Variant::Raw, false);
        }
        b.build()
    }

    /// Patterns with a flag each: whether the form takes any case.
    fn set_fold(pats: &[(&[u8], bool)]) -> PatternSet {
        let mut b = PatternSetBuilder::new();
        for (i, (p, f)) in pats.iter().enumerate() {
            b.push(p, i as u32, Variant::Raw, *f);
        }
        b.build()
    }

    fn all(e: &dyn Engine, s: &PatternSet, hay: &[u8]) -> Vec<(usize, usize, u32)> {
        let mut buf = Vec::new();
        let low = lower_into(hay, &mut buf);
        let h = if e.lowers() {
            Hay { raw: hay, low }
        } else {
            Hay::raw(hay)
        };
        let mut c = Cursor::default();
        let mut v = Vec::new();
        while let Some(m) = e.next(s, h, &mut c) {
            v.push((
                m.start,
                m.end,
                s.resolve(m.pattern, &hay[m.start..m.end]).owner,
            ));
        }
        v
    }

    fn both(pats: &[&[u8]], hay: &[u8]) -> Vec<(usize, usize, u32)> {
        let s = set(pats);
        let a = all(&AcEngine::build(&s).unwrap(), &s, hay);
        let h = all(&HashWindowEngine::build(&s).unwrap(), &s, hay);
        assert_eq!(a, h, "engines disagree");
        a
    }

    #[test]
    fn leftmost_longest_nested_prefixes() {
        let pats: &[&[u8]] = &[b"abcdefgh", b"abcdefghij", b"abcdefghijkl", b"abcdefghxx"];
        assert_eq!(both(pats, b"..abcdefghijk.."), vec![(2, 12, 1)]);
        assert_eq!(both(pats, b"abcdefghijkl"), vec![(0, 12, 2)]);
        assert_eq!(
            both(pats, b"abcdefghxxabcdefgh"),
            vec![(0, 10, 3), (10, 18, 0)]
        );
        assert_eq!(both(pats, b"abcdefg"), vec![]);
    }

    #[test]
    fn short_tier_merges() {
        let pats: &[&[u8]] = &[b"pw12", b"pw1234567890", b"zz", b"xyzzzzzzzzzz"];
        assert_eq!(both(pats, b"pw1234567890"), vec![(0, 12, 1)]);
        assert_eq!(both(pats, b"pw123"), vec![(0, 4, 0)]);
        assert_eq!(both(pats, b"xyzzzzzzzzzz"), vec![(0, 12, 3)]);
        assert_eq!(
            both(pats, b"axyzzzzzzzzz"),
            vec![(3, 5, 2), (5, 7, 2), (7, 9, 2), (9, 11, 2)]
        );
    }

    #[test]
    fn overlap_resumes_after_end() {
        let pats: &[&[u8]] = &[b"aaaaaaaa"];
        assert_eq!(both(pats, &[b'a'; 20]), vec![(0, 8, 0), (8, 16, 0)]);
    }

    /// The three Aho-Corasick forms (packed, split, one automaton) and the hash-window engine
    /// agree on sets around the packed and split limits.
    #[test]
    fn ac_forms_agree_around_limits() {
        let mut x = 0x1234_5678u64;
        let mut rnd = |n: usize| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (x >> 33) as usize % n
        };
        for (count, alpha) in [60usize, 64, 65, 100, 128, 129, 200, 256, 257]
            .into_iter()
            .flat_map(|c| [(c, &b"abc"[..]), (c, &b"abcAB"[..])])
        {
            // Distinct in ASCII case, so the set has `count` patterns; with upper-case letters
            // in the alphabet, half the forms take any case.
            let mut pats: Vec<(Vec<u8>, bool)> = Vec::new();
            while pats.len() < count {
                let p: Vec<u8> = (0..4 + rnd(10)).map(|_| alpha[rnd(alpha.len())]).collect();
                if !pats.iter().any(|(q, _)| q.eq_ignore_ascii_case(&p)) {
                    pats.push((p, alpha.len() > 3 && rnd(2) == 0));
                }
            }
            let refs: Vec<(&[u8], bool)> = pats.iter().map(|(p, f)| (p.as_slice(), *f)).collect();
            let s = set_fold(&refs);
            assert_eq!(s.len(), count);
            let hay: Vec<u8> = (0..4000)
                .map(|_| alpha[rnd(alpha.len())])
                .chain(b"d".iter().copied())
                .collect();
            let ac = AcEngine::build(&s).unwrap();
            let want = all(&HashWindowEngine::build(&s).unwrap(), &s, &hay);
            assert_eq!(all(&ac, &s, &hay), want, "{count} patterns");
            assert_eq!(
                all(&ac, &s, &hay),
                brute(&s, &hay),
                "{count} patterns, brute force"
            );
            let ids: Vec<u32> = (0..count as u32).collect();
            let split = AcEngine {
                packed: None,
                parts: ids
                    .chunks(AC_PART)
                    .map(|c| {
                        (
                            build_ac(c.iter().map(|&i| s.get(i)), false).unwrap(),
                            c.to_vec(),
                        )
                    })
                    .collect(),
                lower: ac.lower,
            };
            if count <= AC_PART * AC_MAX_PARTS {
                assert_eq!(all(&split, &s, &hay), want, "split, {count} patterns");
            }
            let one = AcEngine {
                packed: None,
                parts: vec![(
                    build_ac((0..count as u32).map(|i| s.get(i)), false).unwrap(),
                    (0..count as u32).collect(),
                )],
                lower: ac.lower,
            };
            assert_eq!(all(&one, &s, &hay), want, "one automaton, {count} patterns");
        }
    }

    /// Leftmost-longest over the forms, by trying every pattern at every position.
    fn brute(s: &PatternSet, hay: &[u8]) -> Vec<(usize, usize, u32)> {
        let mut v = Vec::new();
        let mut i = 0;
        while i < hay.len() {
            let best = (0..s.len() as u32)
                .filter(|&p| {
                    let b = s.get(p);
                    hay.len() - i >= b.len()
                        && hay[i..i + b.len()].eq_ignore_ascii_case(b)
                        && s.accepts(p, &hay[i..i + b.len()])
                })
                .max_by_key(|&p| s.get(p).len());
            match best {
                Some(p) => {
                    let e = i + s.get(p).len();
                    v.push((i, e, s.resolve(p, &hay[i..e]).owner));
                    i = e;
                }
                None => i += 1,
            }
        }
        v
    }

    fn both_fold(pats: &[(&[u8], bool)], hay: &[u8]) -> Vec<(usize, usize, u32)> {
        let s = set_fold(pats);
        let a = all(&AcEngine::build(&s).unwrap(), &s, hay);
        let h = all(&HashWindowEngine::build(&s).unwrap(), &s, hay);
        assert_eq!(a, h, "engines disagree");
        assert_eq!(a, brute(&s, hay), "engines disagree with brute force");
        a
    }

    #[test]
    fn folding_forms_match_any_case() {
        let pats: &[(&[u8], bool)] = &[(b"postgres", true)];
        assert_eq!(
            both_fold(pats, b"Postgres POSTGRES_PASSWORD PostgreSQL postgres"),
            vec![(0, 8, 0), (9, 17, 0), (27, 35, 0), (38, 46, 0)]
        );
    }

    #[test]
    fn exact_forms_match_their_own_bytes() {
        let pats: &[(&[u8], bool)] = &[(b"Test", false), (b"dGVzdA==", false)];
        assert_eq!(
            both_fold(pats, b"test Test TEST dgvzda== dGVzdA=="),
            vec![(5, 9, 0), (24, 32, 1)]
        );
    }

    /// A longer candidate that only matches in another case gives way to a shorter form at the
    /// same start, and to later starts inside it.
    #[test]
    fn rejected_candidate_falls_back() {
        let pats: &[(&[u8], bool)] = &[
            (b"abcdefghij", false),
            (b"abcdefgh", true),
            (b"cdefghijkl", false),
            (b"ab", false),
        ];
        assert_eq!(both_fold(pats, b"ABCDEFGHIJ"), vec![(0, 8, 1)]);
        assert_eq!(both_fold(pats, b"abcdefghij"), vec![(0, 10, 0)]);
        assert_eq!(both_fold(pats, b"ABcdefghijkl"), vec![(0, 8, 1)]);
        assert_eq!(both_fold(pats, b"xBcdefghijkl"), vec![(2, 12, 2)]);
        assert_eq!(both_fold(pats, b"abCDEFGHxx"), vec![(0, 8, 1)]);
        assert_eq!(
            both_fold(pats, b"abXcdefghijkl"),
            vec![(0, 2, 3), (3, 13, 2)]
        );
    }

    /// Two values equal but for case: each exact occurrence goes to its own value, other cases
    /// to the first.
    #[test]
    fn values_equal_but_for_case() {
        let pats: &[(&[u8], bool)] = &[(b"Secret-value-1", true), (b"secret-value-1", true)];
        assert_eq!(
            both_fold(pats, b"secret-value-1 Secret-value-1 SECRET-VALUE-1"),
            vec![(0, 14, 1), (15, 29, 0), (30, 44, 0)]
        );
    }

    #[test]
    fn predecessor_not_prefix() {
        // The predecessor of the text is a non-prefix; the answer is up its parent chain.
        let pats: &[&[u8]] = &[b"abcdefgh", b"abcdefghm", b"abcdefghmz"];
        assert_eq!(both(pats, b"abcdefghmq"), vec![(0, 9, 1)]);
        assert_eq!(both(pats, b"abcdefghq"), vec![(0, 8, 0)]);
    }
}
