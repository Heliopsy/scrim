//! The redactor, the snapshot that bundles it with the guard and resolver, and the swap holder.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use zeroize::Zeroizing;

use crate::detect::{DetectorConfig, Detectors};
use crate::error::{BuildError, Error};
use crate::guard::{Guard, GuardFinding, GuardInput, GuardScratch, OnLimit, Verdict};
use crate::guard_cache::{Key, SegmentCache};
use crate::guard_tx::{TransformConfig, fragment_min};
use crate::matcher::{
    Cursor, Engine, EngineChoice, EngineKind, Hay, Match, PatternSet, PatternSetBuilder,
    build_engine, lower_into,
};
use crate::placeholder::{Case, Keyring, MAX_PLACEHOLDER_LEN, write_cased, write_placeholder};
use crate::redact_cache;
use crate::redact_cache::ProbeCache;
use crate::restore::{Resolver, ResolverEntry, Shaped};
use crate::secret::{Entry, EntryId, EntryMeta, RefSlug, ValueClass};
use crate::shape::shaped_placeholder_for;
use crate::variants::{
    DEFAULT_JSON_DEPTH, MAX_JSON_DEPTH, Variant, decode, fragment_forms, variants, worded,
};
use crate::words::{WordMatch, Words};

/// Redaction settings. Canonical configuration keys are given per field.
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    /// `redaction.min_length` (default 8): values shorter than this are short values. A short
    /// value occurs inside ordinary words, numbers and identifiers all the time (`main` in
    /// `domain`, `3000` in `130005`), so it is matched only as a whole word (see `words.rs`), in
    /// its textual forms (raw, JSON-escaped, percent-encoded), never as hex, base64 or a
    /// fragment, and the guard looks for it only as a whole word too. Listed by status.
    pub min_len: usize,
    /// `redaction.short_floor` (default 4, at least 4, at most `min_len`): short values shorter
    /// than this are the redactor's alone; the guard does not look for them. Every value is
    /// matched in any ASCII case, in every form but base64.
    pub short_floor: usize,
    /// `redaction.engine` (default `auto`).
    pub engine: EngineChoice,
    /// `redaction.engine_threshold` (default 256 patterns): with `auto`, sets with more compiled
    /// patterns use the hash-window engine. Aho-Corasick is only faster while its SIMD (Teddy)
    /// prefilter applies, which is up to 64 patterns per automaton; the engine splits sets of up
    /// to 256 patterns into such automata. Above that the hash-window engine wins (measured, see
    /// the crate README).
    pub engine_threshold: usize,
    /// `redaction.max_body_bytes` (default 64 MiB): larger inputs are refused.
    pub max_input: usize,
    /// `redaction.guard.max-repairs` (default 64): more guard interventions than this in one
    /// body, counting only parts no earlier body repaired, are reported
    /// ([`crate::GuardScratch::repairs`]), and withhold the request under
    /// [`OnLimit::Refuse`].
    pub guard_max_repairs: usize,
    /// `redaction.guard.on-limit` (default [`OnLimit::Repair`]): what the guard does past
    /// `guard_max_repairs`.
    pub guard_on_limit: OnLimit,
    /// `redaction.json_depth` (default 3, 2 to [`MAX_JSON_DEPTH`]): how many levels of JSON
    /// text inside JSON strings are covered. The redactor compiles each value escaped up to this
    /// many times and the guard unescapes the bytes as often. Two is a tool call's `arguments`
    /// (JSON in a JSON string); three is JSON inside those, such as a tool result holding
    /// `JSON.stringify` output that itself carries a JSON string.
    pub json_depth: usize,
    /// `redaction.detectors.*`.
    pub detectors: DetectorConfig,
    /// `redaction.guard.enable` and `.disable`: the guard's optional transform decoders.
    pub transforms: TransformConfig,
    /// `redaction.parallel.threads` (default 4, at most 8): most threads [`Snapshot::protect`]
    /// uses on one large body, for matching and for the guard. Each takes a region of the body;
    /// the output is byte for byte what one thread produces. 1 keeps all work on the calling
    /// thread.
    pub parallel_threads: usize,
    /// `redaction.parallel.min_bytes` (default 512 KiB): bodies shorter than this are handled on
    /// the calling thread only. Below it, starting threads costs more than it saves, and warm
    /// buffers mean no allocation at all; a parallel pass starts scoped threads.
    pub parallel_min_bytes: usize,
    /// `redaction.guard-cache` (default on, 65,536 segments): how many segment hashes the guard
    /// keeps of bodies it found clean, so a body that repeats an earlier one (an agent's next
    /// turn resends the conversation) has only its new segments checked. 0 turns the cache
    /// off. The verdicts are the same either way; only BLAKE3 hashes are kept, never bytes.
    pub guard_cache_entries: usize,
    /// `redaction.redactor-cache` (default on, 65,536 segments): how many segment hashes the
    /// redactor keeps of segments in which it replaced nothing, so a body that repeats an earlier
    /// one has only its other segments redacted. 0 turns the cache off. The output is the same
    /// either way; only BLAKE3 hashes are kept, never bytes, values or positions.
    pub redact_cache_entries: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            min_len: 8,
            short_floor: 4,
            engine: EngineChoice::Auto,
            engine_threshold: 256,
            max_input: 64 << 20,
            guard_max_repairs: 64,
            guard_on_limit: OnLimit::Repair,
            json_depth: DEFAULT_JSON_DEPTH,
            detectors: DetectorConfig::default(),
            transforms: TransformConfig::default(),
            parallel_threads: 4,
            parallel_min_bytes: 512 << 10,
            guard_cache_entries: 1 << 16,
            redact_cache_entries: 1 << 16,
        }
    }
}

/// What a build produced. Contains counts and ids only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildReport {
    /// Distinct values compiled.
    pub values: usize,
    /// Entries dropped because another entry with a lower id holds the same value.
    pub duplicates: usize,
    /// Values below [`Config::min_len`] (short values).
    pub short: usize,
    /// Values matched only as whole words: the short values.
    pub words: usize,
    /// Entries rejected because their value is empty. These hold nothing to protect.
    pub rejected: Vec<EntryId>,
    /// Compiled patterns (values times distinct encoded variants).
    pub patterns: usize,
    /// Engine in use.
    pub engine: EngineKind,
    /// Entries that asked for a format-preserving placeholder but have no shape (or are display
    /// values): they use the bracket form.
    pub shape_fallback: Vec<EntryId>,
}

/// Hit counts of one redaction. No values, no positions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Known credential values replaced.
    pub credential: u32,
    /// Known display values replaced.
    pub display: u32,
    /// Fallback detector matches replaced.
    pub detected: u32,
}

impl Stats {
    /// Total replacements.
    pub fn total(&self) -> u32 {
        self.credential + self.display + self.detected
    }

    fn add(&mut self, o: Self) {
        self.credential += o.credential;
        self.display += o.display;
        self.detected += o.detected;
    }
}

impl Hit<'_> {
    /// Start and end offsets in the input.
    pub fn span(&self) -> (usize, usize) {
        match *self {
            Self::Known { start, end, .. } | Self::Detected { start, end, .. } => (start, end),
        }
    }

    /// The same hit `by` bytes further into the input.
    fn shifted(self, by: usize) -> Self {
        match self {
            Self::Known {
                meta,
                variant,
                start,
                end,
            } => Self::Known {
                meta,
                variant,
                start: start + by,
                end: end + by,
            },
            Self::Detected { rule, start, end } => Self::Detected {
                rule,
                start: start + by,
                end: end + by,
            },
        }
    }
}

/// One replacement, reported through [`Redactor::redact_with`]. Positions refer to the input.
#[derive(Clone, Copy, Debug)]
pub enum Hit<'a> {
    /// A known value in one of its encoded forms.
    Known {
        /// Entry metadata.
        meta: &'a EntryMeta,
        /// Which encoding matched.
        variant: Variant,
        /// Start offset in the input.
        start: usize,
        /// End offset in the input.
        end: usize,
    },
    /// A fallback detector match.
    Detected {
        /// Rule name (`aws-access-key-id`, `high-entropy`, ...), or an imported rule's id.
        rule: &'a str,
        /// Start offset in the input.
        start: usize,
        /// End offset in the input.
        end: usize,
    },
}

pub(crate) struct CompiledEntry {
    pub meta: EntryMeta,
    pub placeholder: Box<[u8]>,
    /// The bracket placeholder when `placeholder` is format-preserving: what replaces another
    /// ASCII case of the value, with the case suffix (a shaped placeholder has no room for it).
    pub bracket: Option<Box<[u8]>>,
    /// Below the floor: matched as a whole word in the gaps (`words`).
    pub word: bool,
    /// Below the minimum length: a match counts only where it stands as a whole word.
    pub short: bool,
    /// A match of it yields to another value's own form that starts inside it and runs past it:
    /// a value of several words whose runs are compiled ([`Variant::Fragment`]), so the bytes
    /// left before the own form are matched again as a run, or a value below the minimum length,
    /// of which the guard finds no fragment.
    pub yields: bool,
}

/// Replaces known values and detector matches with placeholders. Immutable, `Send + Sync`.
pub struct Redactor {
    entries: Vec<CompiledEntry>,
    set: PatternSet,
    engine: Box<dyn Engine>,
    /// Values below the floor, matched as whole words between the other matches.
    words: Option<Words>,
    /// Some entry is short: its matches are checked for word boundaries.
    short_any: bool,
    /// The longest short value's form and the byte after it, which decides the word.
    short_hold: usize,
    kind: EngineKind,
    detectors: Detectors,
    keyring: Arc<Keyring>,
    det_slugs: Vec<(Box<str>, RefSlug)>,
    resolver: Arc<Resolver>,
    max_input: usize,
    /// Longest compiled pattern.
    max_pattern: usize,
    /// Most threads matching one body uses, and the shortest body matched in parallel.
    threads: usize,
    parallel_min: usize,
    /// Set when some value lies inside a longer one (see [`Nested`]).
    nested: Option<Nested>,
    /// Hashes of segments in which nothing was replaced (see [`crate::redact_cache`]); `None`
    /// when the cache is off or this snapshot cannot use it.
    cache: Option<ProbeCache>,
    /// Hashes of first-phase outputs of segments with replacements over which the detectors found
    /// nothing (see [`crate::redact_cache`]); with `cache`.
    det_cache: Option<SegmentCache>,
    /// `redaction.redactor-cache` as configured (entries, 0 when off).
    cache_entries: usize,
}

/// What the first phase of [`Redactor::redact_segments`] made of a run, in order: input ranges
/// copied as they are (the detectors have not run over them yet) and the replaced matches.
/// Positions only, so the buffer is kept between calls.
#[derive(Clone, Copy)]
enum Piece {
    Gap {
        input: (usize, usize),
        out: usize,
    },
    Replaced {
        input: (usize, usize),
        out: (usize, usize),
        /// Entry index and form of the match, for its [`Hit`].
        owner: u32,
        variant: Variant,
    },
}

fn piece_start(p: &Piece) -> usize {
    match *p {
        Piece::Gap { input, .. } | Piece::Replaced { input, .. } => input.0,
    }
}

fn piece_end(p: &Piece) -> usize {
    match *p {
        Piece::Gap { input, .. } | Piece::Replaced { input, .. } => input.1,
    }
}

/// Where input position `x` of a run lands in its first-phase output, from the pieces around it.
/// Matches never cross a segment cut, so a cut is inside a gap or at a piece's end.
fn out_pos(pieces: &[Piece], x: usize) -> usize {
    for p in pieces {
        match *p {
            Piece::Gap { input: (f, t), out } if f <= x && x <= t => return out + (x - f),
            Piece::Replaced {
                input: (f, t),
                out: (a, b),
                ..
            } if x == f || x == t => return if x == f { a } else { b },
            _ => {}
        }
    }
    pieces.last().map_or(0, |p| match *p {
        Piece::Gap { input: (f, t), out } => out + (t - f),
        Piece::Replaced { out: (_, b), .. } => b,
    })
}

/// Buffers of the two phases over a run of segments.
#[derive(Default)]
struct PhaseScratch {
    /// First-phase output of a run (request bytes with placeholders; wiped after each call).
    orun: Vec<u8>,
    pieces: Vec<Piece>,
    spans: Vec<(usize, usize)>,
    dkeys: Vec<Option<(Key, usize, usize)>>,
    dknown: Vec<bool>,
    dlist: Vec<Key>,
    danswers: Vec<bool>,
    clean_now: Vec<Key>,
}

/// Buffers of the segmented redaction, reused per thread. They hold positions and hashes only.
#[derive(Default)]
struct SegScratch {
    phase: PhaseScratch,
    pem: Vec<usize>,
    cuts: Vec<usize>,
    probes: Vec<u64>,
    keys: Vec<Key>,
    maybe: Vec<bool>,
    known: Vec<bool>,
    hit: Vec<bool>,
    /// Hits of a first-sight body: input span and entry index (`u32::MAX` for a detector's).
    seen: Vec<(usize, usize, u32)>,
}

/// How many own forms, each starting inside the one before, [`Redactor::own_form_inside`]
/// follows to decide whether one is cut in turn.
const MAX_YIELD_DEPTH: usize = 8;

/// Whether `v` is a value of several words whose runs the redactor compiles: worded, at least
/// the fragment floor long, and longer than its shortest run.
fn has_runs(v: &[u8], min_len: usize) -> bool {
    let floor = min_len.max(8);
    v.len() >= floor && worded(v) && fragment_min(v.len(), floor) < v.len()
}

/// Values that lie inside longer values (`test` inside `sk-test-...`, ASCII case ignored).
///
/// The redactor finds the longer value only in the forms it compiles. In a form it does not
/// compile but the guard decodes (a hex dump wrapped at 60 columns, `xxd`, `hexdump -C`), it would
/// still find the shorter value, raw in the dump's text column or as a hex form inside a line, and
/// replacing that cuts the longer value apart: the guard then finds no whole value in the outgoing
/// bytes and the rest of it goes out. So around every match of a nested value the redactor asks
/// the guard's decoders what they read in the input, and a value found there that overlaps the
/// match and reaches past it is replaced whole instead ([`Variant::Enclosing`]).
struct Nested {
    /// Per entry, how far around one of its matches a longer value containing it can reach in the
    /// input (0 when no longer value contains it).
    reach: Vec<u32>,
    /// Per entry, the bytes that can sit right before and right after its raw or JSON form when
    /// that lies inside a longer value's encoding ([`Enclosure`]). Inside one, at least one side
    /// of the match touches the longer value (one of its bytes, an escape of one, a line or
    /// column end of a dump or wrapped text); a match with other bytes on both sides is not
    /// inside one, and the guard is not asked.
    sides: Vec<Option<Box<(ByteSet, ByteSet)>>>,
    guard: Arc<Guard>,
}

/// A set of bytes. It says which bytes border a value inside another, so it has no `Debug`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct ByteSet([u64; 4]);

impl ByteSet {
    const ALL: Self = Self([u64::MAX; 4]);

    fn of(bytes: &[u8]) -> Self {
        let mut s = Self::default();
        for &b in bytes {
            s.add(b);
        }
        s
    }

    fn add(&mut self, b: u8) {
        self.0[usize::from(b >> 6)] |= 1 << (b & 63);
    }

    /// Adds a longer value's byte next to a nested one: in both cases, as rot13 and rot47 (the
    /// guard reads those forms too), as `.` when unprintable (a dump's text column), as `+` when
    /// a space (form encoding) and as the letter of its JSON escape when a control character.
    /// The other escapes of it end in a hex digit or `;` and start with `\\`, `%` or `&`, which
    /// [`BEFORE`] and [`AFTER`] hold.
    fn add_neighbour(&mut self, b: u8) {
        for c in [b, rot13(b), rot47(b)] {
            self.add(c.to_ascii_lowercase());
            self.add(c.to_ascii_uppercase());
        }
        if !(0x20..0x7f).contains(&b) {
            self.add(b'.');
        }
        match b {
            b' ' => self.add(b'+'),
            0x08 => self.add(b'b'),
            0x0c => self.add(b'f'),
            b'\n' => self.add(b'n'),
            b'\r' => self.add(b'r'),
            b'\t' => self.add(b't'),
            _ => {}
        }
    }

    fn has(&self, b: u8) -> bool {
        self.0[usize::from(b >> 6)] & (1 << (b & 63)) != 0
    }

    fn union(&mut self, o: &Self) {
        for (a, b) in self.0.iter_mut().zip(o.0) {
            *a |= b;
        }
    }
}

fn rot13(c: u8) -> u8 {
    match c {
        b'a'..=b'z' => (c - b'a' + 13) % 26 + b'a',
        b'A'..=b'Z' => (c - b'A' + 13) % 26 + b'A',
        _ => c,
    }
}

fn rot47(c: u8) -> u8 {
    if (33..=126).contains(&c) {
        33 + (c - 33 + 47) % 94
    } else {
        c
    }
}

/// What can sit right before a nested value's characters inside a longer value's encoding
/// besides the longer value's own bytes: a line break, raw or as the end of a JSON `\\n` or
/// `\\r`, and the end of an escape of any character (`\\uXXXX`, `%XX` and `\\xNN` end in a
/// hex digit, `&#NN;` in a semicolon).
const BEFORE: &[u8] = b"\n\rnr;0123456789abcdefABCDEF";
/// What can sit right after them: a line break, the end of a `hexdump -C` text column, and the
/// start of an escape. The space and `|` that open a dump's text column only ever come before,
/// with one of these or a byte of the longer value after.
const AFTER: &[u8] = b"\n\r\\|%&";

/// How many input bytes one value byte can take in a form the guard decodes, at most: a `\xNN`
/// escape under three levels of JSON escaping plus a separator is about 17.
const ENCODED_SPREAD: usize = 24;
/// Bytes a dump line adds around its data (offset column, padding).
const ENCODED_SLACK: usize = 256;

thread_local! {
    /// Guard buffers for [`Redactor::widen`], reused per thread and wiped after every use.
    static WIDEN_SCRATCH: std::cell::RefCell<GuardScratch> =
        std::cell::RefCell::new(GuardScratch::new());
    /// Buffers of [`Redactor::redact_segments`].
    static SEG_SCRATCH: std::cell::RefCell<SegScratch> = std::cell::RefCell::default();
    /// The input ASCII-lowercased, for an engine that searches it ([`Engine::lowers`]). Zeroed
    /// after every pass, keeping its capacity.
    static LOWER: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::default();
}

/// A replacement decided by [`Redactor::widen`]: input range and entry index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Widen {
    start: usize,
    end: usize,
    owner: u32,
}

/// How a value lies inside longer ones, from [`enclosures`]. No `Debug`, like [`ByteSet`].
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Enclosure {
    /// Length of the longest value containing it (0: none does).
    len: usize,
    /// Bytes next to it in those values (both sides, as reversal swaps them; [`ByteSet::ALL`]
    /// where it starts or ends one, or lies inside one's hex form).
    before: ByteSet,
    after: ByteSet,
}

/// For each value, how it lies inside other values, ASCII case ignored: raw inside a longer
/// value, raw inside another value's hex form (a PIN of digits inside a hex dump), or in hex
/// form inside another value (a hex token). Base64 and the other forms are not compared: a value
/// of four or more characters matching inside one by chance is about as likely as any other
/// coincidence of that length.
///
/// Needles are indexed by a hash of their first four bytes (every value has at least four),
/// every position of every haystack is probed and candidates are compared in full. Linear in
/// the total length of the values for sets without shared prefixes.
fn enclosures(values: &[&[u8]]) -> Vec<Enclosure> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let hex = |v: &[u8]| {
        let mut h = Zeroizing::new(Vec::with_capacity(v.len() * 2));
        for &b in v {
            h.extend_from_slice(&[HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
        }
        h
    };
    let key = |b: &[u8]| {
        let x = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) | 0x2020_2020;
        x.wrapping_mul(0x9E37_79B1).rotate_left(13)
    };
    let hexes: Vec<Zeroizing<Vec<u8>>> = values.iter().map(|v| hex(v)).collect();
    // (form, owner, raw?) for needles and haystacks alike.
    let forms: Vec<(&[u8], u32, bool)> = values
        .iter()
        .enumerate()
        .map(|(i, v)| (*v, i as u32, true))
        .chain(
            hexes
                .iter()
                .enumerate()
                .map(|(i, h)| (h.as_slice(), i as u32, false)),
        )
        .collect();
    let mut index: Vec<(u32, u32)> = forms
        .iter()
        .enumerate()
        .filter(|(_, (f, _, _))| f.len() >= 4)
        .map(|(n, (f, _, _))| (key(f), n as u32))
        .collect();
    index.sort_unstable();
    let mut out = vec![Enclosure::default(); values.len()];
    for &(hay, hay_owner, hay_raw) in &forms {
        for p in 0..hay.len().saturating_sub(3) {
            let k = key(&hay[p..]);
            let from = index.partition_point(|&(h, _)| h < k);
            for &(h, n) in &index[from..] {
                if h != k {
                    break;
                }
                let (needle, owner, needle_raw) = forms[n as usize];
                // Hex inside hex is the raw case again.
                if owner == hay_owner || !(needle_raw || hay_raw) {
                    continue;
                }
                let long = values[hay_owner as usize].len();
                let q = p + needle.len();
                if (needle_raw && hay_raw && needle.len() >= long)
                    || q > hay.len()
                    || !hay[p..q].eq_ignore_ascii_case(needle)
                {
                    continue;
                }
                let e = &mut out[owner as usize];
                e.len = e.len.max(long);
                match (p.checked_sub(1).map(|i| hay[i]), hay.get(q)) {
                    (Some(l), Some(&r)) if needle_raw && hay_raw => {
                        for side in [&mut e.before, &mut e.after] {
                            side.add_neighbour(l);
                            side.add_neighbour(r);
                        }
                    }
                    _ => {
                        e.before = ByteSet::ALL;
                        e.after = ByteSet::ALL;
                    }
                }
            }
        }
    }
    zeroize::Zeroize::zeroize(&mut index);
    let (before, after) = (ByteSet::of(BEFORE), ByteSet::of(AFTER));
    for e in &mut out {
        e.before.union(&before);
        e.after.union(&after);
    }
    out
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Redactor")
            .field("values", &self.entries.len())
            .field("patterns", &self.set.len())
            .field("engine", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Redactor {
    /// Writes `input` with every known value and detector match replaced into `out` (cleared
    /// first). Output is a pure function of the input and the snapshot, so an unchanged prefix
    /// redacts to identical bytes on every request.
    ///
    /// Does not allocate when `out` already has enough capacity.
    pub fn redact(&self, input: &[u8], out: &mut Vec<u8>) -> Result<Stats, Error> {
        self.redact_with(input, out, &mut |_| {})
    }

    /// Like [`Redactor::redact`], and reports each replacement to `on_hit` (for the audit log).
    pub fn redact_with<'r>(
        &'r self,
        input: &[u8],
        out: &mut Vec<u8>,
        on_hit: &mut dyn FnMut(Hit<'r>),
    ) -> Result<Stats, Error> {
        out.clear();
        self.redact_whole(input, out, &mut |h| on_hit(h), None)
    }

    /// Appends the redaction of `input`, a piece of an agent's request body, to `out`, reporting
    /// each replacement to `on_hit`, with the segment cache (`redact_cache.rs`): the
    /// agent's next turn resends the body, and the segments remembered now are not redacted
    /// again then. The output is the one [`Redactor::redact_with`] gives. The other entry points
    /// neither read nor fill the cache: only a conversation comes back.
    pub fn redact_turn_with<'r>(
        &'r self,
        input: &[u8],
        out: &mut Vec<u8>,
        on_hit: &mut dyn FnMut(Hit<'r>),
    ) -> Result<Stats, Error> {
        if let Some(cache) = &self.cache
            && input.len() >= redact_cache::MIN_BYTES
            && input.len() <= self.max_input
        {
            return SEG_SCRATCH.with(|cell| match cell.try_borrow_mut() {
                Ok(mut s) => self.redact_segments(cache, input, out, &mut |h| on_hit(h), &mut s),
                // Re-entered on the same thread (never expected): use fresh buffers.
                Err(_) => self.redact_segments(
                    cache,
                    input,
                    out,
                    &mut |h| on_hit(h),
                    &mut SegScratch::default(),
                ),
            });
        }
        self.redact_whole(input, out, &mut |h| on_hit(h), None)
    }

    /// Whether the segment cache is in use for this redactor.
    pub fn caches(&self) -> bool {
        self.cache.is_some()
    }

    /// The configured size of the segment cache (`redaction.redactor-cache`), 0 when it is off,
    /// whether or not this snapshot can use it. Callers size caches of their own that follow the
    /// same setting with it.
    pub fn cache_entries(&self) -> usize {
        self.cache_entries
    }

    /// Forgets every segment remembered, so the next redaction sees every body for the first
    /// time (benchmarks of the first request of a conversation).
    pub fn clear_cache(&self) {
        if let Some(c) = &self.cache {
            c.clear();
        }
        if let Some(c) = &self.det_cache {
            c.clear();
        }
    }

    /// Segments remembered.
    #[cfg(test)]
    pub(crate) fn cache_len(&self) -> usize {
        self.cache.as_ref().map_or(0, ProbeCache::len)
    }

    /// Detector keys remembered.
    #[cfg(test)]
    pub(crate) fn det_cache_len(&self) -> usize {
        self.det_cache.as_ref().map_or(0, SegmentCache::len)
    }

    /// [`Redactor::redact`] for [`Snapshot::protect`]: on bodies of at least
    /// `parallel_min_bytes`, the matches are found on several threads first (`ms` holds them).
    fn redact_par(
        &self,
        input: &[u8],
        out: &mut Vec<u8>,
        ms: &mut MatchScratch,
    ) -> Result<Stats, Error> {
        out.clear();
        self.redact_whole(input, out, &mut |_| {}, Some(ms))
    }

    /// The segmented redaction (see [`crate::redact_cache`]): segments known to hold nothing are
    /// copied, runs of the others are redacted as one piece each, and the segments of those in
    /// which nothing was replaced are remembered.
    fn redact_segments<'r>(
        &'r self,
        cache: &ProbeCache,
        input: &[u8],
        out: &mut Vec<u8>,
        on_hit: &mut dyn FnMut(Hit<'r>),
        s: &mut SegScratch,
    ) -> Result<Stats, Error> {
        s.cuts.clear();
        redact_cache::cuts(input, &self.detectors, &mut s.pem, &mut s.cuts);
        let cuts = &s.cuts;
        let n = cuts.len() + 1;
        let seg = |i: usize| {
            let a = if i == 0 { 0 } else { cuts[i - 1] };
            let b = cuts.get(i).copied().unwrap_or(input.len());
            (a, b)
        };
        // Probes first; only segments whose probe the cache holds are hashed now.
        s.probes.clear();
        s.probes
            .extend((0..n).map(|i| redact_cache::probe(&input[seg(i).0..seg(i).1])));
        cache.candidates(&s.probes, &mut s.maybe);
        s.keys.clear();
        s.keys.extend((0..n).map(|i| {
            if s.maybe[i] {
                *blake3::hash(&input[seg(i).0..seg(i).1]).as_bytes()
            } else {
                [0; 32]
            }
        }));
        cache.confirm(&s.probes, &s.keys, &s.maybe, &mut s.known);
        if !s.known.contains(&true) {
            return self.redact_first_sight(cache, input, out, on_hit, s);
        }
        s.hit.clear();
        s.hit.resize(n, false);
        if out.is_empty() {
            out.reserve(input.len() + input.len() / 16 + MAX_PLACEHOLDER_LEN);
        }
        let det_cache = self.det_cache.as_ref();
        let PhaseScratch {
            orun,
            pieces,
            spans,
            dkeys,
            dknown,
            dlist,
            danswers,
            clean_now,
        } = &mut s.phase;
        let mut st = Stats::default();
        let mut i = 0;
        while i < n {
            if s.known[i] {
                let (a, b) = seg(i);
                out.extend_from_slice(&input[a..b]);
                i += 1;
                continue;
            }
            // A run of segments not known: its matches are replaced as in one piece, then the
            // detectors run per segment, except over a segment whose output (with where its
            // placeholders sit) is known to hold nothing for them.
            let first = i;
            while i < n && !s.known[i] {
                i += 1;
            }
            let (a, b) = (seg(first).0, seg(i - 1).1);
            let run = &input[a..b];
            // The bytes of the last run are overwritten before the next one is written.
            let used = orun.len();
            orun.clear();
            orun.resize(used, 0);
            orun.clear();
            pieces.clear();
            st.add(self.redact_pass(run, orun, &mut |_| {}, None, &[], None, Some(pieces))?);
            // Each segment's pieces and, with replacements, its detector key.
            let mut at = 0;
            spans.clear();
            dkeys.clear();
            for j in first..i {
                let (ra, rb) = (seg(j).0 - a, seg(j).1 - a);
                while at < pieces.len()
                    && piece_end(&pieces[at]) <= ra
                    && piece_end(&pieces[at]) < rb
                {
                    at += 1;
                }
                let mut to = at;
                while to < pieces.len() && piece_start(&pieces[to]) < rb {
                    to += 1;
                }
                spans.push((at, to));
                let replaced = pieces[at..to]
                    .iter()
                    .any(|p| matches!(p, Piece::Replaced { .. }));
                dkeys.push(match det_cache {
                    Some(_) if replaced => {
                        let (oa, ob) = (out_pos(&pieces[at..to], ra), out_pos(&pieces[at..to], rb));
                        let mut h = blake3::Hasher::new();
                        h.update(&orun[oa..ob]);
                        for p in &pieces[at..to] {
                            if let Piece::Replaced { out: (x, y), .. } = *p {
                                h.update(&u64::try_from(x - oa).unwrap_or(u64::MAX).to_le_bytes());
                                h.update(&u64::try_from(y - oa).unwrap_or(u64::MAX).to_le_bytes());
                            }
                        }
                        Some((*h.finalize().as_bytes(), oa, ob))
                    }
                    _ => None,
                });
                at = to.saturating_sub(1);
            }
            dknown.clear();
            if let Some(dc) = det_cache {
                dlist.clear();
                dlist.extend(dkeys.iter().flatten().map(|k| k.0));
                dc.lookup(dlist, danswers);
                let mut it = danswers.iter().copied();
                dknown.extend(
                    dkeys
                        .iter()
                        .map(|k| k.is_some() && it.next().unwrap_or(false)),
                );
            } else {
                dknown.resize(i - first, false);
            }
            clean_now.clear();
            for (k, j) in (first..i).enumerate() {
                let (ra, rb) = (seg(j).0 - a, seg(j).1 - a);
                let (pa, pb) = spans[k];
                let mut found = false;
                if dknown[k]
                    && let Some((_, oa, ob)) = dkeys[k]
                {
                    out.extend_from_slice(&orun[oa..ob]);
                    for p in &pieces[pa..pb] {
                        if let Some(hit) = self.piece_hit(p) {
                            on_hit(hit.shifted(a));
                        }
                    }
                    s.hit[j] = true;
                    continue;
                }
                let mut detected = false;
                for p in &pieces[pa..pb] {
                    match *p {
                        Piece::Gap { input: (f, t), .. } => {
                            let (f, t) = (f.max(ra), t.min(rb));
                            self.gap(run, f, t, out, &mut st, &mut |h| {
                                detected = true;
                                on_hit(h.shifted(a));
                            });
                        }
                        Piece::Replaced { out: (x, y), .. } => {
                            out.extend_from_slice(&orun[x..y]);
                            if let Some(hit) = self.piece_hit(p) {
                                on_hit(hit.shifted(a));
                            }
                            found = true;
                        }
                    }
                }
                if found || detected {
                    s.hit[j] = true;
                }
                if found
                    && !detected
                    && let Some((key, _, _)) = dkeys[k]
                {
                    clean_now.push(key);
                }
            }
            if let Some(dc) = det_cache
                && !clean_now.is_empty()
            {
                dc.insert(clean_now.drain(..));
            }
        }
        // The first phase held detector matches not yet replaced: overwrite them.
        let used = orun.len();
        orun.clear();
        orun.resize(used, 0);
        orun.clear();
        // Remember the segments redacted now in which nothing was replaced.
        let fresh = |i: &usize| !s.known[*i] && !s.hit[*i];
        if (0..n).any(|i| fresh(&i)) {
            cache.insert((0..n).filter(fresh).map(|i| {
                let key = if s.maybe[i] {
                    s.keys[i]
                } else {
                    *blake3::hash(&input[seg(i).0..seg(i).1]).as_bytes()
                };
                (s.probes[i], key)
            }));
        }
        Ok(st)
    }

    /// [`Self::redact_segments`] for a body none of whose segments the cache knows (the first
    /// request of a conversation, or the first after a snapshot change): redacted whole in one
    /// pass, as [`Redactor::redact_with`] does, with no first-phase buffer. The keys the next
    /// turn looks up are then made from the hits: the hash of each segment without one, and of
    /// each segment with only known values replaced, the detector key the two-phase redaction
    /// makes from its first-phase output (here the input with those placeholders, the same
    /// bytes). Segments the cache was asked about have their hash already.
    fn redact_first_sight<'r>(
        &'r self,
        cache: &ProbeCache,
        input: &[u8],
        out: &mut Vec<u8>,
        on_hit: &mut dyn FnMut(Hit<'r>),
        s: &mut SegScratch,
    ) -> Result<Stats, Error> {
        let SegScratch {
            phase,
            cuts,
            probes,
            keys,
            maybe,
            known,
            seen,
            ..
        } = s;
        seen.clear();
        let st = self.redact_whole(
            input,
            out,
            &mut |h| {
                seen.push(match h {
                    // A whole-word value is replaced in the gaps, like a detector match: the
                    // two-phase redaction finds it after its first phase, so it has no key.
                    // So is another case of a value: its placeholder is not the entry's.
                    Hit::Known {
                        meta,
                        variant,
                        start,
                        end,
                    } => (
                        start,
                        end,
                        self.entries
                            .binary_search_by_key(&meta.id, |e| e.meta.id)
                            .ok()
                            .filter(|&i| !self.entries[i].word)
                            .filter(|&i| {
                                variant == Variant::Enclosing
                                    || self.case_of(i as u32, variant, &input[start..end])
                                        == Case::Stored
                            })
                            .map_or(u32::MAX, |i| u32::try_from(i).unwrap_or(u32::MAX)),
                    ),
                    Hit::Detected { start, end, .. } => (start, end, u32::MAX),
                });
                on_hit(h);
            },
            None,
        )?;
        let n = cuts.len() + 1;
        let seg = |i: usize| {
            let a = if i == 0 { 0 } else { cuts[i - 1] };
            let b = cuts.get(i).copied().unwrap_or(input.len());
            (a, b)
        };
        // `known` marks the segments to remember as holding nothing; `dlist` holds the
        // detector keys of the others that can have one.
        let dlist = &mut phase.dlist;
        dlist.clear();
        known.clear();
        let mut k = 0;
        for i in 0..n {
            let (a, b) = seg(i);
            let mut j = k;
            while j < seen.len() && seen[j].0 < b {
                j += 1;
            }
            let hits = &seen[k..j];
            k = j;
            if hits.is_empty() {
                if !maybe[i] {
                    keys[i] = *blake3::hash(&input[a..b]).as_bytes();
                }
                known.push(true);
                continue;
            }
            known.push(false);
            if self.det_cache.is_none() || hits.iter().any(|h| h.2 == u32::MAX) {
                continue;
            }
            // The first-phase output of the segment, then each placeholder's place in it.
            let mut h = blake3::Hasher::new();
            let mut at = a;
            for &(x, y, owner) in hits {
                h.update(&input[at..x]);
                h.update(&self.entries[owner as usize].placeholder);
                at = y;
            }
            h.update(&input[at..b]);
            let mut o = 0;
            let mut at = a;
            for &(x, y, owner) in hits {
                o += x - at;
                let len = self.entries[owner as usize].placeholder.len();
                h.update(&u64::try_from(o).unwrap_or(u64::MAX).to_le_bytes());
                h.update(&u64::try_from(o + len).unwrap_or(u64::MAX).to_le_bytes());
                o += len;
                at = y;
            }
            dlist.push(*h.finalize().as_bytes());
        }
        seen.clear();
        cache.insert((0..n).filter(|&i| known[i]).map(|i| (probes[i], keys[i])));
        if let Some(dc) = &self.det_cache
            && !dlist.is_empty()
        {
            dc.insert(dlist.drain(..));
        }
        Ok(st)
    }

    /// The hit a replaced piece stands for.
    fn piece_hit(&self, p: &Piece) -> Option<Hit<'_>> {
        match *p {
            Piece::Replaced {
                input: (start, end),
                owner,
                variant,
                ..
            } => Some(Hit::Known {
                meta: &self.entries[owner as usize].meta,
                variant,
                start,
                end,
            }),
            Piece::Gap { .. } => None,
        }
    }

    /// Appends the redaction of the whole of `input` to `out`.
    fn redact_whole<'r>(
        &'r self,
        input: &[u8],
        out: &mut Vec<u8>,
        on_hit: &mut dyn FnMut(Hit<'r>),
        mut ms: Option<&mut MatchScratch>,
    ) -> Result<Stats, Error> {
        if self.nested.is_none() {
            return self.redact_pass(input, out, on_hit, ms, &[], None, None);
        }
        // Hits are held back until it is known whether a second pass replaces them.
        let mut hits: Vec<Hit<'r>> = Vec::new();
        let mut inner = Vec::new();
        let base = out.len();
        let st = self.redact_pass(
            input,
            out,
            &mut |h| hits.push(h),
            ms.as_deref_mut(),
            &[],
            Some(&mut inner),
            None,
        )?;
        let widen = if inner.is_empty() {
            Vec::new()
        } else {
            self.widen(input, &inner)
        };
        if widen.is_empty() {
            for h in hits {
                on_hit(h);
            }
            return Ok(st);
        }
        // The first output cut a longer value apart; it never leaves this function.
        zeroize::Zeroize::zeroize(&mut out[base..]);
        out.truncate(base);
        self.redact_pass(input, out, on_hit, ms, &widen, None, None)
    }

    /// Asks the guard what it reads around each match of a nested value (`inner`, input ranges)
    /// and returns the values it finds there that overlap such a match and reach past it, merged
    /// where they overlap, in input order. Windows around matches are joined where they meet, so
    /// the guard reads each input byte at most once.
    fn widen(&self, input: &[u8], inner: &[(usize, usize, u32)]) -> Vec<Widen> {
        let Some(nested) = &self.nested else {
            return Vec::new();
        };
        let mut found: Vec<(usize, usize, u32)> = Vec::new();
        let mut spans: Vec<(usize, usize, u32)> = Vec::new();
        let mut run = |scratch: &mut GuardScratch| {
            let mut i = 0;
            while i < inner.len() {
                let reach = |&(a, b, r): &(usize, usize, u32)| {
                    (
                        a.saturating_sub(r as usize),
                        (b + r as usize).min(input.len()),
                    )
                };
                let (mut w0, mut w1) = reach(&inner[i]);
                let first = i;
                i += 1;
                while i < inner.len() && reach(&inner[i]).0 <= w1 {
                    let (a, b) = reach(&inner[i]);
                    w0 = w0.min(a);
                    w1 = w1.max(b);
                    i += 1;
                }
                spans.clear();
                nested.guard.spans(&input[w0..w1], scratch, &mut spans);
                for &(a, b, owner) in &spans {
                    let (a, b) = (a + w0, b + w0);
                    if inner[first..i]
                        .iter()
                        .any(|&(s, e, _)| a < e && s < b && (a < s || e < b))
                    {
                        // The guard reads raw bytes too (rot13 of `nИВАН` is `aИВАН`), so a span
                        // can start or end inside a JSON escape (the `n` of `\\n`) or a UTF-8
                        // character. Replacing it as found would leave the escape's backslash
                        // before the placeholder; the escape and the character are taken whole.
                        let (a, b) = crate::variants::widen_to_whole(input, a, b);
                        found.push((a, b, owner));
                    }
                }
            }
            scratch.wipe();
        };
        WIDEN_SCRATCH.with(|cell| match cell.try_borrow_mut() {
            Ok(mut scratch) => run(&mut scratch),
            // Re-entered on the same thread (never expected): use fresh buffers.
            Err(_) => run(&mut GuardScratch::new()),
        });
        found.sort_unstable_by_key(|&(a, b, o)| (a, std::cmp::Reverse(b), o));
        let mut out: Vec<Widen> = Vec::with_capacity(found.len());
        for (a, b, owner) in found {
            match out.last_mut() {
                Some(w) if a < w.end => w.end = w.end.max(b),
                _ => out.push(Widen {
                    start: a,
                    end: b,
                    owner,
                }),
            }
        }
        out
    }

    /// One pass over `input`. Matches overlapping a `widen` range are replaced together with it
    /// by that range's value. With `inner`, records every match of a nested value as
    /// `(start, end, reach)`.
    #[allow(clippy::too_many_arguments, reason = "one pass, three optional roles")]
    fn redact_pass<'r>(
        &'r self,
        input: &[u8],
        out: &mut Vec<u8>,
        on_hit: &mut dyn FnMut(Hit<'r>),
        ms: Option<&mut MatchScratch>,
        widen: &[Widen],
        inner: Option<&mut Vec<(usize, usize, u32)>>,
        pieces: Option<&mut Vec<Piece>>,
    ) -> Result<Stats, Error> {
        if input.len() > self.max_input {
            return Err(Error::InputTooLarge);
        }
        if !self.engine.lowers() {
            let hay = Hay::raw(input);
            return Ok(self.redact_pass_in(hay, out, on_hit, ms, widen, inner, pieces));
        }
        let run = |buf: &mut Vec<u8>| {
            let low = lower_into(input, buf);
            let hay = Hay { raw: input, low };
            let st = self.redact_pass_in(hay, out, on_hit, ms, widen, inner, pieces);
            // The copy holds the request's bytes: zero it. The buffer keeps its length (all
            // zero between passes), so the next pass writes each byte once.
            buf[..input.len()].fill(0);
            std::hint::black_box(&buf);
            st
        };
        Ok(LOWER.with(|cell| match cell.try_borrow_mut() {
            Ok(mut low) => run(&mut low),
            // Re-entered on the same thread (never expected): use a fresh buffer.
            Err(_) => run(&mut Vec::new()),
        }))
    }

    /// [`Self::redact_pass`] over `hay`, lowercased where the engine reads it so.
    #[allow(clippy::too_many_arguments, reason = "one pass, three optional roles")]
    fn redact_pass_in<'r>(
        &'r self,
        hay: Hay<'_>,
        out: &mut Vec<u8>,
        on_hit: &mut dyn FnMut(Hit<'r>),
        ms: Option<&mut MatchScratch>,
        widen: &[Widen],
        mut inner: Option<&mut Vec<(usize, usize, u32)>>,
        mut pieces: Option<&mut Vec<Piece>>,
    ) -> Stats {
        let input = hay.raw;
        // Appending (a request body redacted piece by piece), the caller sized `out` for the
        // whole body: reserving per piece would grow it again near its end.
        if out.is_empty() {
            out.reserve(input.len() + input.len() / 16 + MAX_PLACEHOLDER_LEN);
        }
        let mut st = Stats::default();
        let mut cur = match ms {
            Some(ms) if self.workers(input.len()) > 1 => {
                self.collect_matches(hay, ms);
                Stream::listed(&ms.list)
            }
            _ => Stream::engine(),
        };
        let mut pos = 0;
        let mut k = 0;
        let mut pending: Option<Match> = None;
        // Own forms that cut a run, innermost last, each with a cursor over the bytes before it.
        let mut cuts: Vec<(Match, Cursor)> = Vec::new();
        loop {
            let next = match pending.take() {
                Some(m) => Some(m),
                None => match cuts.last_mut() {
                    // The bytes the cut run left before the own form are searched again: a
                    // run of another value can lie there whole (`Smithers, ` of
                    // `Smithers Marlowe` before that value, where the cut run was of
                    // `Street, Smithers, Smithers`). Matches end before the own form starts.
                    Some((own, c)) => {
                        let own = *own;
                        c.seek(pos);
                        self.engine
                            .next(&self.set, hay.prefix(own.start), c)
                            .or_else(|| {
                                cuts.pop();
                                Some(own)
                            })
                    }
                    None => cur.next(&*self.engine, &self.set, hay),
                },
            };
            while widen.get(k).is_some_and(|w| w.end <= pos) {
                k += 1;
            }
            if let Some(w) = widen.get(k)
                && next.is_none_or(|m| m.end > w.start)
            {
                // The guard reads a value of several words in any ASCII case, so around a nested
                // value it can find the longer one running into another value's own form (the
                // last word of `MARLOWE MARLOWE marlowe` is the first of
                // `marlowe.marlowe.0000@corp.example`). Replaced whole, it would leave the rest
                // of that form to the guard. The own form wins, as it does over a run: it is
                // replaced whole and the bytes before it are searched again, where the runs of
                // the longer value lie.
                if self.entries[w.owner as usize].yields
                    && let Some(own) = self.own_form_inside(
                        input,
                        hay.prefix(cuts.last().map_or(hay.len(), |(o, _)| o.start)),
                        Match {
                            start: w.start.max(pos),
                            end: w.end,
                            pattern: 0,
                        },
                        Some(w.owner),
                    )
                {
                    k += 1;
                    cur.seek(own.end);
                    let mut c = Cursor::default();
                    c.seek(pos);
                    cuts.push((own, c));
                    continue;
                }
                let (mut start, mut end) = (w.start, w.end);
                match next {
                    Some(m) if m.start < w.end => {
                        start = start.min(m.start);
                        end = end.max(m.end);
                    }
                    Some(m) => pending = Some(m),
                    None => {}
                }
                let start = start.max(pos);
                self.gap_or_piece(input, pos, start, out, &mut st, on_hit, &mut pieces);
                let e = &self.entries[w.owner as usize];
                out.extend_from_slice(&e.placeholder);
                match e.meta.class {
                    ValueClass::Credential => st.credential += 1,
                    ValueClass::Display => st.display += 1,
                }
                on_hit(Hit::Known {
                    meta: &e.meta,
                    variant: Variant::Enclosing,
                    start,
                    end,
                });
                pos = end;
                cur.seek(end);
                k += 1;
                continue;
            }
            let Some(m) = next else { break };
            if let Some((ps, pe)) = self.resolver.covering(input, m.start, m.end)
                && ps >= pos
            {
                // Inside a genuine placeholder from an earlier turn: keep it byte for byte.
                self.gap_or_piece(input, pos, pe, out, &mut st, on_hit, &mut pieces);
                pos = pe;
                cur.seek(pe);
                continue;
            }
            let text = &input[m.start..m.end];
            let info = self.set.resolve(m.pattern, text);
            // Inside the bytes before a cut, an own form found must end before the cut's own form.
            let limit = cuts.last().map_or(hay.len(), |(own, _)| own.start);
            if (info.variant == Variant::Fragment || self.entries[info.owner as usize].yields)
                && let Some(own) = self.own_form_inside(
                    input,
                    hay.prefix(limit),
                    m,
                    // A whole value yields to another value's form, not to another occurrence of
                    // itself (`SUITE suite` of `Suite Suite` inside `SUITE SUITE suite.suite...`).
                    (info.variant != Variant::Fragment).then_some(info.owner),
                )
            {
                // A run of a value of several words that another value's own form starts inside
                // and runs past: the own form is matched in full and the run is cut where it
                // starts. What is left of the run is shorter than any run of the same value
                // compiled from where it starts, but a run of another value can lie there whole,
                // so those bytes are searched again before the own form is replaced.
                cur.seek(own.end);
                let mut c = Cursor::default();
                c.seek(m.start);
                cuts.push((own, c));
                continue;
            }
            // The replaced span takes in whole any escape the match cuts; a match inside the
            // digits of `\u0441` is not text and stays in the gap.
            let Some((start, end)) = crate::variants::align_to_escapes(input, m.start, m.end)
                .filter(|&(start, _)| start >= pos)
            else {
                continue;
            };
            if self.short_any
                && self.entries[info.owner as usize].short
                && !crate::words::whole_word(input, m.start, m.end)
            {
                // A short value inside a longer word, number or identifier (`main` in
                // `domain`): left in the gap.
                continue;
            }
            let m = Match { start, end, ..m };
            self.gap_or_piece(input, pos, m.start, out, &mut st, on_hit, &mut pieces);
            let e = &self.entries[info.owner as usize];
            let out_from = out.len();
            let case = if self.set.exact(&info, text) {
                Case::Stored
            } else {
                self.case_of(info.owner, info.variant, text)
            };
            self.put_placeholder(info.owner, case, out);
            match e.meta.class {
                ValueClass::Credential => st.credential += 1,
                ValueClass::Display => st.display += 1,
            }
            let hit = Hit::Known {
                meta: &e.meta,
                variant: info.variant,
                start: m.start,
                end: m.end,
            };
            match pieces.as_deref_mut() {
                Some(p) => p.push(Piece::Replaced {
                    input: (m.start, m.end),
                    out: (out_from, out.len()),
                    owner: info.owner,
                    variant: info.variant,
                }),
                None => on_hit(hit),
            }
            if let (Some(inner), Some(nested)) = (inner.as_deref_mut(), &self.nested) {
                let o = info.owner as usize;
                let reach = nested.reach[o];
                // A textual match with bytes on both sides that cannot border it inside a longer
                // value's encoding is not inside one.
                let apart = info.variant.is_textual()
                    && nested.sides[o].as_ref().is_some_and(|sides| {
                        let (before, after) = &**sides;
                        m.start
                            .checked_sub(1)
                            .is_some_and(|i| !before.has(input[i]))
                            && input.get(m.end).is_some_and(|&c| !after.has(c))
                    });
                if reach > 0 && !apart {
                    inner.push((m.start, m.end, reach));
                }
            }
            pos = m.end;
        }
        self.gap_or_piece(input, pos, input.len(), out, &mut st, on_hit, &mut pieces);
        st
    }

    /// For `m`, a run of a value of several words ([`Variant::Fragment`]) or a whole value that
    /// yields ([`CompiledEntry::yields`]: `MARLOWE MARLOWE marlowe` of `Marlowe Marlowe Marlowe`,
    /// its last word the first of an email that follows; the words before are a run of it): the
    /// leftmost-longest match of another value's own form (any other variant) that starts inside
    /// `m`, ends past it and is not cut in turn, if there is one. Leftmost-first matching gives
    /// the run the bytes the two share, and the rest of the own form, over half of it when the run
    /// is short, would be the guard's to repair (`hiroshi.whoever.7cdd@...` after a padded column,
    /// where ` hiroshi` is a run of `WHOEVER, HIROSHI`). Runs that start inside `m` are passed
    /// over: one ending past `m` is matched after it as before. `other_than` is `m`'s own value
    /// when `m` is a whole value: another occurrence of it does not win.
    fn own_form_inside(
        &self,
        input: &[u8],
        hay: Hay<'_>,
        m: Match,
        other_than: Option<u32>,
    ) -> Option<Match> {
        self.own_form_inside_at(input, hay, m, other_than, 0)
    }

    /// [`Self::own_form_inside`], `depth` own forms down a chain of them. An own form that would
    /// itself yield to one further on (`STREET street` of `Street Street` before
    /// `street.elm.0000@...`) is not replaced whole, so `m` (`ELM STREET`) does not yield to it.
    /// Past [`MAX_YIELD_DEPTH`] links nothing yields. Nor does `m` yield to an own form that the
    /// main loop would not replace where it stands: a value below the minimum length that is not
    /// a whole word there (`42 42` in `42 42n/a`), or a match inside the digits of a `\u` escape.
    fn own_form_inside_at(
        &self,
        input: &[u8],
        hay: Hay<'_>,
        m: Match,
        other_than: Option<u32>,
        depth: usize,
    ) -> Option<Match> {
        if depth >= MAX_YIELD_DEPTH {
            return None;
        }
        let own = |p: &Match| {
            let i = self.set.resolve(p.pattern, &hay.raw[p.start..p.end]);
            (i.variant != Variant::Fragment && Some(i.owner) != other_than).then_some(i.owner)
        };
        // Every match starting before `m.end` fits in this prefix, so it is found whole.
        let probe = hay.prefix((m.end + self.max_pattern).min(hay.len()));
        let mut from = m.start + 1;
        while from < m.end {
            let mut cur = Cursor::default();
            cur.seek(from);
            let o = self.engine.next(&self.set, probe, &mut cur)?;
            if o.start >= m.end {
                return None;
            }
            if o.end > m.end
                && let Some(owner) = own(&o)
                && !(self.short_any
                    && self.entries[owner as usize].short
                    && !crate::words::whole_word(input, o.start, o.end))
                && crate::variants::align_to_escapes(input, o.start, o.end).is_some()
                && !(self.entries[owner as usize].yields
                    && self
                        .own_form_inside_at(input, hay, o, Some(owner), depth + 1)
                        .is_some())
            {
                return Some(o);
            }
            from = o.start + 1;
        }
        None
    }

    /// [`Self::gap`], or with `pieces` (the first phase of [`Self::redact_segments`]) a copy of
    /// the gap without the detectors, recorded for them to run later.
    #[allow(clippy::too_many_arguments)]
    fn gap_or_piece<'r>(
        &'r self,
        input: &[u8],
        from: usize,
        to: usize,
        out: &mut Vec<u8>,
        st: &mut Stats,
        on_hit: &mut dyn FnMut(Hit<'r>),
        pieces: &mut Option<&mut Vec<Piece>>,
    ) {
        match pieces.as_deref_mut() {
            Some(p) if from < to => {
                p.push(Piece::Gap {
                    input: (from, to),
                    out: out.len(),
                });
                out.extend_from_slice(&input[from..to]);
            }
            Some(_) => {}
            None => self.gap(input, from, to, out, st, on_hit),
        }
    }

    /// Reports every replacement [`Redactor::redact`] would make, in order, as
    /// `(start, end, placeholder)` over `input`, without producing the output for the caller.
    ///
    /// For callers that apply replacements themselves (the HTTPS tool proxy's streaming
    /// redactor). Allocates one scratch buffer per call.
    pub fn find_matches(
        &self,
        input: &[u8],
        f: &mut dyn FnMut(usize, usize, &[u8]),
    ) -> Result<(), Error> {
        let mut spans: Vec<(usize, usize, Option<usize>)> = Vec::new();
        let mut out = Vec::new();
        self.redact_with(input, &mut out, &mut |h| match h {
            Hit::Known {
                meta,
                variant,
                start,
                end,
            } => {
                // Another case of the value has a longer placeholder: parsed from the output.
                let len = self
                    .entries
                    .binary_search_by_key(&meta.id, |e| e.meta.id)
                    .ok()
                    .filter(|&i| {
                        variant == Variant::Enclosing
                            || self.case_of(i as u32, variant, &input[start..end]) == Case::Stored
                    })
                    .map(|i| self.entries[i].placeholder.len());
                spans.push((start, end, len));
            }
            Hit::Detected { start, end, .. } => spans.push((start, end, None)),
        })?;
        // The output is the input with each span replaced by one placeholder: walk both.
        let (mut in_pos, mut out_pos) = (0, 0);
        for (start, end, known) in spans {
            out_pos += start - in_pos;
            let len = match known {
                Some(len) => len,
                None => match crate::placeholder::parse(&out[out_pos..]) {
                    crate::placeholder::Parse::Complete(p) => p.len,
                    _ => unreachable!("redactor output holds a placeholder at every replacement"),
                },
            };
            f(start, end, &out[out_pos..out_pos + len]);
            out_pos += len;
            in_pos = end;
        }
        zeroize::Zeroize::zeroize(&mut out);
        Ok(())
    }

    /// Whether the entry with `id` holds a short value (below `redaction.min_length`), matched
    /// only as a whole word. Callers that look for values where words do not apply (inside
    /// binary data, in model output sent back) leave short values out.
    pub fn is_short(&self, id: EntryId) -> bool {
        self.entries
            .binary_search_by_key(&id, |e| e.meta.id)
            .is_ok_and(|i| self.entries[i].short)
    }

    /// Longest input span one replacement can cover: the longest compiled pattern, or the
    /// longest a fallback detector matches, or the longest whole-word form and the byte after
    /// it. A streaming caller holds back this many bytes minus one, and searches what it holds
    /// after the bytes before it, which decide whether a short value stands as a word.
    pub fn max_match_len(&self) -> usize {
        let pats = (0..self.set.len() as u32)
            .map(|i| self.set.get(i).len())
            .max()
            .unwrap_or(0);
        // A whole word is decided by the byte after it too: hold that back with it.
        let words = self.words.as_ref().map_or(0, |w| w.max_len() + 1);
        pats.max(words)
            .max(self.short_hold)
            .max(self.detectors.max_match_len())
    }

    /// The case of entry `owner`'s value that `text`, a match of form `variant`, holds:
    /// [`Case::Stored`] for the stored bytes and for forms whose letters are not the value's.
    fn case_of(&self, owner: u32, variant: Variant, text: &[u8]) -> Case {
        let value = self.resolver.entries()[owner as usize].value.expose();
        match variant {
            Variant::Raw => Case::of(value, text),
            _ => decode(variant, text).map_or(Case::Stored, |v| Case::of(value, &v)),
        }
    }

    /// Appends entry `owner`'s placeholder for its value in `case`.
    fn put_placeholder(&self, owner: u32, case: Case, out: &mut Vec<u8>) {
        let e = &self.entries[owner as usize];
        if case == Case::Stored {
            out.extend_from_slice(&e.placeholder);
        } else {
            write_cased(out, e.bracket.as_deref().unwrap_or(&e.placeholder), case);
        }
    }

    /// Copies `input[from..to]` with whole-word values replaced, running the fallback detectors
    /// over the rest.
    fn gap<'r>(
        &'r self,
        input: &[u8],
        from: usize,
        to: usize,
        out: &mut Vec<u8>,
        st: &mut Stats,
        on_hit: &mut dyn FnMut(Hit<'r>),
    ) {
        let Some(words) = &self.words else {
            return self.gap_rest(input, from, to, out, st, on_hit);
        };
        let mut at = from;
        let mut search = from;
        while search < to
            && let Some(m) = words.find(input, search, to)
        {
            if let Some((_, pe)) = self.resolver.covering(input, m.start, m.end) {
                // Inside a genuine placeholder: kept byte for byte.
                search = pe.min(to).max(m.start + 1);
                continue;
            }
            let Some((start, end)) = crate::variants::align_to_escapes(input, m.start, m.end)
                .filter(|&(start, end)| start >= at && end <= to)
            else {
                // Inside the digits of `\u0441`, or an escape reaching past this gap.
                search = m.start + 1;
                continue;
            };
            let case = self.case_of(m.owner, m.variant, &input[m.start..m.end]);
            let m = WordMatch { start, end, ..m };
            self.gap_rest(input, at, m.start, out, st, on_hit);
            let e = &self.entries[m.owner as usize];
            self.put_placeholder(m.owner, case, out);
            match e.meta.class {
                ValueClass::Credential => st.credential += 1,
                ValueClass::Display => st.display += 1,
            }
            on_hit(Hit::Known {
                meta: &e.meta,
                variant: m.variant,
                start: m.start,
                end: m.end,
            });
            at = m.end;
            search = m.end;
        }
        self.gap_rest(input, at, to, out, st, on_hit);
    }

    /// Copies `input[from..to]`, running the fallback detectors over it.
    fn gap_rest<'r>(
        &'r self,
        input: &[u8],
        from: usize,
        to: usize,
        out: &mut Vec<u8>,
        st: &mut Stats,
        on_hit: &mut dyn FnMut(Hit<'r>),
    ) {
        if from >= to {
            return;
        }
        let gap = &input[from..to];
        if self.detectors.is_empty() {
            out.extend_from_slice(gap);
            return;
        }
        if self.resolver.has_shaped() {
            // A format-preserving placeholder looks like the token it stands for, so a detector
            // would take it for one: it is copied as it is and only the text around it is scanned.
            let spans = self.resolver.shaped_spans(gap);
            if !spans.is_empty() {
                let mut at = from;
                for (s, e) in spans {
                    self.detect(input, at, from + s, out, st, on_hit);
                    out.extend_from_slice(&input[from + s..from + e]);
                    at = from + e;
                }
                self.detect(input, at, to, out, st, on_hit);
                return;
            }
        }
        self.detect(input, from, to, out, st, on_hit);
    }

    /// Copies `input[from..to]` with fallback detector matches replaced.
    fn detect<'r>(
        &'r self,
        input: &[u8],
        from: usize,
        to: usize,
        out: &mut Vec<u8>,
        st: &mut Stats,
        on_hit: &mut dyn FnMut(Hit<'r>),
    ) {
        if from >= to {
            return;
        }
        let gap = &input[from..to];
        let mut pos = 0;
        let key = self.keyring.current();
        self.detectors.scan(gap, |d| {
            out.extend_from_slice(&gap[pos..d.start]);
            let fallback;
            let slug = if let Some((_, s)) = self.det_slugs.iter().find(|(r, _)| **r == *d.rule) {
                s
            } else {
                fallback = detector_slug(d.rule);
                &fallback
            };
            write_placeholder(out, key, slug, &gap[d.start..d.end]);
            st.detected += 1;
            on_hit(Hit::Detected {
                rule: d.rule,
                start: from + d.start,
                end: from + d.end,
            });
            pos = d.end;
        });
        out.extend_from_slice(&gap[pos..]);
    }

    /// Engine in use.
    pub fn engine(&self) -> EngineKind {
        self.kind
    }

    fn workers(&self, n: usize) -> usize {
        if self.threads <= 1 || n < self.parallel_min {
            1
        } else {
            let chunk = (self.parallel_min / self.threads).max(1);
            self.threads.min(n / chunk).max(1)
        }
    }

    /// All matches a single cursor run over `input` yields (no seeks), found region by region on
    /// scoped threads and stitched into `ms.list`.
    ///
    /// Region `r` starts its own cursor at `q_r` and keeps the matches that start before
    /// `q_{r+1}`, searching only up to `q_{r+1} + max_pattern`: every such match fits there,
    /// so leftmost-longest among them is decided as on the whole input. Stitching keeps the
    /// invariant that the list holds exactly the true matches starting before `q_r`. If the last
    /// of them ends at or before `q_r`, the true next match is the first one at or after `q_r`,
    /// so region `r`'s list continues it as is. If it ends inside region `r`, a cursor from that
    /// end runs until it yields a match region `r` also found; from there the two agree.
    fn collect_matches(&self, input: Hay<'_>, ms: &mut MatchScratch) {
        let n = input.len();
        let k = self.workers(n);
        let cut = |r: usize| r * n / k;
        let hay_end = |r: usize| (cut(r + 1) + self.max_pattern).min(n);
        if ms.parts.len() < k {
            ms.parts.resize_with(k, Vec::new);
        }
        let region = |r: usize, list: &mut Vec<Match>| {
            list.clear();
            let hay = input.prefix(hay_end(r));
            let mut cur = Cursor::default();
            cur.seek(cut(r));
            while let Some(m) = self.engine.next(&self.set, hay, &mut cur) {
                if m.start >= cut(r + 1) {
                    break;
                }
                list.push(m);
            }
        };
        std::thread::scope(|sc| {
            let (first, rest) = ms.parts.split_at_mut(1);
            for (i, list) in rest[..k - 1].iter_mut().enumerate() {
                sc.spawn(move || region(i + 1, list));
            }
            region(0, &mut first[0]);
        });

        ms.list.clear();
        for r in 0..k {
            let part = &ms.parts[r];
            let pos = ms.list.last().map_or(0, |m| m.end);
            if pos <= cut(r) {
                ms.list.extend_from_slice(part);
                continue;
            }
            let hay = input.prefix(hay_end(r));
            let mut cur = Cursor::default();
            cur.seek(pos);
            while let Some(m) = self.engine.next(&self.set, hay, &mut cur) {
                if m.start >= cut(r + 1) {
                    break;
                }
                ms.list.push(m);
                let at = part.partition_point(|x| x.start < m.start);
                if part.get(at) == Some(&m) {
                    ms.list.extend_from_slice(&part[at + 1..]);
                    break;
                }
            }
        }
    }
}

/// Most threads one body uses.
const MAX_THREADS: usize = 8;

/// Buffers for matching in parallel. Part of [`Workspace`].
#[derive(Default)]
struct MatchScratch {
    parts: Vec<Vec<Match>>,
    list: Vec<Match>,
}

/// The match sequence [`Redactor::redact_pass`] consumes: an engine cursor, or a precomputed
/// list of what a cursor without seeks yields. After a seek past a listed match's start, the
/// list is still right from its first match at or after the new position, unless the match
/// before that one ends beyond the position; then the engine runs from the position until it
/// yields a listed match again.
struct Stream<'a> {
    list: &'a [Match],
    /// Next list index.
    i: usize,
    /// Search position: the end of the last match, or a seek target.
    pos: usize,
    /// `Some` while the engine runs, with its cursor.
    engine: Option<Cursor>,
}

impl<'a> Stream<'a> {
    /// The engine throughout.
    fn engine() -> Self {
        Self {
            list: &[],
            i: 0,
            pos: 0,
            engine: Some(Cursor::default()),
        }
    }

    /// From a precomputed list.
    fn listed(list: &'a [Match]) -> Self {
        Self {
            list,
            i: 0,
            pos: 0,
            engine: None,
        }
    }

    fn seek(&mut self, pos: usize) {
        self.pos = self.pos.max(pos);
    }

    fn next(&mut self, engine: &dyn Engine, set: &PatternSet, hay: Hay<'_>) -> Option<Match> {
        if self.engine.is_none() {
            let mut last_end = None;
            while let Some(m) = self.list.get(self.i)
                && m.start < self.pos
            {
                last_end = Some(m.end);
                self.i += 1;
            }
            if last_end.is_none_or(|e| e <= self.pos) {
                let m = *self.list.get(self.i)?;
                self.i += 1;
                self.pos = m.end;
                return Some(m);
            }
            self.engine = Some(Cursor::default());
        }
        let cur = self.engine.as_mut()?;
        cur.seek(self.pos);
        let m = engine.next(set, hay, cur)?;
        self.pos = m.end;
        if !self.list.is_empty() {
            let at = self.i + self.list[self.i..].partition_point(|x| x.start < m.start);
            if self.list.get(at) == Some(&m) {
                self.i = at + 1;
                self.engine = None;
            } else {
                self.i = at;
            }
        }
        Some(m)
    }
}

fn detector_slug(rule: &str) -> RefSlug {
    RefSlug::from_alias(&format!("det-{rule}"))
}

/// One immutable, consistent redaction state: redactor, guard and resolver built from the same
/// values and keyring. Share it as `Arc<Snapshot>`; it is `Send + Sync` and every method takes
/// `&self`. A request should load one snapshot and use it from start to end.
pub struct Snapshot {
    redactor: Redactor,
    guard: Arc<Guard>,
    resolver: Arc<Resolver>,
    report: BuildReport,
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snapshot")
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

/// Reusable per-request buffers for [`Snapshot::protect`]. Not shared between threads; keep one
/// per worker and reuse it so the hot path does not allocate.
#[derive(Default)]
pub struct Workspace {
    out: Vec<u8>,
    guard: GuardScratch,
    matches: MatchScratch,
}

impl std::fmt::Debug for Workspace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Workspace(<redacted>)")
    }
}

impl Workspace {
    /// Empty workspace.
    pub fn new() -> Self {
        Self::default()
    }

    /// Wipes buffers that held request bytes, keeping their capacity.
    pub fn wipe(&mut self) {
        use zeroize::Zeroize;
        self.out.zeroize();
        self.guard.wipe();
    }
}

/// What the guard did in [`Snapshot::protect`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardOutcome {
    /// Nothing found.
    Clean,
    /// The guard repaired the redactor's output; audit each finding.
    Repaired,
}

/// The bytes to send, with what happened to them.
#[derive(Debug)]
pub struct Protected<'w> {
    /// Exactly the bytes to forward.
    pub bytes: &'w [u8],
    /// Redactor counts.
    pub stats: Stats,
    /// Guard outcome.
    pub guard: GuardOutcome,
    /// Guard findings (empty when clean). Every one is a guard intervention for the audit log.
    pub findings: &'w [GuardFinding],
}

impl Snapshot {
    /// Builds a snapshot. Expensive (milliseconds to about a second for 10,000 values); run it
    /// off the request path and publish it with [`SnapshotHandle::store`].
    ///
    /// Entries are ordered by id. When several entries hold the same value the lowest id wins, so
    /// the output does not depend on the order entries are given in.
    pub fn build(
        entries: Vec<Entry>,
        keyring: Arc<Keyring>,
        config: &Config,
    ) -> Result<Self, BuildError> {
        if config.short_floor < 4 {
            return Err(BuildError::InvalidConfig("short_floor below 4"));
        }
        if config.max_input > u32::MAX as usize {
            return Err(BuildError::InvalidConfig("max_input above 4 GiB"));
        }
        if config.min_len < config.short_floor {
            return Err(BuildError::InvalidConfig("min_len below short_floor"));
        }
        if !(2..=MAX_JSON_DEPTH).contains(&config.json_depth) {
            return Err(BuildError::InvalidConfig("json_depth outside 2 to 4"));
        }
        let mut entries = entries;
        entries.sort_by_key(|e| e.meta.id);

        let mut seen: HashSet<&[u8]> = HashSet::with_capacity(entries.len());
        let mut keep = vec![false; entries.len()];
        let mut rejected = Vec::new();
        let mut duplicates = 0;
        for (i, e) in entries.iter().enumerate() {
            if e.value.is_empty() {
                rejected.push(e.meta.id);
            } else if !seen.insert(e.value.expose()) {
                duplicates += 1;
            } else {
                keep[i] = true;
            }
        }
        drop(seen);
        let kept: Vec<Entry> = entries
            .into_iter()
            .zip(keep)
            .filter_map(|(e, k)| k.then_some(e))
            .collect();

        let key = keyring.current();
        let mut compiled = Vec::with_capacity(kept.len());
        let mut set = PatternSetBuilder::new();
        let mut word_forms = Vec::new();
        let mut short = 0;
        let mut word_count = 0;
        let mut shaped_items: Vec<(Vec<u8>, u32)> = Vec::new();
        let mut shape_fallback = Vec::new();
        let mut short_hold = 0;
        for (i, e) in kept.iter().enumerate() {
            let mut ph = Vec::with_capacity(MAX_PLACEHOLDER_LEN);
            let shaped = (e.shape && e.meta.class == ValueClass::Credential)
                .then(|| {
                    let mut all = Vec::new();
                    for k in keyring.keys() {
                        all.push(shaped_placeholder_for(k, &e.meta.slug, e.value.expose())?);
                    }
                    Some(all)
                })
                .flatten();
            if e.shape && shaped.is_none() {
                shape_fallback.push(e.meta.id);
            }
            let mut bracket = None;
            match shaped {
                Some(all) => {
                    ph.extend_from_slice(all[0].as_bytes());
                    for p in all {
                        shaped_items.push((p.into_bytes(), i as u32));
                    }
                    let mut b = Vec::with_capacity(MAX_PLACEHOLDER_LEN);
                    write_placeholder(&mut b, key, &e.meta.slug, e.value.expose());
                    bracket = Some(b.into());
                }
                None => write_placeholder(&mut ph, key, &e.meta.slug, e.value.expose()),
            }
            let word = e.value.len() < config.short_floor;
            compiled.push(CompiledEntry {
                meta: e.meta.clone(),
                placeholder: ph.into(),
                bracket,
                word,
                short: e.value.len() < config.min_len,
                yields: e.value.len() < config.min_len
                    || has_runs(e.value.expose(), config.min_len),
            });
            let is_short = e.value.len() < config.min_len;
            short += usize::from(is_short);
            word_count += usize::from(is_short);
            for (variant, bytes) in variants(e.value.expose(), is_short, config.json_depth) {
                let bytes = Zeroizing::new(bytes);
                if word {
                    // Hex and base64 of one to three bytes are two to six characters of the
                    // same alphabets as ordinary words: not matched.
                    if variant.is_textual() || variant.is_url() {
                        word_forms.push((bytes, i as u32, variant));
                    }
                    continue;
                }
                // A short value counts only as a whole word in its textual forms: its hex and
                // base64 forms are a few characters of the alphabets of ordinary words.
                if is_short && !(variant.is_textual() || variant.is_url()) {
                    continue;
                }
                if is_short {
                    short_hold = short_hold.max(bytes.len() + 1);
                }
                let base64 = matches!(
                    variant,
                    Variant::Base64 { .. } | Variant::Base64Whole { .. }
                );
                // Any ASCII case of the value is the value (`POSTGRES` in `POSTGRES_PASSWORD`
                // for `postgres`). Base64 is not text: another case is other bytes.
                set.push(&bytes, i as u32, variant, !base64);
            }
        }
        // Runs of values of several words, after every value so that a value's own bytes win
        // where a run of another value has them too. The guard finds such a run as a fragment
        // (`Marlowe ` of `Marlowe Quinn` before any other word); text repeats a name's words,
        // so these are the redactor's to replace, not left to the guard's repair limit.
        let frag_min_len = config.min_len.max(8);
        for (i, e) in kept.iter().enumerate() {
            let v = e.value.expose();
            if !has_runs(v, config.min_len) {
                continue;
            }
            let min = fragment_min(v.len(), frag_min_len);
            for form in fragment_forms(v, min) {
                set.push(&form, i as u32, Variant::Fragment, true);
            }
        }
        let set = set.build();
        let words = Words::build(word_forms);

        let kind = match config.engine {
            EngineChoice::Fixed(k) => k,
            EngineChoice::Auto if set.len() > config.engine_threshold => EngineKind::HashWindow,
            EngineChoice::Auto => EngineKind::AhoCorasick,
        };
        let engine = build_engine(&set, kind)?;
        let detectors = Detectors::build(&config.detectors)?;

        let mut map = HashMap::with_capacity(kept.len() * 2);
        for (i, e) in kept.iter().enumerate() {
            for k in keyring.keys() {
                map.insert((k.version(), k.tag(e.value.expose())), i as u32);
            }
        }
        let res_entries: Arc<[ResolverEntry]> = kept
            .into_iter()
            .map(|e| ResolverEntry {
                meta: e.meta,
                value: e.value,
            })
            .collect();
        // A shaped placeholder that equals another entry's value or another shaped placeholder
        // would be ambiguous: refuse the build rather than guess.
        {
            // Two keys with the same bytes give one entry the same shaped placeholder twice;
            // that is harmless. The same placeholder for two entries is not.
            shaped_items.sort();
            shaped_items.dedup();
            let mut seen: HashSet<&[u8]> = HashSet::new();
            for (p, _) in &shaped_items {
                if !seen.insert(p) || res_entries.iter().any(|e| e.value.expose() == p.as_slice()) {
                    return Err(BuildError::InvalidConfig(
                        "a format-preserving placeholder collides with a value or another placeholder",
                    ));
                }
            }
        }
        let resolver = Arc::new(Resolver::new(map, res_entries, Shaped::new(shaped_items)?));

        // Values below the floor are the redactor's alone; the guard matches the other short
        // values as whole words, as the redactor does.
        let guard_inputs: Vec<GuardInput<'_>> = resolver
            .entries()
            .iter()
            .zip(&compiled)
            .filter(|(e, _)| e.value.len() >= config.short_floor)
            .map(|(e, c)| GuardInput {
                value: e.value.expose(),
                entry: e.meta.id,
                placeholder: &c.placeholder,
            })
            .collect();
        let guard = Arc::new(Guard::build(
            &guard_inputs,
            config.min_len,
            (config.guard_max_repairs, config.guard_on_limit),
            config.json_depth,
            (config.parallel_threads, config.parallel_min_bytes),
            config.guard_cache_entries,
            resolver.clone(),
            &config.transforms,
        ));
        drop(guard_inputs);
        // A whole-word value never lies inside a longer one's match: the longer value's own
        // forms win where they overlap, and in the gaps the word needs boundaries around it.
        let enclosing = enclosures(
            &resolver
                .entries()
                .iter()
                .zip(&compiled)
                .map(|(e, c)| if c.word { &[][..] } else { e.value.expose() })
                .collect::<Vec<_>>(),
        );
        let nested = enclosing.iter().any(|e| e.len > 0).then(|| Nested {
            reach: enclosing
                .iter()
                .map(|e| {
                    if e.len == 0 {
                        0
                    } else {
                        u32::try_from(e.len * ENCODED_SPREAD + ENCODED_SLACK).unwrap_or(u32::MAX)
                    }
                })
                .collect(),
            sides: enclosing
                .iter()
                .map(|e| (e.len > 0).then(|| Box::new((e.before, e.after))))
                .collect(),
            guard: guard.clone(),
        });

        let report = BuildReport {
            values: compiled.len(),
            duplicates,
            short,
            words: word_count,
            rejected,
            patterns: set.len(),
            engine: kind,
            shape_fallback,
        };
        // See `redact_cache` for why each of these keeps the cache off.
        let cache = (config.redact_cache_entries > 0
            && nested.is_none()
            && !resolver.has_shaped()
            && detectors.segmentable()
            && !(0..set.len() as u32).any(|i| memchr::memmem::find(set.get(i), b",{").is_some())
            && !words.as_ref().is_some_and(|w| w.any_contains(b",{")))
        .then(|| ProbeCache::new(config.redact_cache_entries));
        let det_slugs = crate::detect::builtin_rule_names()
            .into_iter()
            .chain(std::iter::once(crate::detect::ENTROPY_RULE))
            .chain(config.detectors.imported.iter().flat_map(|i| i.ids()))
            .map(|r| (Box::from(r), detector_slug(r)))
            .collect();
        let redactor = Redactor {
            short_any: compiled.iter().any(|c| c.short && !c.word),
            short_hold,
            entries: compiled,
            engine,
            words,
            kind,
            detectors,
            keyring,
            det_slugs,
            resolver: resolver.clone(),
            max_input: config.max_input,
            max_pattern: (0..set.len() as u32)
                .map(|i| set.get(i).len())
                .max()
                .unwrap_or(0),
            threads: config.parallel_threads.clamp(1, MAX_THREADS),
            parallel_min: config.parallel_min_bytes,
            set,
            nested,
            det_cache: cache
                .as_ref()
                .map(|_| SegmentCache::new(config.redact_cache_entries)),
            cache,
            cache_entries: config.redact_cache_entries,
        };
        Ok(Self {
            redactor,
            guard,
            resolver,
            report,
        })
    }

    /// The redactor.
    pub fn redactor(&self) -> &Redactor {
        &self.redactor
    }

    /// The guard.
    pub fn guard(&self) -> &Guard {
        &self.guard
    }

    /// The resolver for placeholders in responses.
    pub fn resolver(&self) -> &Resolver {
        &self.resolver
    }

    /// Build counts (for `scrim status`).
    pub fn report(&self) -> &BuildReport {
        &self.report
    }

    /// Redacts `input` and runs the guard over the result: the full outbound check.
    ///
    /// `Ok` carries exactly the bytes to forward. `Err` means refuse the request; nothing may be
    /// forwarded, and there is no unredacted fallback.
    pub fn protect<'w>(&self, input: &[u8], ws: &'w mut Workspace) -> Result<Protected<'w>, Error> {
        let stats = self
            .redactor
            .redact_par(input, &mut ws.out, &mut ws.matches)?;
        match self.guard.check(&ws.out, &mut ws.guard) {
            Verdict::Clean => Ok(Protected {
                bytes: &ws.out,
                stats,
                guard: GuardOutcome::Clean,
                findings: &[],
            }),
            Verdict::Repaired { bytes, findings } => Ok(Protected {
                bytes,
                stats,
                guard: GuardOutcome::Repaired,
                findings,
            }),
            Verdict::Withhold(r) => Err(Error::Withheld(r)),
        }
    }
}

/// Holds the current snapshot and swaps it atomically.
///
/// Readers call [`SnapshotHandle::load`] once per request and keep the returned `Arc` until the
/// request is done, so a request sees one consistent snapshot even if a rebuild is published
/// meanwhile. Loading is lock-free and never waits for a rebuild; [`SnapshotHandle::store`] is a
/// single atomic swap, and the old snapshot is freed when its last request drops it.
#[derive(Debug, Default)]
pub struct SnapshotHandle {
    cur: ArcSwapOption<Snapshot>,
}

impl SnapshotHandle {
    /// A handle with no snapshot: [`SnapshotHandle::load`] returns [`Error::NotReady`] until the
    /// first [`SnapshotHandle::store`].
    pub fn new() -> Self {
        Self::default()
    }

    /// The current snapshot, or [`Error::NotReady`] if none has been stored.
    pub fn load(&self) -> Result<Arc<Snapshot>, Error> {
        self.cur.load_full().ok_or(Error::NotReady)
    }

    /// Publishes `snap` for all later loads.
    pub fn store(&self, snap: Arc<Snapshot>) {
        self.cur.store(Some(snap));
    }

    /// Whether a snapshot has been stored.
    pub fn is_ready(&self) -> bool {
        self.cur.load().is_some()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::pedantic)]
mod tests {
    use super::*;
    use crate::placeholder::PlaceholderKey;
    use crate::secret::SecretValue;
    use proptest::prelude::*;

    fn snap(values: &[Vec<u8>], kind: EngineKind, threads: usize, min: usize) -> Snapshot {
        let kr = Arc::new(Keyring::new(PlaceholderKey::new(1, &[3; 32]).unwrap()));
        let entries = values
            .iter()
            .enumerate()
            .map(|(i, v)| {
                Entry::new(
                    i as u64 + 1,
                    RefSlug::new(&format!("v{i}")).unwrap(),
                    ValueClass::Display,
                    SecretValue::from_slice(v),
                )
            })
            .collect();
        let cfg = Config {
            min_len: 4,
            engine: EngineChoice::Fixed(kind),
            parallel_threads: threads,
            parallel_min_bytes: min,
            detectors: DetectorConfig {
                rules_enabled: false,
                ..Default::default()
            },
            ..Config::default()
        };
        Snapshot::build(entries, kr, &cfg).unwrap()
    }

    /// What one cursor yields over `hay`, seeking to `seeks[k]` after the `k`-th match when
    /// given.
    fn chain(r: &Redactor, hay: Hay<'_>, seeks: &[usize]) -> Vec<Match> {
        let mut cur = Cursor::default();
        let mut v = Vec::new();
        while let Some(m) = r.engine.next(&r.set, hay, &mut cur) {
            if let Some(&s) = seeks.get(v.len()) {
                cur.seek(s);
            }
            v.push(m);
        }
        v
    }

    fn values() -> impl Strategy<Value = Vec<Vec<u8>>> {
        prop::collection::vec(
            prop::collection::vec(prop::sample::select(b"abA".to_vec()), 4..14),
            1..8,
        )
    }

    fn hay() -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(prop::sample::select(b"aabAB".to_vec()), 0..400)
    }

    /// The input and its lowercased copy.
    fn lowered(hay: &[u8]) -> Vec<u8> {
        let mut low = Vec::new();
        lower_into(hay, &mut low);
        low.truncate(hay.len());
        low
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

        /// Stitched region lists are exactly the single-cursor match list, with matches
        /// overlapping region ends nearly everywhere (values over a two-letter alphabet).
        #[test]
        fn collected_matches_equal_one_cursor(vals in values(), hay in hay(), threads in 2usize..9) {
            for kind in [EngineKind::AhoCorasick, EngineKind::HashWindow] {
                let s = snap(&vals, kind, threads, 8);
                let r = s.redactor();
                let low = lowered(&hay);
                let h = Hay { raw: &hay, low: &low };
                let mut ms = MatchScratch::default();
                r.collect_matches(h, &mut ms);
                prop_assert_eq!(&ms.list, &chain(r, h, &[]));
            }
        }

        /// A stream over the stitched list with seeks yields what a cursor with the same seeks
        /// yields.
        #[test]
        fn stream_with_seeks_equals_cursor(
            vals in values(),
            hay in hay(),
            jumps in prop::collection::vec(0usize..12, 0..40),
        ) {
            for kind in [EngineKind::AhoCorasick, EngineKind::HashWindow] {
                let s = snap(&vals, kind, 4, 8);
                let r = s.redactor();
                let low = lowered(&hay);
                let h = Hay { raw: &hay, low: &low };
                let mut ms = MatchScratch::default();
                r.collect_matches(h, &mut ms);
                // Seek targets relative to each match's end, as the redactor's skip of a
                // genuine placeholder does.
                let mut want = Vec::new();
                let mut cur = Cursor::default();
                let mut stream = Stream::listed(&ms.list);
                let mut got = Vec::new();
                let mut k = 0;
                while let Some(m) = r.engine.next(&r.set, h, &mut cur) {
                    want.push(m);
                    let g = stream.next(&*r.engine, &r.set, h);
                    got.push(g);
                    let j = jumps.get(k).copied().unwrap_or(0);
                    k += 1;
                    cur.seek(m.end + j);
                    stream.seek(m.end + j);
                }
                prop_assert_eq!(stream.next(&*r.engine, &r.set, h), None);
                let want: Vec<Option<Match>> = want.into_iter().map(Some).collect();
                prop_assert_eq!(got, want);
            }
        }
    }

    #[test]
    fn enclosures_find_values_inside_other_values() {
        let vals: [&[u8]; 9] = [
            b"test",
            b"xx-TEST-yy-zz",
            b"xx-test",
            b"unrelated-value",
            b"Test",
            b"lue",
            b"2d74",
            b"spaced test value",
            b"<-74657374->",
        ];
        let got: Vec<usize> = enclosures(&vals).iter().map(|e| e.len).collect();
        // `test` and `Test` are in `xx-TEST-yy-zz` (13 bytes), `xx-test` (7), `spaced test
        // value` (17) and, in hex form, in `<-74657374->` (12); `xx-test` is a prefix of
        // `xx-TEST-yy-zz`; `2d74` is the hex form of `-t` in `xx-test` (`xx-TEST` has `-T`,
        // 2d54); `lue` is below four bytes and never indexed.
        assert_eq!(got, vec![17, 0, 13, 0, 17, 0, 7, 0, 0]);
        let e = enclosures(&vals);
        // Hex containment and prefixes allow anything next to the match.
        assert!(e[0].before == ByteSet::ALL);
        assert!(e[2].before == ByteSet::ALL);
        assert!(e[6].after == ByteSet::ALL);

        // Strictly inside, raw only: the neighbours (and their case, rot13 and rot47 forms) and
        // the structural bytes.
        let vals: [&[u8]; 2] = [b"test", b"sk-test-value"];
        let e = enclosures(&vals)[0];
        assert_eq!(e.len, 13);
        // The neighbour `-` and its rot47 form `\`, line breaks.
        for c in *b"-\\\n" {
            assert!(e.before.has(c) && e.after.has(c), "{}", c as char);
        }
        // The end of an escape, the end of a JSON line break.
        for c in *b"f7;n" {
            assert!(e.before.has(c) && !e.after.has(c), "{}", c as char);
        }
        // The start of an escape, the end of a `hexdump -C` text column.
        for c in *b"%&|" {
            assert!(!e.before.has(c) && e.after.has(c), "{}", c as char);
        }
        for c in *b" \"._(,xX!+" {
            assert!(!e.before.has(c) && !e.after.has(c), "{}", c as char);
        }
        // An unprintable or space neighbour shows as `.` in a dump, as `+` in a form.
        let vals: [&[u8]; 2] = [b"test", b"sk\x01test value"];
        let e = enclosures(&vals)[0];
        for c in *b".+ " {
            assert!(e.before.has(c) && e.after.has(c), "{}", c as char);
        }
    }

    #[test]
    fn bench_sets_have_no_nested_values() {
        // The reference sets take the plain path, so the benchmarks measure it unchanged.
        let kr = Arc::new(Keyring::new(PlaceholderKey::new(1, &[3; 32]).unwrap()));
        for n in [10usize, 1_000, 10_000] {
            let entries = crate::guard_tests::fixtures::gen_secrets(20_261_120 + n as u64, n)
                .into_iter()
                .enumerate()
                .map(|(i, v)| {
                    Entry::new(
                        i as u64 + 1,
                        RefSlug::new(&format!("s{i}")).unwrap(),
                        ValueClass::Credential,
                        SecretValue::from_slice(v.as_bytes()),
                    )
                })
                .collect();
            let s = Snapshot::build(entries, kr.clone(), &Config::default()).unwrap();
            assert!(s.redactor().nested.is_none(), "set of {n}");
        }
    }

    #[test]
    fn nested_values_take_the_widening_path() {
        let s = snap(
            &[b"test".to_vec(), b"sk-test-0123456789abcdef".to_vec()],
            EngineKind::AhoCorasick,
            1,
            8,
        );
        let n = s.redactor().nested.as_ref().unwrap();
        assert_eq!(n.reach[0] as usize, 24 * ENCODED_SPREAD + ENCODED_SLACK);
        assert_eq!(n.reach[1], 0);
    }
}
