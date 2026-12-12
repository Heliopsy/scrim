// SPDX-License-Identifier: AGPL-3.0-only

//! The codec plan cache (performance spec, "Codec plan cache").
//!
//! An agent's next turn resends the conversation: every message of the previous request comes
//! back byte for byte, and planning (a strict parse of the whole body) would read them all again.
//! The plan of a message depends on its bytes alone: whether it is valid JSON, and which spans
//! of it stay verbatim (signed thinking, redacted thinking). So once a message has been planned,
//! the cache keeps the BLAKE3 hash of its bytes, its length and its verbatim spans as offsets
//! into it; a later body that holds the same bytes at the start of an element of the same array
//! has that element stepped over unparsed ([`crate::json::Skip`]) and its spans added from the
//! cache. Only hashes, lengths and offsets are kept, never bytes or values.
//!
//! Which arrays: the root members a codec names, whose elements its plan reads one by one
//! (`messages`, `system`) or not at all (`tools`). Elements shorter than [`MIN_ELEMENT`] and
//! elements with binary parts or referenced attachments are always planned. A body planned with the cache gets exactly
//! the plan it gets without it: a skipped element is bytes that parsed as one object before, at
//! the same depth (an element of a root member array), and its spans are what planning it then
//! found. Errors elsewhere in the body are found as before; tests in `plan_cache_tests` check
//! plans with and without the cache against each other.
//!
//! The cache belongs to the engine's redactor ([`crate::engine::Redactor::plan_cache`]), so a
//! new snapshot starts with an empty one. Its tables are flat (inline candidate lists per probe,
//! one arena for the spans) and the per-body buffers are reused per thread, so remembering a body
//! allocates nothing per element; the tables start with room for a few megabytes of conversation.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Mutex;

use super::{Plan, PlanError};
use crate::json::Value;

/// Runs of elements shorter than this are not remembered.
pub(crate) const MIN_ELEMENT: usize = 1024;

/// Bytes at the start of an element that pick the candidates; the rest is checked by hash.
const PROBE: usize = 256;

/// Elements with more verbatim spans than this are not remembered.
const MAX_SPANS: usize = 64;

/// Set on the start offset of a span that is also a thinking span ([`Plan::thinking`]).
const THINKING: u32 = 1 << 31;

/// Runs the tables have room for from the start: about 8 MiB of conversation.
const INITIAL: usize = 256;

/// Candidates kept per probe; the least recently used go first.
const MAX_PER_PROBE: usize = 8;

/// One remembered element: its spans are `spans.1` pairs at `spans.0` in [`Map::arena`].
#[derive(Clone, Copy)]
struct Known {
    probe: u64,
    len: u32,
    key: [u8; 32],
    spans: (u32, u32),
    stamp: u64,
}

/// Up to [`MAX_PER_PROBE`] indices into [`Map::slab`], held inline so a probe allocates nothing.
#[derive(Clone, Copy, Default)]
struct Slots {
    n: u8,
    idx: [u32; MAX_PER_PROBE],
}

impl Slots {
    fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.idx[..usize::from(self.n)].iter().copied()
    }
}

/// Flat tables: holding an element allocates nothing of its own, and the tables, once grown,
/// are reused as elements come and go.
#[derive(Default)]
struct Map {
    by_probe: HashMap<u64, Slots>,
    slab: Vec<Known>,
    arena: Vec<(u32, u32)>,
    clock: u64,
}

impl Map {
    /// Keeps the elements `keep` says yes to, in a compacted slab and arena.
    fn retain(&mut self, keep: impl Fn(&Known) -> bool) {
        let old_arena = std::mem::take(&mut self.arena);
        let mut arena = Vec::with_capacity(old_arena.len());
        self.slab.retain(|k| keep(k));
        self.by_probe.clear();
        for (i, k) in self.slab.iter_mut().enumerate() {
            let (at, n) = (k.spans.0 as usize, k.spans.1 as usize);
            k.spans.0 = u32::try_from(arena.len()).unwrap_or(u32::MAX);
            arena.extend_from_slice(&old_arena[at..at + n]);
            let slots = self.by_probe.entry(k.probe).or_default();
            if usize::from(slots.n) < MAX_PER_PROBE {
                slots.idx[usize::from(slots.n)] = u32::try_from(i).unwrap_or(u32::MAX);
                slots.n += 1;
            }
        }
        self.arena = arena;
    }
}

/// Plans of elements seen before, by hash: at most `cap` of them, least recently used out.
pub struct PlanCache {
    cap: usize,
    map: Mutex<Map>,
}

impl std::fmt::Debug for PlanCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanCache")
            .field("cap", &self.cap)
            .finish_non_exhaustive()
    }
}

/// The BLAKE3 key of an element of array `role`: keyed by the array, so the same bytes in two
/// arrays have two keys.
fn key(role: usize, b: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(&[u8::try_from(role).unwrap_or(u8::MAX); 32], b).as_bytes()
}

/// A cheap hash of an element's first [`PROBE`] bytes and its array.
fn probe(role: usize, b: &[u8]) -> u64 {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64 ^ role as u64;
    for c in b.chunks(8) {
        let mut w = [0u8; 8];
        w[..c.len()].copy_from_slice(c);
        x = (x.rotate_left(5) ^ u64::from_le_bytes(w)).wrapping_mul(0x5172_7a3c_9d1b_4e4b);
    }
    x
}

impl PlanCache {
    /// A cache of at most `cap` elements. Its tables start with room for [`INITIAL`] of them,
    /// so the first requests after a snapshot change do not grow them.
    pub fn new(cap: usize) -> Self {
        let room = cap.clamp(1, INITIAL);
        Self {
            cap: cap.max(1),
            map: Mutex::new(Map {
                by_probe: HashMap::with_capacity(room),
                slab: Vec::with_capacity(room),
                arena: Vec::with_capacity(room * 4),
                clock: 0,
            }),
        }
    }

    /// Forgets every element. The tables keep their room.
    pub fn clear(&self) {
        if let Ok(mut m) = self.map.lock() {
            m.by_probe.clear();
            m.slab.clear();
            m.arena.clear();
        }
    }

    /// Elements held.
    pub fn len(&self) -> usize {
        self.map.lock().map_or(0, |m| m.slab.len())
    }

    /// Whether no element is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The length of the element of array `role` known to start at `src[at..]`, with its spans
    /// appended to `spans` relative to `at`.
    fn find(
        &self,
        role: usize,
        src: &[u8],
        at: usize,
        spans: &mut Vec<(u32, u32)>,
    ) -> Option<usize> {
        let rest = src.get(at..)?;
        if rest.len() < MIN_ELEMENT {
            return None;
        }
        let pr = probe(role, &rest[..PROBE]);
        let mut cands: [(u32, [u8; 32]); MAX_PER_PROBE] = [(0, [0; 32]); MAX_PER_PROBE];
        let mut found = 0;
        {
            let map = self.map.lock().ok()?;
            for i in map.by_probe.get(&pr)?.iter() {
                let el = &map.slab[i as usize];
                let len = el.len as usize;
                // Cheap checks first: the bytes there end an object and a value.
                if len <= rest.len()
                    && rest[len - 1] == b'}'
                    && rest
                        .get(len)
                        .is_some_and(|c| matches!(c, b',' | b']' | b' ' | b'\t' | b'\n' | b'\r'))
                {
                    cands[found] = (el.len, el.key);
                    found += 1;
                }
            }
        }
        let (len, want) = cands[..found]
            .iter()
            .find(|(len, want)| key(role, &rest[..*len as usize]) == *want)?;
        let mut map = self.map.lock().ok()?;
        map.clock += 1;
        let now = map.clock;
        let slot = map
            .by_probe
            .get(&pr)?
            .iter()
            .find(|&i| map.slab[i as usize].len == *len && map.slab[i as usize].key == *want)?;
        let el = &mut map.slab[slot as usize];
        el.stamp = now;
        let (from, count) = (el.spans.0 as usize, el.spans.1 as usize);
        spans.extend_from_slice(&map.arena[from..from + count]);
        Some(*len as usize)
    }

    /// Records the elements of `items`, their spans at `Known::spans` in `spans`.
    fn insert(&self, items: &[Known], spans: &[(u32, u32)]) {
        let Ok(mut map) = self.map.lock() else {
            return;
        };
        map.clock += 1;
        let now = map.clock;
        for it in items {
            let slots = map.by_probe.get(&it.probe).copied().unwrap_or_default();
            if slots
                .iter()
                .any(|i| map.slab[i as usize].len == it.len && map.slab[i as usize].key == it.key)
            {
                continue;
            }
            let (from, count) = (it.spans.0 as usize, it.spans.1 as usize);
            let at = u32::try_from(map.arena.len()).unwrap_or(u32::MAX);
            map.arena.extend_from_slice(&spans[from..from + count]);
            let el = Known {
                spans: (at, it.spans.1),
                stamp: now,
                ..*it
            };
            if usize::from(slots.n) >= MAX_PER_PROBE {
                // A full probe: its least recently used element makes room (its spans stay in
                // the arena until the next compaction).
                if let Some(old) = slots.iter().min_by_key(|&i| map.slab[i as usize].stamp) {
                    map.slab[old as usize] = el;
                }
                continue;
            }
            let idx = u32::try_from(map.slab.len()).unwrap_or(u32::MAX);
            map.slab.push(el);
            let held = map.by_probe.entry(it.probe).or_default();
            held.idx[usize::from(held.n)] = idx;
            held.n += 1;
        }
        let live: usize = map.slab.iter().map(|el| el.spans.1 as usize).sum();
        if map.slab.len() > self.cap {
            // Down to seven eighths, oldest first.
            let keep = self.cap - self.cap / 8;
            let mut stamps: Vec<u64> = map.slab.iter().map(|el| el.stamp).collect();
            let drop = stamps.len() - keep;
            let (_, &mut cut, _) = stamps.select_nth_unstable(drop - 1);
            map.retain(|el| el.stamp > cut);
        } else if map.arena.len() > 2 * live + 4096 {
            // Spans of replaced elements: compact.
            map.retain(|_| true);
        }
    }
}

/// Whether an element ends a run of elements the cache keeps as one: decided by its last bytes
/// and length, so the same elements group the same way wherever the conversation changed.
fn ends_run(el: &[u8]) -> bool {
    let tail = &el[el.len().saturating_sub(16)..];
    let mut x = el.len() as u64 ^ 0x2545_f491_4f6c_dd1d;
    for c in tail.chunks(8) {
        let mut w = [0u8; 8];
        w[..c.len()].copy_from_slice(c);
        x = (x ^ u64::from_le_bytes(w)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
    (x >> 40) & RUN_MASK == 0
}

/// About one element in `RUN_MASK + 1` ends a run.
const RUN_MASK: u64 = 7;

/// A run ends at the element that takes it to this many bytes, whatever its bytes.
const RUN_MAX: usize = 64 << 10;

/// An element of a cached array seen while planning.
enum Seen {
    /// Stepped over: a run the cache knew.
    Skipped,
    /// Planned: its span, its spans' range in [`Elements::spans`], and whether it holds binary
    /// parts or attachment references (neither is kept, so such an element is never skipped).
    Planned {
        start: usize,
        end: usize,
        spans: (usize, usize),
        binary: bool,
    },
}

/// One planning of a body with the cache: the runs stepped over, then the elements planned, to
/// remember in runs once the whole body planned.
pub(crate) struct Elements<'c> {
    cache: Option<&'c PlanCache>,
    b: Bufs,
}

/// The buffers of [`Elements`], reused per thread: positions, lengths and hashes only.
#[derive(Default)]
struct Bufs {
    /// Skipped runs: start, and their spans' range in `spans`.
    skipped: Vec<(usize, usize, usize)>,
    spans: Vec<(u32, u32)>,
    /// Per cached array, its elements in order.
    seen: Vec<(usize, Seen)>,
    /// The runs to remember, their spans in `run_spans`.
    items: Vec<Known>,
    run_spans: Vec<(u32, u32)>,
}

thread_local! {
    static BUFS: RefCell<Bufs> = RefCell::default();
}

impl<'c> Elements<'c> {
    /// Without a cache: every element is planned, nothing is remembered.
    pub(crate) fn none() -> Self {
        Self {
            cache: None,
            b: Bufs::default(),
        }
    }

    pub(crate) fn with(cache: &'c PlanCache) -> Self {
        let mut b = BUFS
            .with(|c| c.try_borrow_mut().map(|mut b| std::mem::take(&mut *b)))
            .unwrap_or_default();
        b.skipped.clear();
        b.spans.clear();
        b.seen.clear();
        Self {
            cache: Some(cache),
            b,
        }
    }

    /// For [`crate::json::Skip::skip`]: the length of the known run at `at`, if any.
    pub(crate) fn skip(&mut self, role: usize, src: &[u8], at: usize) -> Option<usize> {
        let from = self.b.spans.len();
        let len = self.cache?.find(role, src, at, &mut self.b.spans)?;
        self.b.skipped.push((at, from, self.b.spans.len()));
        Some(len)
    }

    /// Plans element `v` of array `role` with `f`, or adds the remembered spans of the run it
    /// stands for when it was skipped.
    pub(crate) fn element(
        &mut self,
        role: usize,
        value: Value<'_, '_>,
        plan: &mut Plan,
        planner: impl FnOnce(&mut Plan) -> Result<(), PlanError>,
    ) -> Result<(), PlanError> {
        let (start, end) = value.span();
        if value.is_opaque() {
            let Ok(at) = self.b.skipped.binary_search_by_key(&start, |s| s.0) else {
                return Err(PlanError::Shape("plan cache lost an element"));
            };
            let (_, from, to) = self.b.skipped[at];
            for &(s, e) in &self.b.spans[from..to] {
                let span = (start + (s & !THINKING) as usize, start + e as usize);
                plan.verbatim.push(span);
                if s & THINKING != 0 {
                    plan.thinking.push(span);
                }
            }
            if self.cache.is_some() {
                self.b.seen.push((role, Seen::Skipped));
            }
            return Ok(());
        }
        let (nv, nb, nr) = (plan.verbatim.len(), plan.binary.len(), plan.remote.len());
        let nt = plan.thinking.len();
        planner(plan)?;
        if self.cache.is_some() {
            let from = self.b.spans.len();
            let thinking = &plan.thinking[nt..];
            self.b
                .spans
                .extend(plan.verbatim[nv..].iter().filter_map(|&(s, e)| {
                    let rel = u32::try_from(s - start)
                        .ok()
                        .filter(|r| r & THINKING == 0)?;
                    let flag = if thinking.contains(&(s, e)) {
                        THINKING
                    } else {
                        0
                    };
                    Some((rel | flag, u32::try_from(e - start).ok()?))
                }));
            self.b.seen.push((
                role,
                Seen::Planned {
                    start,
                    end,
                    spans: (from, self.b.spans.len()),
                    binary: plan.binary.len() != nb || plan.remote.len() != nr,
                },
            ));
        }
        Ok(())
    }

    /// Element `v` of array `role`, which the plan does not read: remembered with no spans.
    pub(crate) fn unread(&mut self, role: usize, v: Value<'_, '_>) {
        if self.cache.is_none() {
            return;
        }
        if v.is_opaque() {
            self.b.seen.push((role, Seen::Skipped));
            return;
        }
        let (start, end) = v.span();
        let n = self.b.spans.len();
        self.b.seen.push((
            role,
            Seen::Planned {
                start,
                end,
                spans: (n, n),
                binary: false,
            },
        ));
    }

    /// The whole body planned: remembers the elements planned on the way, in runs. A run ends
    /// at an element [`ends_run`] picks, at [`RUN_MAX`] bytes, before a skipped run or an element
    /// with binary parts or references, and at the end of its array.
    pub(crate) fn remember(self, src: &[u8]) {
        let Some(cache) = self.cache else { return };
        let Bufs {
            skipped,
            spans,
            seen,
            mut items,
            mut run_spans,
        } = self.b;
        items.clear();
        run_spans.clear();
        // The run being built: array, start, end, and where its spans start in `run_spans`.
        let mut run: Option<(usize, usize, usize, usize)> = None;
        let mut close = |run: &mut Option<(usize, usize, usize, usize)>,
                         run_spans: &mut Vec<(u32, u32)>| {
            let Some((role, start, end, from)) = run.take() else {
                return;
            };
            let bytes = &src[start..end];
            let n = run_spans.len() - from;
            if bytes.len() < MIN_ELEMENT || n > MAX_SPANS || src[start] != b'{' {
                run_spans.truncate(from);
                return;
            }
            match (
                u32::try_from(bytes.len()),
                u32::try_from(from),
                u32::try_from(n),
            ) {
                (Ok(len), Ok(from), Ok(n)) => items.push(Known {
                    probe: probe(role, &bytes[..PROBE]),
                    len,
                    key: key(role, bytes),
                    spans: (from, n),
                    stamp: 0,
                }),
                _ => run_spans.truncate(from),
            }
        };
        for (k, (role, el)) in seen.iter().enumerate() {
            if run.as_ref().is_some_and(|r| r.0 != *role) {
                close(&mut run, &mut run_spans);
            }
            match *el {
                Seen::Skipped | Seen::Planned { binary: true, .. } => {
                    close(&mut run, &mut run_spans);
                }
                Seen::Planned {
                    start,
                    end,
                    spans: (a, b),
                    binary: false,
                } => {
                    let r = run.get_or_insert((*role, start, end, run_spans.len()));
                    let base = r.1;
                    r.2 = end;
                    let shift = u32::try_from(start - base).unwrap_or(u32::MAX);
                    run_spans.extend(
                        spans[a..b]
                            .iter()
                            .map(|&(s, e)| (s.saturating_add(shift), e.saturating_add(shift))),
                    );
                    let last_of_array = seen.get(k + 1).is_none_or(|n| n.0 != *role);
                    if ends_run(&src[start..end]) || end - base >= RUN_MAX || last_of_array {
                        close(&mut run, &mut run_spans);
                    }
                }
            }
        }
        close(&mut run, &mut run_spans);
        if !items.is_empty() {
            cache.insert(&items, &run_spans);
        }
        // The buffers go back for the next body planned on this thread.
        let _ = BUFS.with(|c| {
            c.try_borrow_mut().map(|mut b| {
                *b = Bufs {
                    skipped,
                    spans,
                    seen,
                    items,
                    run_spans,
                };
            })
        });
    }
}
