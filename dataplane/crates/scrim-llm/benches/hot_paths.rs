// SPDX-License-Identifier: AGPL-3.0-only

//! The request path's hot paths, one row at a time, for the pull request performance comparison
//! (`scripts/perfgate/compare.sh`, docs/performance.md).
//!
//! The comparison builds this file against the pull request's head and against its merge base
//! (the head's copy of this file and of the workload is put into the base checkout), so both
//! builds run the same workload and only the code under test differs. Each row is one
//! operation with the production engine on the reference workload (`workload/mod.rs`):
//!
//! - `request/<secrets>/1MB/<clean|hits>`: `outgoing::prepare` on a 1 MB body seen for the
//!   first time (every cache is emptied first: guard verdicts, redactor segments, codec plans);
//! - `turn/<secrets>/1MB`: `outgoing::prepare` on an agent's next turn, right after the turn
//!   before it, which is sent with every cache empty;
//! - `protect/<secrets>/1MB/<clean|hits>`: `Snapshot::protect` on a first-sight 1 MB body;
//! - `redact/<secrets>/1MB`: single-thread `Redactor::redact` over a first-sight 1 MB body with
//!   hits;
//! - `overhead/passthrough/1MB`: the proxy's own work (codec plan, segmenting, copying) with a
//!   pass-through engine;
//! - `stream/1000/2000-events`: restoring a 2,000-event Anthropic stream, chunk by chunk;
//! - `websocket/1000/4KB`: one 4 KB Realtime client message through
//!   `websocket::prepare_message`.
//!
//! Commands:
//!
//! - `hot_paths list`: the rows, one per line.
//! - `hot_paths count ROW`: runs ROW once to warm up, then once more between Valgrind client
//!   requests that start and stop Cachegrind's instrumentation, so `valgrind --tool=cachegrind
//!   --cache-sim=no --instr-at-start=no` counts the instructions of that one operation and
//!   nothing of the setup. Prints the heap allocations and bytes requested during it, counted
//!   by this binary's allocator, as one JSON object. Natively the client requests do nothing.
//! - `hot_paths time [ROW,ROW...]`: times every row (or the listed ones) for a fixed number of
//!   samples each, after two warm-up runs, and prints each sample in nanoseconds as JSON.
//!
//! Run with `cargo bench -p scrim-llm --bench hot_paths -- list`.

#![allow(
    clippy::print_stdout,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::pedantic,
    reason = "benchmark binary: prints its report and fails loudly"
)]
#![allow(
    unsafe_code,
    reason = "a counting global allocator, and the inline assembly of Valgrind's client requests"
)]

mod workload;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{OnceCell, RefCell};
use std::hint::black_box;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use scrim_llm::config::Limits;
use scrim_llm::engine::Snapshot;
use scrim_llm::testing::Fixture;
use scrim_llm::websocket::{self, WsApi};
use scrim_llm::{Api, SseRestorer, outgoing};
use scrim_redact as rc;
use serde_json::json;
use workload::{Rng, anthropic_body, core, engine, next_turn, redact_bench_body, secrets};

// ---------------------------------------------------------------------------------------------
// Allocation counting.

/// The system allocator (what the data plane uses), counting calls and bytes while `COUNTING`.
struct Counting;

static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

fn note(size: usize) {
    if COUNTING.load(Ordering::Relaxed) {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(size as u64, Ordering::Relaxed);
    }
}

// SAFETY: every call is forwarded to `System` with the same arguments; counting touches atomics
// only and never allocates.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: the caller's contract for `alloc` is passed on unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: as for `alloc`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        // SAFETY: as for `alloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as for `alloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

// ---------------------------------------------------------------------------------------------
// Valgrind client requests.

/// `VG_USERREQ_TOOL_BASE('C', 'G')` from valgrind/cachegrind.h (Valgrind 3.22 and later):
/// start, then stop, Cachegrind's instrumentation.
const CG_START_INSTRUMENTATION: u64 = 0x4347_0000;
const CG_STOP_INSTRUMENTATION: u64 = 0x4347_0001;

/// Valgrind's client request: a sequence of instructions that does nothing on a real CPU and
/// that Valgrind recognises (valgrind.h, `VALGRIND_DO_CLIENT_REQUEST_EXPR` for amd64). The four
/// rotations of `rdi` add up to 128 bits, so `rdi` keeps its value; `xchg rbx, rbx` is the
/// marker. The result is in `rdx`, which holds the default when not under Valgrind.
#[cfg(target_arch = "x86_64")]
fn client_request(request: u64) {
    let args: [u64; 6] = [request, 0, 0, 0, 0, 0];
    let mut result: u64 = 0;
    // SAFETY: the sequence leaves every register but `rdx` (declared) as it found it and only
    // reads `args`, which outlives the call.
    unsafe {
        std::arch::asm!(
            "rol rdi, 3",
            "rol rdi, 13",
            "rol rdi, 61",
            "rol rdi, 51",
            "xchg rbx, rbx",
            inout("rdx") result,
            in("rax") args.as_ptr(),
            options(nostack, preserves_flags),
        );
    }
    black_box(result);
}

/// Other architectures: the instruction comparison runs on x86-64 only.
#[cfg(not(target_arch = "x86_64"))]
fn client_request(_request: u64) {}

// ---------------------------------------------------------------------------------------------
// First sight.

/// `Redactor::clear_cache` for a base built before the redactor had a segment cache: the base
/// builds this file too, and there it has nothing to forget. Where the redactor has its own
/// `clear_cache`, that inherent method is the one called.
#[allow(
    dead_code,
    reason = "only a base without Redactor::clear_cache calls it"
)]
trait NoRedactorCache {
    fn clear_cache(&self) {}
}

impl NoRedactorCache for rc::Redactor {}

/// Empties the redaction core's caches (guard verdicts, redactor segments), so its next body is
/// seen for the first time.
fn forget(core: &rc::Snapshot) {
    core.guard().clear_cache();
    core.redactor().clear_cache();
}

/// A new engine over `core`, with `core`'s caches emptied: what the proxy has right after a
/// snapshot push. The engine's own caches (the codec plan) start empty with it.
fn first_sight(core: &Arc<rc::Snapshot>, n: usize) -> Snapshot {
    forget(core);
    engine(core, n)
}

// ---------------------------------------------------------------------------------------------
// Rows.

const SIZE: usize = 1 << 20;
const COUNTS: [usize; 3] = [10, 1000, 10_000];

#[derive(Clone, Copy)]
enum Row {
    Request { n: usize, hits: bool },
    Turn { n: usize },
    Protect { n: usize, hits: bool },
    Redact { n: usize },
    Passthrough,
    Stream,
    Websocket,
}

impl Row {
    fn all() -> Vec<Row> {
        let mut v = Vec::new();
        for n in COUNTS {
            for hits in [false, true] {
                v.push(Row::Request { n, hits });
            }
        }
        v.extend(COUNTS.map(|n| Row::Turn { n }));
        for n in COUNTS {
            for hits in [false, true] {
                v.push(Row::Protect { n, hits });
            }
        }
        v.extend(COUNTS.map(|n| Row::Redact { n }));
        v.extend([Row::Passthrough, Row::Stream, Row::Websocket]);
        v
    }

    fn name(self) -> String {
        let h = |hits: bool| if hits { "hits" } else { "clean" };
        match self {
            Row::Request { n, hits } => format!("request/{n}/1MB/{}", h(hits)),
            Row::Turn { n } => format!("turn/{n}/1MB"),
            Row::Protect { n, hits } => format!("protect/{n}/1MB/{}", h(hits)),
            Row::Redact { n } => format!("redact/{n}/1MB"),
            Row::Passthrough => "overhead/passthrough/1MB".into(),
            Row::Stream => "stream/1000/2000-events".into(),
            Row::Websocket => "websocket/1000/4KB".into(),
        }
    }

    /// Timed samples per `time` run: about 0.2 to 0.5 s per row on a laptop.
    fn samples(self) -> usize {
        match self {
            Row::Request { .. } | Row::Protect { .. } => 11,
            Row::Turn { .. } | Row::Redact { .. } => 21,
            Row::Passthrough | Row::Stream => 51,
            Row::Websocket => 501,
        }
    }
}

/// One operation: `prep` brings the state the operation expects (untimed, uncounted), `run`
/// is the operation.
struct Case {
    prep: Box<dyn FnMut()>,
    run: Box<dyn FnMut()>,
}

/// The secret sets and snapshots, built once per process and only when a row needs them.
#[derive(Default)]
struct Sets {
    sets: [OnceCell<(Vec<String>, Arc<rc::Snapshot>)>; 3],
}

impl Sets {
    fn get(&self, n: usize) -> (Vec<String>, Arc<rc::Snapshot>) {
        let i = COUNTS.iter().position(|&c| c == n).unwrap();
        self.sets[i]
            .get_or_init(|| {
                let set = secrets(n);
                let c = core(&set, rc::ValueClass::Credential);
                (set, c)
            })
            .clone()
    }
}

fn case(row: Row, sets: &Sets) -> Case {
    let nothing = || Box::new(|| {}) as Box<dyn FnMut()>;
    match row {
        Row::Request { n, hits } => {
            let (set, c) = sets.get(n);
            let body = redact_bench_body(SIZE, n, &set, hits);
            // First sight: no cache holds anything of this body.
            let snap = Rc::new(RefCell::new(first_sight(&c, n)));
            let s2 = snap.clone();
            Case {
                prep: Box::new(move || *s2.borrow_mut() = first_sight(&c, n)),
                run: Box::new(move || {
                    let s = snap.borrow();
                    black_box(outgoing::prepare(&s, Api::AnthropicMessages, &body).unwrap());
                }),
            }
        }
        Row::Turn { n } => {
            let (set, c) = sets.get(n);
            let (prev, next) = next_turn(n, &set, SIZE);
            // Turn N is sent with every cache empty, so turn N+1 finds exactly turn N in them.
            let snap = Rc::new(RefCell::new(first_sight(&c, n)));
            let s2 = snap.clone();
            Case {
                prep: Box::new(move || {
                    let s = first_sight(&c, n);
                    black_box(outgoing::prepare(&s, Api::AnthropicMessages, &prev).unwrap());
                    *s2.borrow_mut() = s;
                }),
                run: Box::new(move || {
                    let s = snap.borrow();
                    black_box(outgoing::prepare(&s, Api::AnthropicMessages, &next).unwrap());
                }),
            }
        }
        Row::Protect { n, hits } => {
            let (set, c) = sets.get(n);
            let body = redact_bench_body(SIZE, n, &set, hits);
            let mut ws = rc::Workspace::new();
            let c2 = c.clone();
            Case {
                prep: Box::new(move || forget(&c2)),
                run: Box::new(move || {
                    black_box(c.protect(&body, &mut ws).unwrap().bytes.len());
                }),
            }
        }
        Row::Redact { n } => {
            let (set, c) = sets.get(n);
            let body = redact_bench_body(SIZE, n, &set, true);
            let mut out = Vec::with_capacity(body.len() * 2);
            let c2 = c.clone();
            Case {
                prep: Box::new(move || forget(&c2)),
                run: Box::new(move || {
                    out.clear();
                    black_box(c.redactor().redact(&body, &mut out).unwrap());
                }),
            }
        }
        Row::Passthrough => {
            let mut empty = Fixture::new(&[]);
            empty.fast_guard = true;
            let snap = empty.snapshot();
            let body = anthropic_body(&[], &mut Rng(0x5c41_1d00_c0ff_ee01), SIZE);
            Case {
                prep: nothing(),
                run: Box::new(move || {
                    black_box(outgoing::prepare(&snap, Api::AnthropicMessages, &body).unwrap());
                }),
            }
        }
        Row::Stream => {
            let (set, _) = sets.get(1000);
            // Display values resolve in responses; the stream carries their placeholders.
            let display = core(&set, rc::ValueClass::Display);
            let phs: Vec<String> = set
                .iter()
                .take(200)
                .map(|s| {
                    let mut o = Vec::new();
                    display.redactor().redact(s.as_bytes(), &mut o).unwrap();
                    String::from_utf8(o).unwrap()
                })
                .collect();
            let chunks = workload::stream_chunks(&phs, &mut Rng(0x5c41_1d00_c0ff_ee02), 2000);
            let snap: Arc<Snapshot> = Arc::new(engine(&display, 1000));
            let fresh = move || {
                SseRestorer::new(Api::AnthropicMessages, snap.clone(), &Limits::default()).unwrap()
            };
            // Every run restores the whole stream with a restorer `prep` made.
            let restorer = Rc::new(RefCell::new(None::<SseRestorer>));
            let r2 = restorer.clone();
            let mut out = Vec::with_capacity(1 << 16);
            Case {
                prep: Box::new(move || *r2.borrow_mut() = Some(fresh())),
                run: Box::new(move || {
                    let mut s = restorer.borrow_mut().take().unwrap();
                    for c in &chunks {
                        out.clear();
                        s.push(c, &mut out);
                        black_box(&out);
                    }
                    out.clear();
                    s.finish(&mut out);
                    black_box(&out);
                }),
            }
        }
        Row::Websocket => {
            let (_, c) = sets.get(1000);
            let snap = engine(&c, 1000);
            let text: String = (0..4000).map(|i| (b'a' + (i % 26) as u8) as char).collect();
            let msg = json!({"type": "conversation.item.create", "item": {"type": "message", "role": "user", "content": [{"type": "input_text", "text": text}]}}).to_string().into_bytes();
            Case {
                prep: nothing(),
                run: Box::new(move || {
                    black_box(
                        websocket::prepare_message(&snap, WsApi::OpenAiRealtime, &msg, true)
                            .unwrap(),
                    );
                }),
            }
        }
    }
}

fn find(name: &str) -> Row {
    Row::all()
        .into_iter()
        .find(|r| r.name() == name)
        .unwrap_or_else(|| panic!("no row {name:?}; `hot_paths list` names them"))
}

fn main() {
    // `cargo bench` passes `--bench`; ignore it and any other flag.
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with("--"))
        .collect();
    let sets = Sets::default();
    match args.first().map(String::as_str) {
        Some("list") | None => {
            for r in Row::all() {
                println!("{}", r.name());
            }
        }
        Some("count") => {
            let row = find(args.get(1).expect("usage: hot_paths count ROW"));
            let mut c = case(row, &sets);
            (c.prep)();
            (c.run)();
            (c.prep)();
            ALLOCATIONS.store(0, Ordering::SeqCst);
            BYTES.store(0, Ordering::SeqCst);
            COUNTING.store(true, Ordering::SeqCst);
            client_request(CG_START_INSTRUMENTATION);
            (c.run)();
            client_request(CG_STOP_INSTRUMENTATION);
            COUNTING.store(false, Ordering::SeqCst);
            println!(
                "{}",
                json!({
                    "row": row.name(),
                    "allocations": ALLOCATIONS.load(Ordering::SeqCst),
                    "bytes": BYTES.load(Ordering::SeqCst),
                })
            );
        }
        Some("time") => {
            let rows: Vec<Row> = match args.get(1) {
                Some(list) => list.split(',').map(find).collect(),
                None => Row::all(),
            };
            let mut out = Vec::new();
            for row in rows {
                let mut c = case(row, &sets);
                for _ in 0..2 {
                    (c.prep)();
                    (c.run)();
                }
                let mut ns = Vec::with_capacity(row.samples());
                for _ in 0..row.samples() {
                    (c.prep)();
                    let t = Instant::now();
                    (c.run)();
                    ns.push(t.elapsed().as_nanos() as u64);
                }
                out.push(json!({"row": row.name(), "ns": ns}));
            }
            println!("{}", json!({ "rows": out }));
        }
        Some(other) => panic!("unknown command {other:?}: list, count ROW or time [ROWS]"),
    }
}
