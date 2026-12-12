// SPDX-License-Identifier: AGPL-3.0-only

//! Verdicts on binary parts and thinking blocks, kept for the snapshot they were reached under.
//!
//! An agent resends its whole conversation on every turn, so every screenshot, PDF and thinking
//! block in its history comes back each time. Scanning a binary part is bounded by a wall-clock
//! budget, so a part scanned again could even get another verdict; and the verdict decides the
//! bytes sent (the part itself or a text block in its place), so it must not change between
//! turns, or the provider's prompt cache breaks. Each verdict is therefore kept under the BLAKE3
//! hash of the bytes it was reached on, keyed by what was checked, for as long as the snapshot
//! (the redactor that holds this cache) lives: a new snapshot (any change to the values) starts
//! empty.
//!
//! Only hashes and verdicts are kept. A replacement is the text block sent instead of a part:
//! scrim's own note, or a document's text after redaction and the guard, which holds no value.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Verdicts held at most; the cache starts over when full.
const MAX_ENTRIES: usize = 16_384;

/// Bytes of replacements held at most; the cache starts over when more would be held.
const MAX_REPLACEMENT_BYTES: usize = 64 << 20;

/// What was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    /// A binary part under the `scan` policy, by its media type's class.
    Binary,
    /// The text of a thinking block, for long values.
    Thinking,
}

/// One verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Nothing found: send the bytes as they are.
    Clean,
    /// A long value found (thinking blocks).
    Found,
    /// Send this JSON object instead of the part.
    Replace(Arc<[u8]>),
}

/// The per-snapshot verdict cache.
#[derive(Debug, Default)]
pub struct Verdicts {
    map: Mutex<Map>,
}

#[derive(Debug, Default)]
struct Map {
    by_key: HashMap<(Kind, [u8; 32]), Verdict>,
    replacement_bytes: usize,
}

/// The key of `bytes` checked as `kind`.
pub(crate) fn key(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

impl Verdicts {
    /// The verdict kept for `key`, if any.
    pub(crate) fn get(&self, kind: Kind, key: &[u8; 32]) -> Option<Verdict> {
        self.map.lock().ok()?.by_key.get(&(kind, *key)).cloned()
    }

    /// Keeps `verdict` for `key`.
    pub(crate) fn put(&self, kind: Kind, key: [u8; 32], verdict: Verdict) {
        let Ok(mut m) = self.map.lock() else { return };
        let add = match &verdict {
            Verdict::Replace(r) => r.len(),
            _ => 0,
        };
        if m.by_key.len() >= MAX_ENTRIES || m.replacement_bytes + add > MAX_REPLACEMENT_BYTES {
            m.by_key.clear();
            m.replacement_bytes = 0;
        }
        if add > MAX_REPLACEMENT_BYTES {
            return;
        }
        if let Some(Verdict::Replace(old)) = m.by_key.insert((kind, key), verdict) {
            m.replacement_bytes -= old.len();
        }
        m.replacement_bytes += add;
    }

    /// Verdicts held.
    pub fn len(&self) -> usize {
        self.map.lock().map_or(0, |m| m.by_key.len())
    }

    /// Whether no verdict is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_verdicts_by_kind_and_hash_and_starts_over_when_full() {
        let v = Verdicts::default();
        let k = key(b"part");
        assert_eq!(v.get(Kind::Binary, &k), None);
        v.put(Kind::Binary, k, Verdict::Clean);
        assert_eq!(v.get(Kind::Binary, &k), Some(Verdict::Clean));
        assert_eq!(v.get(Kind::Thinking, &k), None);
        let r: Arc<[u8]> = Arc::from(&b"{\"type\":\"text\",\"text\":\"x\"}"[..]);
        v.put(Kind::Binary, k, Verdict::Replace(r.clone()));
        assert_eq!(v.get(Kind::Binary, &k), Some(Verdict::Replace(r)));
        for i in 0..MAX_ENTRIES {
            v.put(Kind::Thinking, key(&i.to_le_bytes()), Verdict::Found);
        }
        assert!(v.len() <= MAX_ENTRIES);
    }
}
