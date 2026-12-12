//! Short values (shorter than `redaction.min_length`, 8 bytes), matched as whole words.
//!
//! A short value occurs inside ordinary words, numbers and identifiers all the time (`abc` in
//! `fabric`, `main` in `domain`, `3000` in `130005`), so it is matched only where it stands
//! alone: a form whose first byte is an ASCII letter or digit needs a byte before it that is not
//! one (or the start of the input, or the end of a JSON escape such as `\n` or `\u00e9`, or of a
//! percent escape `%20`), and a form whose last byte is one needs a byte after it that is not one
//! (or the end of the input). Bytes outside ASCII count as boundaries. Matching takes any ASCII
//! case, like the other values'.
//!
//! The forms are the value's own bytes, its JSON-escaped forms and its percent-encoded forms; its
//! hex and base64 forms (two to twelve characters of the same alphabets as ordinary words) are
//! not matched. The guard looks for the values of at least `redaction.short_floor` bytes as whole
//! words too, by its own boundary test; shorter ones are the redactor's alone.
//!
//! The words are matched in the gaps between the other values' matches, before the detectors,
//! and the boundary bytes are read from the whole input, so a word next to a replaced value is
//! judged by the value's bytes, not by its placeholder.

use zeroize::Zeroizing;

use crate::variants::Variant;

/// One form of a short value.
struct Form {
    off: u32,
    len: u32,
    owner: u32,
    variant: Variant,
}

/// The whole-word forms of the values below the floor. Bytes are wiped on drop.
pub(crate) struct Words {
    arena: Zeroizing<Vec<u8>>,
    /// Forms ordered by lowercased first byte, longest first within a first byte.
    forms: Vec<Form>,
    /// `forms[first[b]..first[b + 1]]` start with byte `b` in lower case.
    first: Box<[u32; 257]>,
    /// The bytes a form starts with in either case, when there are at most three (searched
    /// with `memchr3`).
    starts: Option<[u8; 3]>,
    max_len: usize,
}

impl std::fmt::Debug for Words {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Words")
            .field("forms", &self.forms.len())
            .finish_non_exhaustive()
    }
}

/// A whole-word match: `[start, end)` and the form's owner and variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WordMatch {
    pub start: usize,
    pub end: usize,
    pub owner: u32,
    pub variant: Variant,
}

#[inline]
fn word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

#[inline]
fn hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

/// Whether a word can start at `i` of `hay`.
#[inline]
fn open_before(hay: &[u8], i: usize) -> bool {
    if i == 0 || !word_byte(hay[i - 1]) {
        return true;
    }
    // The letter or digit before is the end of an escape: `\n`, `\t`, `\r`, `\b`, `\f`,
    // `\uXXXX` or `%XX`.
    (i >= 2 && hay[i - 2] == b'\\' && matches!(hay[i - 1], b'n' | b't' | b'r' | b'b' | b'f'))
        || (i >= 6
            && hay[i - 6] == b'\\'
            && hay[i - 5] == b'u'
            && hay[i - 4..i].iter().all(|&c| hex(c)))
        || (i >= 3 && hay[i - 3] == b'%' && hex(hay[i - 2]) && hex(hay[i - 1]))
}

/// Whether `hay[s..e]` stands as a whole word: where its first byte is an ASCII letter or digit,
/// a word can start at `s`, and where its last byte is one, a word can end at `e`.
#[inline]
pub(crate) fn whole_word(hay: &[u8], s: usize, e: usize) -> bool {
    (!word_byte(hay[s]) || open_before(hay, s)) && (!word_byte(hay[e - 1]) || open_after(hay, e))
}

/// Whether a word can end at `j` of `hay`.
#[inline]
fn open_after(hay: &[u8], j: usize) -> bool {
    j == hay.len() || !word_byte(hay[j])
}

impl Words {
    /// Builds the tier from `(form, owner, variant)`; `None` when there is no form. Forms with
    /// the same bytes keep the first.
    pub(crate) fn build(items: Vec<(Zeroizing<Vec<u8>>, u32, Variant)>) -> Option<Self> {
        let mut items: Vec<_> = items
            .into_iter()
            .filter(|(b, _, _)| !b.is_empty())
            .collect();
        if items.is_empty() {
            return None;
        }
        // Lowercased first byte ascending, longest first, then in the order given.
        let mut order: Vec<usize> = (0..items.len()).collect();
        order.sort_by(|&a, &b| {
            let (x, y) = (&items[a].0, &items[b].0);
            x[0].to_ascii_lowercase()
                .cmp(&y[0].to_ascii_lowercase())
                .then(y.len().cmp(&x.len()))
                .then(
                    x.iter()
                        .map(u8::to_ascii_lowercase)
                        .cmp(y.iter().map(u8::to_ascii_lowercase)),
                )
                .then(a.cmp(&b))
        });
        let mut arena = Zeroizing::new(Vec::new());
        let mut forms: Vec<Form> = Vec::with_capacity(items.len());
        let mut last: Option<usize> = None;
        for i in order {
            let (b, owner, variant) = &items[i];
            // The same bytes as an earlier form: the earlier entry wins.
            if last.is_some_and(|l| items[l].0.as_slice() == b.as_slice()) {
                continue;
            }
            last = Some(i);
            forms.push(Form {
                off: arena.len() as u32,
                len: b.len() as u32,
                owner: *owner,
                variant: *variant,
            });
            arena.extend_from_slice(b);
        }
        for (b, _, _) in &mut items {
            zeroize::Zeroize::zeroize(&mut **b);
        }
        let mut first = Box::new([0u32; 257]);
        let mut distinct: Vec<u8> = Vec::new();
        for f in &forms {
            let b = arena[f.off as usize];
            first[usize::from(b.to_ascii_lowercase()) + 1] += 1;
            for c in [b.to_ascii_lowercase(), b.to_ascii_uppercase()] {
                if !distinct.contains(&c) {
                    distinct.push(c);
                }
            }
        }
        for i in 1..257 {
            first[i] += first[i - 1];
        }
        let starts = (distinct.len() <= 3).then(|| {
            let d = |i: usize| distinct.get(i).copied().unwrap_or(distinct[0]);
            [d(0), d(1), d(2)]
        });
        let max_len = forms.iter().map(|f| f.len as usize).max().unwrap_or(0);
        Some(Self {
            arena,
            forms,
            first,
            starts,
            max_len,
        })
    }

    /// Longest form.
    pub(crate) fn max_len(&self) -> usize {
        self.max_len
    }

    /// Whether some form contains `needle`.
    pub(crate) fn any_contains(&self, needle: &[u8]) -> bool {
        self.forms
            .iter()
            .any(|f| memchr::memmem::find(self.bytes(f), needle).is_some())
    }

    fn bytes(&self, f: &Form) -> &[u8] {
        &self.arena[f.off as usize..(f.off + f.len) as usize]
    }

    /// The longest form that stands as a word at `i` and ends by `to`.
    #[inline]
    fn at(&self, hay: &[u8], i: usize, to: usize) -> Option<WordMatch> {
        let c = usize::from(hay[i].to_ascii_lowercase());
        let (lo, hi) = (self.first[c] as usize, self.first[c + 1] as usize);
        if lo == hi {
            return None;
        }
        if word_byte(hay[i]) && !open_before(hay, i) {
            return None;
        }
        let forms = &self.forms[lo..hi];
        for (k, f) in forms.iter().enumerate() {
            let b = self.bytes(f);
            let j = i + b.len();
            if j <= to
                && hay[i..j].eq_ignore_ascii_case(b)
                && (!word_byte(b[b.len() - 1]) || open_after(hay, j))
            {
                // Forms equal but for case follow each other: the one with these very bytes
                // wins, else the first.
                let f = forms[k..]
                    .iter()
                    .take_while(|g| self.bytes(g).eq_ignore_ascii_case(b))
                    .find(|g| hay[i..j] == *self.bytes(g))
                    .unwrap_or(f);
                return Some(WordMatch {
                    start: i,
                    end: j,
                    owner: f.owner,
                    variant: f.variant,
                });
            }
        }
        None
    }

    /// The first whole-word match in `hay[from..to]`, leftmost then longest. Bytes around the
    /// range are read from `hay` to decide whether a form stands alone.
    pub(crate) fn find(&self, hay: &[u8], from: usize, to: usize) -> Option<WordMatch> {
        if let Some([a, b, c]) = self.starts {
            let mut i = from;
            while i < to {
                i += memchr::memchr3(a, b, c, &hay[i..to])?;
                if let Some(m) = self.at(hay, i, to) {
                    return Some(m);
                }
                i += 1;
            }
            return None;
        }
        (from..to).find_map(|i| self.at(hay, i, to))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn words(vals: &[&[u8]]) -> Words {
        Words::build(
            vals.iter()
                .enumerate()
                .map(|(i, v)| (Zeroizing::new(v.to_vec()), i as u32, Variant::Raw))
                .collect(),
        )
        .unwrap()
    }

    fn all(w: &Words, hay: &[u8]) -> Vec<(usize, usize, u32)> {
        let mut v = Vec::new();
        let mut i = 0;
        while let Some(m) = w.find(hay, i, hay.len()) {
            v.push((m.start, m.end, m.owner));
            i = m.end;
        }
        v
    }

    #[test]
    fn whole_words_only() {
        let w = words(&[b"abc"]);
        assert_eq!(all(&w, b"abc"), vec![(0, 3, 0)]);
        assert_eq!(
            all(&w, b"fabric abcd xabc abc_ abc."),
            vec![(17, 20, 0), (22, 25, 0)]
        );
        assert_eq!(all(&w, b"ABC Abc FABRIC"), vec![(0, 3, 0), (4, 7, 0)]);
        assert_eq!(
            all(&w, b"\"abc\",'abc' (abc)"),
            vec![(1, 4, 0), (7, 10, 0), (13, 16, 0)]
        );
    }

    #[test]
    fn escapes_bound_words() {
        let w = words(&[b"pw"]);
        assert_eq!(all(&w, br"a\npw\tpw"), vec![(3, 5, 0), (7, 9, 0)]);
        assert_eq!(all(&w, br"\u00e9pw %20pw"), vec![(6, 8, 0), (12, 14, 0)]);
        assert_eq!(all(&w, br"xnpw u00e9pw"), vec![]);
    }

    #[test]
    fn symbols_at_the_edge_need_no_boundary() {
        let w = words(&[b"!!", b"a-"]);
        assert_eq!(all(&w, b"x!!y"), vec![(1, 3, 0)]);
        assert_eq!(all(&w, b"a-b xa-b"), vec![(0, 2, 1)]);
    }

    #[test]
    fn longest_first_and_non_ascii_bounds() {
        let w = words(&[b"a", b"a-b"]);
        assert_eq!(
            all(&w, b"a-b a-bc a"),
            vec![(0, 3, 1), (4, 5, 0), (9, 10, 0)]
        );
        assert_eq!(all(&w, "\u{e9}a\u{e9}".as_bytes()), vec![(2, 3, 0)]);
        // Many first bytes: the table scan instead of memchr3.
        let w = words(&[b"a", b"b", b"c", b"d"]);
        assert_eq!(all(&w, b"a B cd D"), vec![(0, 1, 0), (2, 3, 1), (7, 8, 3)]);
        // Two values equal but for case: each gets its own bytes, other cases the first.
        let w = words(&[b"Pg", b"pg"]);
        assert_eq!(all(&w, b"pg PG Pg"), vec![(0, 2, 1), (3, 5, 0), (6, 8, 0)]);
    }

    #[test]
    fn range_ends_and_edges() {
        let w = words(&[b"abc"]);
        // The byte after the range decides, not the range's end.
        assert_eq!(w.find(b"abcd", 0, 3), None);
        assert_eq!(w.find(b"abc d", 0, 3).map(|m| m.end), Some(3));
        assert_eq!(w.find(b"xabc", 1, 4), None);
    }
}
