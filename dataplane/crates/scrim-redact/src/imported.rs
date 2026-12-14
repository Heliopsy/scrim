//! Imported detection rules: gitleaks-format rules the control plane read from the user's rule
//! files (`redaction.rules.import.*`), compiled once per snapshot.
//!
//! The control plane parses the TOML, drops what has no meaning for a request body (paths,
//! commits, validation) and skips the rules it can tell will not compile. This module compiles
//! what is left with size limits and skips, never fails on, a rule it still cannot compile: one
//! bad rule in a user's file must not refuse every request.
//!
//! Semantics follow gitleaks: a rule runs only over text holding one of its keywords (any ASCII
//! case), its secret is the `secret_group` capture (or the first non-empty group, or the whole
//! match), a secret with at most `entropy` bits of Shannon entropy per byte is dropped (and,
//! for a rule whose id starts with `generic`, one without a digit), and an allowlist that
//! matches drops it. Unlike gitleaks' Go `regexp`, the `regex` crate runs in linear time, so no
//! expression can backtrack catastrophically; the size limits bound memory and compile time.
//!
//! Imported rules run after the built-in detectors, over the text those left (see
//! [`crate::detect`]), so a built-in rule keeps its name and placeholder for what it finds.

use std::fmt;

use aho_corasick::{AhoCorasick, MatchKind};
use regex::bytes::{Regex, RegexBuilder};

use crate::detect::{Found, shannon};

/// Compiled size limit of one imported expression, in bytes of the `regex` crate's program.
pub const IMPORTED_SIZE_LIMIT: usize = 1 << 20;

/// Lazy DFA cache limit of one imported expression.
const DFA_SIZE_LIMIT: usize = 1 << 20;

/// Longest imported match a streaming caller holds back for (see
/// [`crate::Redactor::max_match_len`]). A longer match is still replaced where the redactor sees
/// it whole.
pub(crate) const IMPORTED_MAX_MATCH: usize = 4096;

/// What an allowlist regular expression is matched against.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AllowlistTarget {
    /// The secret (the capture group), gitleaks' default.
    #[default]
    Secret,
    /// The whole match of the rule.
    Match,
    /// The line holding the match.
    Line,
}

/// One allowlist: a detection it matches is dropped.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AllowlistSpec {
    /// Regular expressions matched against [`Self::target`].
    pub regexes: Vec<String>,
    /// What the regular expressions read.
    pub target: AllowlistTarget,
    /// Words that drop a secret holding one, in any case.
    pub stopwords: Vec<String>,
    /// gitleaks `condition = "AND"`: every check present must match; otherwise any one.
    pub match_all: bool,
    /// For a global allowlist, the rule ids it applies to (gitleaks `targetRules`); empty for
    /// every rule. Ignored on a rule's own allowlist.
    pub rules: Vec<String>,
}

/// One rule as the control plane sends it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ImportedRuleSpec {
    /// Rule id; placeholders carry `det-<id>`.
    pub id: String,
    /// Regular expression, gitleaks (RE2) syntax.
    pub regex: String,
    /// Capture group holding the secret; 0 for the first non-empty group, or the whole match
    /// when the expression has none.
    pub secret_group: u32,
    /// Minimum Shannon entropy of the secret in bits per byte, exclusive; 0 for none.
    pub entropy: f64,
    /// The rule runs only over text holding one of these, in any ASCII case; empty runs it
    /// everywhere.
    pub keywords: Vec<String>,
    /// The rule's own allowlists.
    pub allowlists: Vec<AllowlistSpec>,
}

/// A rule the data plane could not compile, and why. Never holds request bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedRule {
    /// Rule id.
    pub id: String,
    /// Why it was skipped.
    pub reason: String,
}

struct Allow {
    regexes: Vec<Regex>,
    target: AllowlistTarget,
    stopwords: Vec<Vec<u8>>,
    match_all: bool,
}

impl Allow {
    /// `None` when nothing of the allowlist is left to check (every regex failed to compile and
    /// it has no stopwords): such a list would never match.
    fn compile(spec: &AllowlistSpec) -> Option<Self> {
        let regexes: Vec<Regex> = spec
            .regexes
            .iter()
            .filter_map(|r| compile(r).ok())
            .collect();
        let stopwords: Vec<Vec<u8>> = spec
            .stopwords
            .iter()
            .filter(|w| !w.is_empty())
            .map(|w| w.to_ascii_lowercase().into_bytes())
            .collect();
        // An AND list that lost one of its checks cannot be decided as written: dropping it only
        // redacts more.
        if regexes.len() != spec.regexes.len() && spec.match_all {
            return None;
        }
        (!regexes.is_empty() || !stopwords.is_empty()).then_some(Self {
            regexes,
            target: spec.target,
            stopwords,
            match_all: spec.match_all,
        })
    }

    fn allows(&self, secret: &[u8], whole: &[u8], line: &[u8]) -> bool {
        let target = match self.target {
            AllowlistTarget::Secret => secret,
            AllowlistTarget::Match => whole,
            AllowlistTarget::Line => line,
        };
        let mut checks = [None, None];
        if !self.regexes.is_empty() {
            checks[0] = Some(self.regexes.iter().any(|r| r.is_match(target)));
        }
        if !self.stopwords.is_empty() {
            let lower = secret.to_ascii_lowercase();
            checks[1] = Some(
                self.stopwords
                    .iter()
                    .any(|w| memchr::memmem::find(&lower, w).is_some()),
            );
        }
        let mut present = checks.iter().flatten();
        if self.match_all {
            present.all(|&c| c)
        } else {
            present.any(|&c| c)
        }
    }
}

struct Rule {
    id: String,
    re: Regex,
    /// The expression has capture groups.
    groups: bool,
    secret_group: usize,
    entropy: f64,
    /// gitleaks: a `generic*` rule with an entropy bound also needs a digit in the secret.
    generic: bool,
    allow: Vec<Allow>,
    /// Indices of the global allowlists that apply to this rule.
    global: Vec<usize>,
}

/// The compiled imported rules of one snapshot, shared by every redaction core built from it.
pub struct ImportedRules {
    rules: Vec<Rule>,
    global: Vec<Allow>,
    /// Keywords of every gated rule, and per keyword the rules it opens.
    keywords: Option<AhoCorasick>,
    keyword_rules: Vec<Vec<usize>>,
    /// Rules without keywords, run over every text.
    ungated: Vec<usize>,
    skipped: Vec<SkippedRule>,
    /// Hash of the specs, so two configurations compare equal when they hold the same rules.
    fingerprint: [u8; 32],
}

impl PartialEq for ImportedRules {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
    }
}

impl fmt::Debug for ImportedRules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportedRules")
            .field("loaded", &self.rules.len())
            .field("skipped", &self.skipped.len())
            .finish_non_exhaustive()
    }
}

/// Why `pattern` cannot be compiled, in words a user acts on.
fn syntax_reason(pattern: &str) -> Option<String> {
    use regex_syntax::ast::ErrorKind;
    let e = regex_syntax::ast::parse::Parser::new()
        .parse(pattern)
        .err()?;
    Some(match e.kind() {
        ErrorKind::UnsupportedLookAround => {
            "lookaround ((?=, (?!, (?<=, (?<!) is not supported".to_owned()
        }
        ErrorKind::UnsupportedBackreference => {
            "backreferences and octal escapes are not supported".to_owned()
        }
        k => format!("unsupported syntax: {k}"),
    })
}

/// Compiles `pattern` in bytes mode, ASCII classes first (Go's `\w`, `\d`, `\s` and `\b` are
/// ASCII), Unicode where the pattern needs it.
fn compile(pattern: &str) -> Result<Regex, String> {
    if let Some(why) = syntax_reason(pattern) {
        return Err(why);
    }
    let build = |p: &str| {
        RegexBuilder::new(p)
            .size_limit(IMPORTED_SIZE_LIMIT)
            .dfa_size_limit(DFA_SIZE_LIMIT)
            .build()
    };
    let r = match build(&format!("(?-u:{pattern})")) {
        Err(regex::Error::Syntax(_)) => build(pattern),
        r => r,
    };
    r.map_err(|e| match e {
        regex::Error::CompiledTooBig(n) => {
            format!("regular expression too large (compiled size over {n} bytes)")
        }
        regex::Error::Syntax(_) => "unsupported syntax".to_owned(),
        _ => "does not compile".to_owned(),
    })
}

impl ImportedRules {
    /// Compiles `rules` and the global allowlists `global`. A rule that does not compile is
    /// skipped and listed in [`Self::skipped`]; this never fails.
    pub fn compile(rules: Vec<ImportedRuleSpec>, global: &[AllowlistSpec]) -> Self {
        let mut h = blake3::Hasher::new();
        let mut put = |s: &[u8]| {
            h.update(&(s.len() as u64).to_le_bytes());
            h.update(s);
        };
        let put_allow = |put: &mut dyn FnMut(&[u8]), a: &AllowlistSpec| {
            for r in &a.regexes {
                put(r.as_bytes());
            }
            put(&[a.target as u8, u8::from(a.match_all)]);
            for w in a.stopwords.iter().chain(&a.rules) {
                put(w.as_bytes());
            }
        };
        for r in &rules {
            put(r.id.as_bytes());
            put(r.regex.as_bytes());
            put(&r.secret_group.to_le_bytes());
            put(&r.entropy.to_le_bytes());
            for k in &r.keywords {
                put(k.as_bytes());
            }
            for a in &r.allowlists {
                put_allow(&mut put, a);
            }
            put(b"\0rule");
        }
        for a in global {
            put_allow(&mut put, a);
        }
        let fingerprint = *h.finalize().as_bytes();

        // Global allowlists that still check something, and the rules each applies to.
        let mut global_allow = Vec::new();
        let mut global_rules: Vec<&[String]> = Vec::new();
        for a in global {
            if let Some(c) = Allow::compile(a) {
                global_allow.push(c);
                global_rules.push(&a.rules);
            }
        }
        let mut compiled = Vec::with_capacity(rules.len());
        let mut skipped = Vec::new();
        for spec in rules {
            match compile(&spec.regex) {
                Ok(re) => {
                    let groups = re.captures_len() > 1;
                    if spec.secret_group as usize >= re.captures_len() && spec.secret_group > 0 {
                        skipped.push(SkippedRule {
                            id: spec.id,
                            reason: format!(
                                "secret group {} does not exist in the regex",
                                spec.secret_group
                            ),
                        });
                        continue;
                    }
                    compiled.push((
                        spec.keywords,
                        Rule {
                            generic: spec.id.starts_with("generic") && spec.entropy > 0.0,
                            global: global_rules
                                .iter()
                                .enumerate()
                                .filter(|(_, ids)| ids.is_empty() || ids.contains(&spec.id))
                                .map(|(k, _)| k)
                                .collect(),
                            allow: spec.allowlists.iter().filter_map(Allow::compile).collect(),
                            id: spec.id,
                            re,
                            groups,
                            secret_group: spec.secret_group as usize,
                            entropy: spec.entropy,
                        },
                    ));
                }
                Err(reason) => skipped.push(SkippedRule {
                    id: spec.id,
                    reason,
                }),
            }
        }
        let mut words: Vec<String> = Vec::new();
        let mut keyword_rules: Vec<Vec<usize>> = Vec::new();
        let mut ungated = Vec::new();
        let mut out = Vec::with_capacity(compiled.len());
        for (i, (keywords, rule)) in compiled.into_iter().enumerate() {
            let keywords: Vec<String> = keywords
                .into_iter()
                .filter(|k| !k.is_empty())
                .map(|k| k.to_ascii_lowercase())
                .collect();
            if keywords.is_empty() {
                ungated.push(i);
            }
            for k in keywords {
                if let Some(p) = words.iter().position(|w| *w == k) {
                    keyword_rules[p].push(i);
                } else {
                    words.push(k);
                    keyword_rules.push(vec![i]);
                }
            }
            out.push(rule);
        }
        let keywords = if words.is_empty() {
            None
        } else {
            AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::Standard)
                .build(&words)
                .ok()
        };
        // Without the automaton (it cannot fail for these sizes), every rule runs ungated.
        if keywords.is_none() && !words.is_empty() {
            ungated = (0..out.len()).collect();
        }
        Self {
            rules: out,
            global: global_allow,
            keywords,
            keyword_rules,
            ungated,
            skipped,
            fingerprint,
        }
    }

    /// How many rules compiled.
    pub fn loaded(&self) -> usize {
        self.rules.len()
    }

    /// Ids of the compiled rules.
    pub(crate) fn ids(&self) -> impl Iterator<Item = &str> {
        self.rules.iter().map(|r| r.id.as_str())
    }

    /// Rules that did not compile, and why.
    pub fn skipped(&self) -> &[SkippedRule] {
        &self.skipped
    }

    /// Detections of the rules in `hay[from..to]`, appended to `out` in order and without
    /// overlap; leftmost first, then longest, then the rule listed first.
    pub(crate) fn scan<'s>(&'s self, hay: &[u8], from: usize, to: usize, out: &mut Vec<Found<'s>>) {
        if from >= to {
            return;
        }
        let text = &hay[from..to];
        let mut active = vec![false; self.rules.len()];
        for &i in &self.ungated {
            active[i] = true;
        }
        if let Some(ac) = &self.keywords {
            for m in ac.find_overlapping_iter(text) {
                for &i in &self.keyword_rules[m.pattern().as_usize()] {
                    active[i] = true;
                }
            }
        }
        // A placeholder already in the text (an earlier turn, resent) is opaque: rules run over
        // the runs between placeholders, so a resent conversation redacts to the same bytes.
        let mut runs: Vec<(usize, usize)> = Vec::new();
        let mut at = 0;
        for (p, ph) in crate::placeholder::find_placeholders(text) {
            if p > at {
                runs.push((at, p));
            }
            at = p + ph.len;
        }
        runs.push((at, text.len()));
        let mut found: Vec<(usize, usize, usize)> = Vec::new();
        for (k, r) in self.rules.iter().enumerate().filter(|(k, _)| active[*k]) {
            for &(a, b) in &runs {
                let run = &text[a..b];
                for m in r.re.find_iter(run) {
                    let (s, e) = if r.groups {
                        let Some(c) = r.re.captures_at(run, m.start()) else {
                            continue;
                        };
                        let g = if r.secret_group > 0 {
                            c.get(r.secret_group)
                        } else {
                            (1..c.len())
                                .filter_map(|i| c.get(i))
                                .find(|g| !g.is_empty())
                                .or_else(|| c.get(0))
                        };
                        match g {
                            Some(g) => (a + g.start(), a + g.end()),
                            None => continue,
                        }
                    } else {
                        (a + m.start(), a + m.end())
                    };
                    if s >= e || !self.keep(r, text, (s, e), (a + m.start(), a + m.end())) {
                        continue;
                    }
                    found.push((s, e, k));
                }
            }
        }
        found.sort_unstable_by_key(|&(s, e, k)| (s, std::cmp::Reverse(e), k));
        let mut last = 0;
        for (s, e, k) in found {
            if s >= last {
                last = e;
                out.push(Found {
                    start: from + s,
                    end: from + e,
                    rule: &self.rules[k].id,
                });
            }
        }
    }

    /// Whether the detection of rule `r` with secret `sec` inside match `whole` survives its
    /// entropy bound and allowlists.
    fn keep(&self, r: &Rule, text: &[u8], sec: (usize, usize), whole: (usize, usize)) -> bool {
        let secret = &text[sec.0..sec.1];
        if r.entropy > 0.0 {
            if shannon(secret) <= r.entropy {
                return false;
            }
            if r.generic && !secret.iter().any(u8::is_ascii_digit) {
                return false;
            }
        }
        if r.allow.is_empty() && r.global.is_empty() {
            return true;
        }
        let m = &text[whole.0..whole.1];
        let ls = memchr::memrchr(b'\n', &text[..whole.0]).map_or(0, |i| i + 1);
        let le = memchr::memchr(b'\n', &text[whole.1..]).map_or(text.len(), |i| whole.1 + i);
        let line = &text[ls..le];
        !r.allow
            .iter()
            .chain(r.global.iter().map(|&k| &self.global[k]))
            .any(|a| a.allows(secret, m, line))
    }
}
