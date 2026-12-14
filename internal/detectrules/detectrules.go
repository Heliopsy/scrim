// SPDX-License-Identifier: AGPL-3.0-only

// Package detectrules reads detection rules in gitleaks TOML format
// (betterleaks files are accepted) for `redaction.rules.import.*`.
//
// The data plane runs the rules over request bodies with Rust's regex crate,
// which has no lookaround or backreferences and runs in linear time. This
// package keeps what has a meaning for a request body and decides, per rule,
// whether it loads, loads partially (an extra filter was dropped, so the
// rule can only match more) or is skipped, and why. It never fails on one
// rule: a file that cannot be read or parsed is reported and the other files
// still load.
//
// Rule files hold patterns, not secrets; nothing here reads a secret value.
package detectrules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
)

// Limits on what a rule file may hold. A rule over a limit is skipped.
const (
	// MaxFileBytes is the largest rule file read.
	MaxFileBytes = 8 << 20
	// MaxRules is how many rules load across every file.
	MaxRules = 2000
	// MaxPattern is the longest regular expression, in bytes.
	MaxPattern = 4096
	// MaxProgram is the most instructions a regular expression compiles to
	// in Go's regexp/syntax. The data plane enforces its own compiled size
	// limit as well; this one rejects an expression before it gets there.
	MaxProgram = 10000
)

// Target is what an allowlist's regular expressions read.
type Target int

// Targets, as gitleaks' regexTarget names them.
const (
	TargetSecret Target = iota
	TargetMatch
	TargetLine
)

// Allowlist drops a detection it matches.
type Allowlist struct {
	Regexes   []string
	Target    Target
	Stopwords []string
	// MatchAll needs every check present to match (condition AND).
	MatchAll bool
	// Rules, on a global allowlist, are the rule ids it applies to; empty
	// for every rule.
	Rules []string
}

// Rule is one rule that loads.
type Rule struct {
	ID          string
	File        string
	Regex       string
	SecretGroup int
	Entropy     float64
	Keywords    []string
	Allowlists  []Allowlist
	// Partial lists what of the rule was dropped because it cannot be
	// expressed; each drop only makes the rule match more.
	Partial []string
}

// Skipped is a rule that does not load, and why.
type Skipped struct {
	ID     string
	File   string
	Reason string
}

// Result is what a set of rule files loads to.
type Result struct {
	Rules   []Rule
	Global  []Allowlist
	Skipped []Skipped
	// Problems are files that could not be read or parsed.
	Problems []string
	// Notes are file-level settings that were ignored.
	Notes []string
}

// Partial counts the rules that load with something dropped.
func (r Result) Partial() int {
	n := 0
	for _, x := range r.Rules {
		if len(x.Partial) > 0 {
			n++
		}
	}
	return n
}

// Summary is one line for `scrim status`: counts, never patterns.
func (r Result) Summary() string {
	s := fmt.Sprintf("%d rules imported, %d skipped, %d partial", len(r.Rules), len(r.Skipped), r.Partial())
	if len(r.Problems) > 0 {
		s += fmt.Sprintf(", %d unreadable files", len(r.Problems))
	}
	return s
}

type allowTOML struct {
	Description string   `toml:"description"`
	Condition   string   `toml:"condition"`
	Commits     []string `toml:"commits"`
	Paths       []string `toml:"paths"`
	Regexes     []string `toml:"regexes"`
	RegexTarget string   `toml:"regexTarget"`
	Stopwords   []string `toml:"stopwords"`
	TargetRules []string `toml:"targetRules"`
}

type ruleTOML struct {
	ID          string      `toml:"id"`
	Description string      `toml:"description"`
	Regex       string      `toml:"regex"`
	SecretGroup any         `toml:"secretGroup"`
	ValueGroup  any         `toml:"valueGroup"`
	Entropy     any         `toml:"entropy"`
	Keywords    []string    `toml:"keywords"`
	Path        string      `toml:"path"`
	Tags        []string    `toml:"tags"`
	Allowlist   *allowTOML  `toml:"allowlist"`
	Allowlists  []allowTOML `toml:"allowlists"`
	Required    []any       `toml:"required"`
	SkipReport  bool        `toml:"skipReport"`
	Filter      string      `toml:"filter"`
	// Betterleaks fields with no meaning for detection here: scrim never
	// contacts a provider with a found value.
	Validate    string `toml:"validate"`
	Analyze     string `toml:"analyze"`
	Revoke      string `toml:"revoke"`
	Components  any    `toml:"components"`
	Confidence  string `toml:"confidence"`
	Specificity any    `toml:"specificity"`
}

type fileTOML struct {
	Title      string `toml:"title"`
	MinVersion string `toml:"minVersion"`
	Extend     *struct {
		UseDefault    bool     `toml:"useDefault"`
		Path          string   `toml:"path"`
		URL           string   `toml:"url"`
		DisabledRules []string `toml:"disabledRules"`
	} `toml:"extend"`
	Allowlist  *allowTOML  `toml:"allowlist"`
	Allowlists []allowTOML `toml:"allowlists"`
	Prefilter  string      `toml:"prefilter"`
	Filter     string      `toml:"filter"`
	Rules      []ruleTOML  `toml:"rules"`
}

// parsed is one file's contribution, cached by path, size and time.
type parsed struct {
	size    int64
	mod     time.Time
	rules   []Rule
	global  []Allowlist
	skipped []Skipped
	notes   []string
	problem string
}

var (
	cacheMu sync.Mutex
	cache   = map[string]*parsed{}
)

// Load reads the rule files in order. Rule ids are unique across them: a
// later rule with an id already loaded is skipped. Files are parsed again
// only when their size or modification time changed.
func Load(paths []string) Result {
	var r Result
	ids := map[string]string{}
	for _, p := range paths {
		f := parseCached(p)
		if f.problem != "" {
			r.Problems = append(r.Problems, f.problem)
			continue
		}
		r.Notes = append(r.Notes, f.notes...)
		r.Skipped = append(r.Skipped, f.skipped...)
		r.Global = append(r.Global, f.global...)
		for _, x := range f.rules {
			if first, ok := ids[x.ID]; ok {
				r.Skipped = append(r.Skipped, Skipped{ID: x.ID, File: p, Reason: "duplicate id (first loaded from " + first + ")"})
				continue
			}
			if len(r.Rules) >= MaxRules {
				r.Skipped = append(r.Skipped, Skipped{ID: x.ID, File: p, Reason: fmt.Sprintf("more than %d rules", MaxRules)})
				continue
			}
			ids[x.ID] = p
			r.Rules = append(r.Rules, x)
		}
	}
	return r
}

func parseCached(path string) *parsed {
	fi, err := os.Stat(path)
	if err != nil {
		return &parsed{problem: fmt.Sprintf("%s: %v", path, describe(err))}
	}
	cacheMu.Lock()
	c := cache[path]
	cacheMu.Unlock()
	if c != nil && c.size == fi.Size() && c.mod.Equal(fi.ModTime()) {
		return c
	}
	p := parseFile(path)
	p.size, p.mod = fi.Size(), fi.ModTime()
	cacheMu.Lock()
	cache[path] = p
	cacheMu.Unlock()
	return p
}

func describe(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

func parseFile(path string) *parsed {
	f, err := os.Open(path) //nolint:gosec // a path the operator configured
	if err != nil {
		return &parsed{problem: fmt.Sprintf("%s: %v", path, describe(err))}
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return &parsed{problem: fmt.Sprintf("%s: %v", path, describe(err))}
	}
	if len(data) > MaxFileBytes {
		return &parsed{problem: fmt.Sprintf("%s: larger than %d bytes", path, MaxFileBytes)}
	}
	return parse(data, path)
}

// parse reads one rule file's bytes; file names the file in reasons.
func parse(data []byte, file string) *parsed {
	var doc fileTOML
	md, err := toml.NewDecoder(bytes.NewReader(data)).Decode(&doc)
	if err != nil {
		// The parse error names a line and column, never more of the file.
		var pe toml.ParseError
		if errors.As(err, &pe) {
			return &parsed{problem: fmt.Sprintf("%s: not valid TOML (line %d)", file, pe.Position.Line)}
		}
		return &parsed{problem: fmt.Sprintf("%s: %v", file, err)}
	}
	out := &parsed{}
	if keys := md.Undecoded(); len(keys) > 0 {
		seen := map[string]bool{}
		var names []string
		for _, k := range keys {
			// Fields kept as any (betterleaks components, gitleaks
			// required) are read for their presence only.
			if slices.Contains(k, "components") || slices.Contains(k, "required") {
				continue
			}
			n := k[len(k)-1]
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
		if len(names) > 0 {
			out.notes = append(out.notes, fmt.Sprintf("%s: ignored unknown keys: %s", file, strings.Join(names, ", ")))
		}
	}
	if doc.Extend != nil {
		out.notes = append(out.notes, file+": [extend] is not followed; list every file to load in redaction.rules.import.files"+
			" (the gitleaks default rules are not built in: download config/gitleaks.toml and list it)")
	}
	if strings.TrimSpace(doc.Prefilter) != "" && !pathsOnly(doc.Prefilter) {
		out.notes = append(out.notes, file+": the global prefilter is ignored")
	}
	if doc.Allowlist != nil {
		if a, ok, _ := allowlist(*doc.Allowlist, true); ok {
			out.global = append(out.global, a)
		}
	}
	for _, x := range doc.Allowlists {
		if a, ok, _ := allowlist(x, true); ok {
			out.global = append(out.global, a)
		}
	}
	if f := strings.TrimSpace(doc.Filter); f != "" {
		_, al, dropped := parseFilter(f)
		out.global = append(out.global, al...)
		if len(dropped) > 0 {
			out.notes = append(out.notes, file+": global filter partly ignored: "+strings.Join(dropped, "; "))
		}
	}
	for _, x := range doc.Rules {
		r, reason := rule(x, file)
		if reason != "" {
			out.skipped = append(out.skipped, Skipped{ID: x.ID, File: file, Reason: reason})
			continue
		}
		out.rules = append(out.rules, r)
	}
	return out
}

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case nil:
		return 0, true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}

// rule converts one rule, or says why it is skipped.
func rule(x ruleTOML, file string) (Rule, string) {
	switch {
	case strings.TrimSpace(x.ID) == "":
		return Rule{}, "no id"
	case x.SkipReport:
		return Rule{}, "skipReport: used only as a component of other rules"
	case x.Regex == "" && x.Path != "":
		return Rule{}, "path-only rule: a request has no file path"
	case x.Regex == "":
		return Rule{}, "no regex"
	case x.Path != "":
		return Rule{}, "limited to a file path (path), which a request does not have"
	}
	if why := CheckRegex(x.Regex); why != "" {
		return Rule{}, why
	}
	r := Rule{ID: x.ID, File: file, Regex: x.Regex}
	sg, ok1 := number(x.SecretGroup)
	vg, ok2 := number(x.ValueGroup)
	en, ok3 := number(x.Entropy)
	if !ok1 || !ok2 || !ok3 || sg < 0 || vg < 0 || en < 0 || en > 8 || math.IsNaN(en) {
		return Rule{}, "secretGroup, valueGroup or entropy is not a valid number"
	}
	r.SecretGroup = int(max(sg, vg))
	r.Entropy = en
	if groups := captureCount(x.Regex); r.SecretGroup > groups {
		return Rule{}, fmt.Sprintf("secret group %d does not exist (the regex has %d)", r.SecretGroup, groups)
	}
	for _, k := range x.Keywords {
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			r.Keywords = append(r.Keywords, k)
		}
	}
	var lists []allowTOML
	if x.Allowlist != nil {
		lists = append(lists, *x.Allowlist)
	}
	lists = append(lists, x.Allowlists...)
	for _, l := range lists {
		a, ok, partial := allowlist(l, false)
		r.Partial = append(r.Partial, partial...)
		if ok {
			r.Allowlists = append(r.Allowlists, a)
		}
	}
	if f := strings.TrimSpace(x.Filter); f != "" {
		e, al, dropped := parseFilter(f)
		r.Entropy = max(r.Entropy, e)
		r.Allowlists = append(r.Allowlists, al...)
		r.Partial = append(r.Partial, dropped...)
	}
	if len(x.Required) > 0 {
		r.Partial = append(r.Partial, "required (composite) rules are not checked: the rule matches alone")
	}
	return r, ""
}

func captureCount(p string) int {
	re, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return 0
	}
	return re.MaxCap()
}

// allowlist converts a gitleaks allowlist. ok is false when it can never
// match a request (an AND list with paths or commits) or checks nothing a
// request has; partial lists regexes dropped as unsupported.
func allowlist(a allowTOML, global bool) (Allowlist, bool, []string) {
	out := Allowlist{MatchAll: strings.EqualFold(strings.TrimSpace(a.Condition), "AND")}
	if global {
		out.Rules = a.TargetRules
	}
	if out.MatchAll && (len(a.Paths) > 0 || len(a.Commits) > 0) {
		return out, false, nil
	}
	switch strings.ToLower(a.RegexTarget) {
	case "", "secret":
		out.Target = TargetSecret
	case "match":
		out.Target = TargetMatch
	case "line":
		out.Target = TargetLine
	default:
		return out, false, []string{"allowlist with unknown regexTarget " + a.RegexTarget + " dropped"}
	}
	var partial []string
	for _, re := range a.Regexes {
		if why := CheckRegex(re); why != "" {
			partial = append(partial, "allowlist regex dropped: "+why)
			if out.MatchAll {
				return out, false, partial
			}
			continue
		}
		out.Regexes = append(out.Regexes, re)
	}
	for _, w := range a.Stopwords {
		if w != "" {
			out.Stopwords = append(out.Stopwords, w)
		}
	}
	return out, len(out.Regexes) > 0 || len(out.Stopwords) > 0, partial
}

// lookaround finds `(?=`, `(?!`, `(?<=` and `(?<!` outside escapes.
var lookaround = regexp.MustCompile(`\(\?<?[=!]`)

// CheckRegex returns why the data plane cannot run p, or "".
func CheckRegex(p string) string {
	if len(p) > MaxPattern {
		return fmt.Sprintf("regex longer than %d bytes", MaxPattern)
	}
	if why := rustOnly(p); why != "" {
		return why
	}
	re, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		var se *syntax.Error
		if errors.As(err, &se) {
			switch {
			case lookaround.MatchString(se.Expr):
				return "lookaround ((?=, (?!, (?<=, (?<!) is not supported"
			case se.Code == syntax.ErrInvalidEscape && len(se.Expr) == 2 && se.Expr[1] >= '1' && se.Expr[1] <= '9':
				return "backreferences are not supported"
			case se.Code == syntax.ErrInvalidRepeatSize || se.Code == syntax.ErrLarge || se.Code == syntax.ErrNestingDepth:
				return "regex too large: " + string(se.Code)
			}
			return "unsupported syntax: " + string(se.Code)
		}
		return "unsupported syntax"
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil || len(prog.Inst) > MaxProgram {
		return fmt.Sprintf("regex too large (compiles to more than %d instructions)", MaxProgram)
	}
	return ""
}

// rustOnly finds Go syntax Rust's regex crate rejects: `\Q...\E`, `\C` and
// octal escapes.
func rustOnly(p string) string {
	for i := 0; i+1 < len(p); i++ {
		if p[i] != '\\' {
			continue
		}
		switch c := p[i+1]; {
		case c == 'Q':
			return `\Q...\E quoting is not supported`
		case c == 'C':
			return `\C is not supported`
		case c >= '0' && c <= '7':
			return "backreferences and octal escapes are not supported"
		}
		i++
	}
	return ""
}

// pathsOnly reports whether a betterleaks expression only reads the path.
func pathsOnly(expr string) bool {
	return strings.Contains(expr, `attributes["path"]`) && !strings.Contains(expr, "finding[")
}
