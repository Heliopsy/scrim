// SPDX-License-Identifier: AGPL-3.0-only

package fsview

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The Seatbelt view (macOS). macOS has no mount namespaces, so the view
// cannot put another file at a path. It starts the agent under
// sandbox-exec(1) with a generated Seatbelt (SBPL) profile instead, the
// mechanism Claude Code and Codex use for their own sandboxes: everything
// is allowed, except reading or writing the hidden paths, and connecting to
// the Unix sockets among them. The kernel enforces the profile for the
// agent and every process it starts; a process cannot leave it.
//
// The profile matches paths, not files, so it is written to hold against
// the ways a path to a hidden file can change:
//
//   - the real path is what the kernel checks, so symbolic links are
//     resolved and the profile names the resolved path (/var is
//     /private/var, /tmp is /private/tmp) as well as the path given;
//   - /Users and the other firmlinked roots are reachable under
//     /System/Volumes/Data as well, so every rule takes that prefix too;
//   - APFS is case-insensitive by default, so letters match either case;
//   - a hidden path's parent directories up to the root cannot be renamed
//     or removed (file-write-unlink), so a hidden file cannot be moved out
//     from under its rule;
//   - a pattern with a leading ** matches anywhere on the machine, not only
//     under the home directory, so moving a project does not uncover it.
//
// Seatbelt cannot show another file at a path, so a tool profile's
// replacement is hidden rather than shown: the tool reads the profile's
// generated file through the variable the profile sets, or fails.

// ModeSeatbelt is the Seatbelt view, macOS only.
const ModeSeatbelt = "seatbelt"

// SandboxExec is sandbox-exec(1) on macOS.
const SandboxExec = "/usr/bin/sandbox-exec"

// seatbeltFile is the profile's name in the view's directory.
const seatbeltFile = "seatbelt.sb"

// dataVolume is where macOS mounts the data volume; the firmlinked roots
// (/Users, /private, /Applications, ...) are reachable below it too.
const dataVolume = "/System/Volumes/Data"

// SeatbeltInput is what a Seatbelt profile is generated from.
type SeatbeltInput struct {
	// Homes are the home directories the hide patterns and profile paths
	// are relative to (Plan.Homes).
	Homes []string
	// Hide are run.fs-view-hide patterns, in order: a ! pattern takes
	// paths an earlier pattern matched out again.
	Hide []string
	// Paths are the tool profiles' home-relative fixed paths. Each is
	// hidden, existing or not: Seatbelt cannot show the generated file.
	Paths []string
	// Entries are the plan's covered paths that exist now: hide pattern
	// matches, profile paths, scrim's own files.
	Entries []Entry
	// Deny are further absolute paths to hide, existing or not: scrim's
	// admin socket and daemon info file. A Unix socket among them cannot
	// be connected to either.
	Deny []string
	// Sockets are Unix sockets among Deny (and Entries) that may not
	// exist yet; a path that is a socket now is found without it.
	Sockets []string
}

// SeatbeltProfile generates the Seatbelt profile for a session. A pattern or
// path it cannot translate into a rule that is at least as strict as the
// namespace view is an error, never a weaker rule.
func SeatbeltProfile(in SeatbeltInput) (string, error) {
	g := sbGen{}
	g.line("(version 1)")
	g.line("; scrim run: session filesystem view (Seatbelt). Generated; see docs/run.md.")
	g.line("(allow default)")

	var homes []string
	for _, h := range in.Homes {
		if !filepath.IsAbs(h) {
			continue
		}
		for _, v := range pathVariants(h) {
			if !slices.Contains(homes, v) {
				homes = append(homes, v)
			}
		}
	}

	// 1. The hide patterns in order, matched exactly: a later ! pattern
	// allows again what an earlier one denied, as in the namespace view.
	var below []string
	var ancestors []string
	for _, raw := range in.Hide {
		neg := strings.HasPrefix(raw, "!")
		pat := strings.TrimPrefix(raw, "!")
		if err := checkPattern(pat); err != nil {
			return "", fmt.Errorf("%s %q: %w", HideOrigin, raw, err)
		}
		bases := homes
		switch {
		case strings.HasPrefix(pat, "**/"):
			// Anywhere on the machine: moving a project out of the home
			// directory must not uncover its files.
			bases = []string{""}
		case strings.HasPrefix(pat, "/"):
			bases, pat = []string{""}, strings.TrimPrefix(pat, "/")
		}
		for _, base := range bases {
			body, err := globRegex(base, pat)
			if err != nil {
				return "", fmt.Errorf("%s %q cannot be translated into a Seatbelt rule safely: %w", HideOrigin, raw, err)
			}
			exact := anchor(body) + "$"
			switch {
			case neg:
				g.rule("allow", fileOps, regexFilter(exact))
			case hasDoubleStarSeg(pat):
				// Regular files only, as the namespace view's walk: a
				// virtualenv directory named .env stays usable.
				g.rule("deny", fileOps, "(require-all "+regexFilter(exact)+" (vnode-type REGULAR-FILE))")
			default:
				g.rule("deny", fileOps, regexFilter(exact))
				below = append(below, anchor(body)+"/")
			}
			if !neg && !strings.HasPrefix(pat, "**") {
				root := base
				if root == "" {
					root = "/"
				}
				ancestors = append(ancestors, fixedAncestors(root, pat)...)
			}
		}
	}

	// 2. What is below a hidden directory, after every ! pattern: a
	// negation never uncovers the contents of a hidden directory.
	for _, re := range below {
		g.rule("deny", fileOps, regexFilter(re))
	}

	// 3. Profile paths in every home, existing or not, and the plan's
	// entries and further paths, whole: these no pattern uncovers.
	var abs []string
	for _, rel := range in.Paths {
		if err := checkPattern(rel); err != nil {
			return "", fmt.Errorf("tool profile path %q: %w", rel, err)
		}
		for _, h := range in.Homes {
			if filepath.IsAbs(h) {
				abs = append(abs, filepath.Join(h, filepath.FromSlash(rel)))
			}
		}
	}
	for _, e := range in.Entries {
		abs = append(abs, e.Target)
	}
	abs = append(abs, in.Deny...)
	var sockets []string
	for _, p := range abs {
		if !filepath.IsAbs(p) {
			continue
		}
		p = filepath.Clean(p)
		if st, err := os.Stat(p); err == nil && st.Mode()&os.ModeSocket != 0 {
			sockets = append(sockets, p)
		}
		for _, v := range pathVariants(p) {
			body, err := literalRegex(v)
			if err != nil {
				return "", fmt.Errorf("%s cannot be named in a Seatbelt rule safely: %w", p, err)
			}
			g.rule("deny", fileOps, regexFilter(anchor(body)+"(/.*)?$"))
			ancestors = append(ancestors, parents(v)...)
		}
	}
	for _, s := range in.Sockets {
		if filepath.IsAbs(s) {
			sockets = append(sockets, filepath.Clean(s))
		}
	}

	// 4. Unix sockets: connecting is a network operation, not a file one.
	seen := map[string]bool{}
	for _, s := range sockets {
		for _, v := range pathVariants(s) {
			for _, w := range []string{v, dataVolume + v} {
				if strings.HasPrefix(v, dataVolume+"/") && w != v {
					continue
				}
				if seen[w] {
					continue
				}
				seen[w] = true
				lit, err := sbString(w)
				if err != nil {
					return "", fmt.Errorf("socket %s cannot be named in a Seatbelt rule safely: %w", s, err)
				}
				g.rule("deny", "network-outbound", "(remote unix-socket (path-literal "+lit+"))")
			}
		}
	}

	// 5. The directories above a hidden path cannot be renamed or removed,
	// which would move it out from under its rule.
	slices.Sort(ancestors)
	for _, a := range slices.Compact(ancestors) {
		body, err := literalRegex(a)
		if err != nil {
			return "", fmt.Errorf("%s cannot be named in a Seatbelt rule safely: %w", a, err)
		}
		g.rule("deny", "file-write-unlink", regexFilter(anchor(body)+"$"))
	}
	return g.String(), nil
}

// fileOps are the operations denied on a hidden path: its contents, its
// metadata and extended attributes, and every change to it.
const fileOps = "file-read* file-write*"

type sbGen struct {
	strings.Builder
	seen map[string]bool
}

func (g *sbGen) line(s string) {
	g.WriteString(s)
	g.WriteByte('\n')
}

func (g *sbGen) rule(verb, ops, filter string) {
	r := "(" + verb + " " + ops + " " + filter + ")"
	if g.seen == nil {
		g.seen = map[string]bool{}
	}
	if g.seen[r] {
		return
	}
	g.seen[r] = true
	g.line(r)
}

// regexFilter is an SBPL regex filter for re, which never holds a double
// quote (literalRegex and globRegex refuse one).
func regexFilter(re string) string { return `(regex #"` + re + `")` }

// anchor anchors body at the start of the path, with the data volume's
// prefix allowed in front.
func anchor(body string) string {
	if strings.HasPrefix(body, foldLiteral(dataVolume)) {
		return "^" + body
	}
	return "^(" + foldLiteral(dataVolume) + ")?" + body
}

// pathVariants are p and its real path, when they differ, with the
// longest existing ancestor's symbolic links resolved (/var/folders/x to
// /private/var/folders/x even when x does not exist yet).
func pathVariants(p string) []string {
	p = filepath.Clean(p)
	out := []string{p}
	if r := realPathBest(p); r != p {
		out = append(out, r)
	}
	return out
}

// realPathBest resolves the symbolic links of the longest existing
// ancestor of p.
func realPathBest(p string) string {
	rest := ""
	cur := p
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			if rest == "" {
				return r
			}
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		if rest == "" {
			rest = filepath.Base(cur)
		} else {
			rest = filepath.Join(filepath.Base(cur), rest)
		}
		cur = parent
	}
}

// parents lists the directories above p, up to and excluding /.
func parents(p string) []string {
	var out []string
	for d := filepath.Dir(p); d != "/" && d != "." && d != filepath.Dir(d); d = filepath.Dir(d) {
		out = append(out, d)
	}
	return out
}

// fixedAncestors are the directories above a pattern's first wildcard
// segment, from base: what renaming would move its matches out from under
// the rule. A pattern whose first segment is a wildcard has base and its
// parents.
func fixedAncestors(base, pat string) []string {
	segs := strings.Split(pat, "/")
	dir := base
	for _, s := range segs[:len(segs)-1] {
		if strings.ContainsAny(s, `*?[\`) {
			break
		}
		dir = filepath.Join(dir, s)
	}
	if dir == "/" {
		return nil
	}
	return append([]string{dir}, parents(dir)...)
}

func hasDoubleStarSeg(pat string) bool {
	return slices.Contains(strings.Split(pat, "/"), "**")
}

// globRegex translates a run.fs-view-hide pattern, relative to base (an
// absolute directory, or "" for the root: an absolute pattern, or one with
// a leading ** that matches anywhere), into the body of a Seatbelt regex: each segment is a
// path.Match pattern (* and ? never match /), and a ** segment matches any
// number of directories, none included. Letters match either case. What it
// cannot translate exactly is an error.
func globRegex(base, pat string) (string, error) {
	var b strings.Builder
	if base != "" {
		lit, err := literalRegex(filepath.Clean(base))
		if err != nil {
			return "", err
		}
		b.WriteString(lit)
	}
	segs := strings.Split(pat, "/")
	for i, seg := range segs {
		switch {
		case seg == "**":
			b.WriteString("(/.*)?")
		case strings.Contains(seg, "**"):
			return "", errors.New("** must be a whole path segment")
		case seg == "" || seg == "." || seg == "..":
			if i == len(segs)-1 && seg == "" {
				continue // a trailing slash
			}
			return "", fmt.Errorf("segment %q", seg)
		default:
			r, err := segmentRegex(seg)
			if err != nil {
				return "", err
			}
			b.WriteString("/")
			b.WriteString(r)
		}
	}
	return b.String(), nil
}

// segmentRegex translates one path.Match segment.
func segmentRegex(seg string) (string, error) {
	var b strings.Builder
	rs := []rune(seg)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch c {
		case '*':
			b.WriteString("[^/]*")
		case '?':
			b.WriteString("[^/]")
		case '\\':
			i++
			if i >= len(rs) {
				return "", errors.New("trailing backslash")
			}
			s, err := foldRune(rs[i])
			if err != nil {
				return "", err
			}
			b.WriteString(s)
		case '[':
			end := -1
			for j := i + 1; j < len(rs); j++ {
				if rs[j] == ']' && j > i+1 && (j != i+2 || rs[i+1] != '^') {
					end = j
					break
				}
			}
			if end < 0 {
				return "", errors.New("unterminated character class")
			}
			cls, err := classRegex(rs[i+1 : end])
			if err != nil {
				return "", err
			}
			b.WriteString(cls)
			i = end
		default:
			s, err := foldRune(c)
			if err != nil {
				return "", err
			}
			b.WriteString(s)
		}
	}
	return b.String(), nil
}

// classRegex translates the inside of a path.Match character class. Members
// are letters, digits and a few punctuation characters, or ranges of
// letters or digits; anything else is refused rather than guessed.
func classRegex(in []rune) (string, error) {
	neg := len(in) > 0 && in[0] == '^'
	if neg {
		in = in[1:]
	}
	if len(in) == 0 {
		return "", errors.New("empty character class")
	}
	var b strings.Builder
	b.WriteString("[")
	if neg {
		b.WriteString("^")
	}
	for i := 0; i < len(in); i++ {
		lo := in[i]
		if !classMember(lo) {
			return "", fmt.Errorf("character class member %q", lo)
		}
		if i+2 < len(in) && in[i+1] == '-' {
			hi := in[i+2]
			if !classMember(hi) || hi < lo || !sameKind(lo, hi) {
				return "", fmt.Errorf("character class range %q-%q", lo, hi)
			}
			b.WriteString(string(lo) + "-" + string(hi))
			if isLetter(lo) {
				b.WriteString(string(swapCase(lo)) + "-" + string(swapCase(hi)))
			}
			i += 2
			continue
		}
		if lo == '-' {
			return "", errors.New("character class member '-'")
		}
		b.WriteRune(lo)
		if isLetter(lo) {
			b.WriteRune(swapCase(lo))
		}
	}
	if neg {
		b.WriteString("/")
	}
	b.WriteString("]")
	return b.String(), nil
}

func classMember(r rune) bool {
	return isLetter(r) || (r >= '0' && r <= '9') || strings.ContainsRune("._~@+,=%#!: ", r)
}

func sameKind(a, b rune) bool {
	switch {
	case a >= 'a' && a <= 'z':
		return b >= 'a' && b <= 'z'
	case a >= 'A' && a <= 'Z':
		return b >= 'A' && b <= 'Z'
	case a >= '0' && a <= '9':
		return b >= '0' && b <= '9'
	}
	return false
}

func isLetter(r rune) bool { return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') }

func swapCase(r rune) rune {
	switch {
	case r >= 'a' && r <= 'z':
		return r - 'a' + 'A'
	case r >= 'A' && r <= 'Z':
		return r - 'A' + 'a'
	}
	return r
}

// literalRegex is an absolute path as a regex body that matches it, and
// only it, in either case.
func literalRegex(p string) (string, error) {
	if !strings.HasPrefix(p, "/") {
		return "", errors.New("not an absolute path")
	}
	var b strings.Builder
	for _, r := range p {
		s, err := foldRune(r)
		if err != nil {
			return "", err
		}
		b.WriteString(s)
	}
	return b.String(), nil
}

// foldLiteral is literalRegex for a constant known to translate.
func foldLiteral(p string) string {
	s, _ := literalRegex(p)
	return s
}

// foldRune is one literal character as regex: a letter in either case,
// a regex metacharacter in a bracket expression, others as themselves.
// Characters that cannot be written safely inside an SBPL #"..." string or
// a bracket expression are refused.
func foldRune(r rune) (string, error) {
	switch {
	case isLetter(r):
		return "[" + string(r) + string(swapCase(r)) + "]", nil
	case r < 0x20 || r == 0x7f:
		return "", fmt.Errorf("control character %q", r)
	case r == '"' || r == '\\' || r == ']' || r == '^':
		return "", fmt.Errorf("character %q", r)
	case strings.ContainsRune(".+*?()|{}$[", r):
		return "[" + string(r) + "]", nil
	}
	return string(r), nil
}

// sbString is s as an SBPL string literal.
func sbString(s string) (string, error) {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' {
			return "", fmt.Errorf("character %q", r)
		}
	}
	return `"` + s + `"`, nil
}

// SeatbeltProfilePath is where [Plan.WriteSeatbelt] writes the profile.
func (p *Plan) SeatbeltProfilePath() string { return filepath.Join(p.dir, seatbeltFile) }

// WriteSeatbelt writes the session's Seatbelt profile into the view's
// directory, removed with the session directory.
func (p *Plan) WriteSeatbelt(profile string) (string, error) {
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		return "", err
	}
	path := p.SeatbeltProfilePath()
	if err := os.WriteFile(path, []byte(profile), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// SeatbeltArgs are the command line that starts args under the profile at
// profile: sandbox-exec applies it and executes the agent in place, so the
// agent keeps sandbox-exec's process ID.
func SeatbeltArgs(profile, path string, args []string) (string, []string) {
	out := append([]string{"sandbox-exec", "-f", profile, path}, args[1:]...)
	return SandboxExec, out
}
