// SPDX-License-Identifier: AGPL-3.0-only

package projectscan

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Overlay copies (specs/credential-injection "Project file overlay"): `scrim
// run` shows the agent a copy of each project file with secret values in it,
// identical to the file as scanned except that every value is replaced by a
// placeholder. [Result.Render] writes that copy from the bytes the scan read
// (Options.KeepContent), so the copy and the registered values always come
// from the same version of the file. [Fit] picks the placeholder form the
// value's place in the file can hold.

// ErrNoContent is returned by [Result.Render] for a file the scan did not
// keep.
var ErrNoContent = errors.New("projectscan: the file's content was not kept (Options.KeepContent)")

// ErrUnparsed is returned by [Result.Render] for a file the scan could not
// read confidently: it is hidden, not copied.
var ErrUnparsed = errors.New("projectscan: the file could not be parsed confidently")

// FilesWithFindings returns the scanned files that hold at least one finding, in scan
// order.
func (r *Result) FilesWithFindings() []string {
	var out []string
	for _, f := range r.Findings {
		if (len(out) == 0 || out[len(out)-1] != f.File) &&
			!slices.ContainsFunc(r.Unparsed, func(u Unparsed) bool { return u.File == f.File }) {
			out = append(out, f.File)
		}
	}
	return out
}

// Render returns file's bytes as scanned with every finding's value replaced
// by the text place returns for it. place gets the finding the application
// reads: the decoded twin of a double-quoted value with escapes, otherwise
// the value as written. Everything else, comments, quotes, `export`, the
// rest of a URL around its password, line endings, stays byte for byte. If
// place fails for any finding, Render fails and returns nothing: a copy
// never holds a value it was meant to replace.
func (r *Result) Render(file string, place func(Finding) (string, error)) ([]byte, error) {
	c, ok := r.content[file]
	if !ok {
		return nil, ErrNoContent
	}
	if slices.ContainsFunc(r.Unparsed, func(u Unparsed) bool { return u.File == file }) {
		return nil, ErrUnparsed
	}
	type repl struct {
		start, end int
		text       string
	}
	var repls []repl
	twins := map[[2]int]Finding{}
	for _, f := range r.Findings {
		if f.File == file && f.decoded {
			twins[[2]int{f.start, f.end}] = f
		}
	}
	for _, f := range r.Findings {
		if f.File != file || f.decoded {
			continue
		}
		if f.mask {
			repls = append(repls, repl{start: f.start, end: f.end, text: strings.Repeat("*", f.end-f.start)})
			continue
		}
		use := f
		if t, ok := twins[[2]int{f.start, f.end}]; ok {
			use = t
		}
		text, err := place(use)
		if err != nil {
			return nil, fmt.Errorf("%s:%d %s: %w", f.File, f.Line, f.Key, err)
		}
		repls = append(repls, repl{start: f.start, end: f.end, text: text})
	}
	sort.Slice(repls, func(i, j int) bool { return repls[i].start < repls[j].start })
	var out []byte
	err := c.Expose(func(b []byte) error {
		out = make([]byte, 0, len(b)+64*len(repls))
		pos := 0
		for _, rp := range repls {
			if rp.start < pos || rp.end > len(b) {
				return ErrChanged
			}
			out = append(out, b[pos:rp.start]...)
			out = append(out, rp.text...)
			pos = rp.end
		}
		out = append(out, b[pos:]...)
		return nil
	})
	if err != nil {
		clear(out)
		return nil, err
	}
	return out, nil
}

// Fit returns the placeholder to write in place of f's value: shaped (the
// format-preserving form, empty when the value has none) when its
// characters are safe where the value stands, otherwise bracket (the
// generated `⟦scrim:...⟧` form). A URL password gets the bracket form
// percent-encoded when the shaped one is not made of URL-safe characters,
// so the URL still parses; the tool proxy resolves both forms.
func Fit(f Finding, shaped, bracket string) string {
	if f.inURL {
		if shaped != "" && only(shaped, unreserved) {
			return shaped
		}
		return percentEncode(bracket)
	}
	if shaped == "" || !only(shaped, plainSafe) {
		return bracket
	}
	return shaped
}

// InURL reports whether f is the password of a URL.
func (f Finding) InURL() bool { return f.inURL }

const (
	alnum      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	unreserved = alnum + "-._~"
	// plainSafe holds no quote, backslash, `$`, `#`, whitespace or YAML
	// flow character, so a value of these characters means the same quoted
	// or not in every format the scan reads.
	plainSafe = alnum + "-._~+/=:"
)

func only(s, set string) bool {
	for i := range len(s) {
		if strings.IndexByte(set, s[i]) < 0 {
			return false
		}
	}
	return true
}

// percentEncode escapes every byte outside the unreserved set with upper-case
// hex, as the tool proxy's percent form of a placeholder does.
func percentEncode(s string) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if strings.IndexByte(unreserved, c) >= 0 {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}
