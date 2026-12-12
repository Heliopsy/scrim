// SPDX-License-Identifier: AGPL-3.0-only

package fsview

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/heliopsy/scrim/internal/projectscan"
)

// Absolute hide patterns and the working directory's ancestors
// (specs/credential-injection "Hide patterns at absolute paths", "Ancestor
// directories are always checked").

// checkAbsolute validates an absolute run.fs-view-hide pattern. A pattern
// with ** is walked from its literal prefix, the segments before the first
// one with a wildcard, which must name a directory below /: /** or /*/**
// would walk the whole filesystem.
func checkAbsolute(p string) error {
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	switch {
	case strings.Trim(p, "*/") == "":
		return errors.New("must name files, not the whole filesystem")
	case slices.Contains(segs, "..") || slices.Contains(segs, "."):
		return errors.New("must be a clean absolute path")
	case slices.ContainsFunc(segs, func(seg string) bool { return strings.Contains(seg, "**") && seg != "**" }):
		return errors.New("** must be a whole path segment")
	}
	if hasDoubleStar(p) && walkRoot(p) == "/" {
		return errors.New("a ** pattern needs a directory before its first wildcard, for example /srv/**/.env; /** would walk the whole filesystem")
	}
	for _, seg := range segs {
		if _, err := filepath.Match(seg, ""); err != nil {
			return err
		}
	}
	return nil
}

// walkRoot is the literal directory an absolute pattern starts in.
func walkRoot(p string) string {
	root := "/"
	for seg := range strings.SplitSeq(strings.TrimPrefix(p, "/"), "/") {
		if strings.ContainsAny(seg, "*?[\\") {
			break
		}
		root = filepath.Join(root, seg)
	}
	if root == filepath.Clean(p) {
		root = filepath.Dir(root)
	}
	return root
}

// absoluteEntries returns the hidden entries with absolute targets: matches
// of absolute run.fs-view-hide patterns (** ones walked from their literal
// prefix, bounded like the home walk), the dotenv and matching files in the
// working directory and every directory above it, and files, the
// unparsable project files. bound says where a walk stopped early.
func absoluteEntries(patterns []string, workDir string, homes, files []string) ([]Entry, string, error) {
	var pos, neg []string
	for _, pat := range patterns {
		raw := strings.TrimPrefix(pat, "!")
		if err := checkPattern(raw); err != nil {
			return nil, "", err
		}
		if strings.HasPrefix(pat, "!") {
			neg = append(neg, raw)
		} else {
			pos = append(pos, raw)
		}
	}
	excluded := func(abs string) bool {
		for _, n := range neg {
			if strings.HasPrefix(n, "/") && matchPath(strings.TrimPrefix(n, "/"), strings.TrimPrefix(abs, "/")) {
				return true
			}
			if strings.HasPrefix(n, "**/") && matchPath(n, strings.TrimPrefix(abs, "/")) {
				return true
			}
			for _, h := range homes {
				if rel, ok := under(h, abs); ok && matchPath(n, rel) {
					return true
				}
			}
		}
		return false
	}
	found := map[string]string{} // target -> origin
	add := func(abs, origin string) {
		if _, ok := found[abs]; !ok && !excluded(abs) {
			found[abs] = origin
		}
	}
	var bound string
	for _, pat := range pos {
		if !strings.HasPrefix(pat, "/") {
			continue
		}
		if !hasDoubleStar(pat) {
			matches, err := filepath.Glob(pat)
			if err != nil {
				return nil, "", err
			}
			for _, m := range matches {
				add(m, HideOrigin)
			}
			continue
		}
		root := walkRoot(pat)
		rels, b := walkTree(root, []string{relTo(root, pat)}, false)
		if b != "" && bound == "" {
			bound = b + " (walking " + root + ")"
		}
		for _, r := range rels {
			add(filepath.Join(root, filepath.FromSlash(r)), HideOrigin)
		}
	}
	if workDir != "" && filepath.IsAbs(workDir) {
		for d := filepath.Clean(workDir); ; d = filepath.Dir(d) {
			des, err := os.ReadDir(d)
			if err == nil {
				for _, de := range des {
					abs := filepath.Join(d, de.Name())
					if de.Type()&os.ModeSymlink != 0 {
						// A link is hidden by the file it leads to.
						if st, err := os.Stat(abs); err != nil || !st.Mode().IsRegular() {
							continue
						}
					} else if !de.Type().IsRegular() {
						continue
					}
					if projectscan.DotenvName(de.Name()) || matchesAny(pos, abs, homes) {
						add(abs, AncestorOrigin)
					}
				}
			}
			if d == filepath.Dir(d) {
				break
			}
		}
	}
	for _, f := range files {
		if filepath.IsAbs(f) {
			found[filepath.Clean(f)] = UnparsedOrigin // never excluded
		}
	}
	out := make([]Entry, 0, len(found))
	for t, origin := range found {
		st, err := os.Stat(t)
		if err != nil {
			continue
		}
		out = append(out, Entry{Target: t, Dir: st.IsDir(), Origin: origin})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out, bound, nil
}

// matchesAny reports whether abs matches a positive pattern: an absolute
// one, or a home-relative one for a file under a home directory.
func matchesAny(pos []string, abs string, homes []string) bool {
	for _, p := range pos {
		if strings.HasPrefix(p, "/") {
			if matchPath(strings.TrimPrefix(p, "/"), strings.TrimPrefix(abs, "/")) {
				return true
			}
			continue
		}
		for _, h := range homes {
			if rel, ok := under(h, abs); ok && matchPath(p, rel) {
				return true
			}
		}
	}
	return false
}

// under returns abs relative to dir, slash-separated, when it lies below it.
func under(dir, abs string) (string, bool) {
	rel, err := filepath.Rel(dir, abs)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

// relTo is an absolute pattern relative to its walk root.
func relTo(root, pat string) string {
	r := strings.TrimPrefix(pat, root)
	return strings.TrimPrefix(r, "/")
}

// mergeAbsolute adds the absolute entries whose real path no entry covers.
func mergeAbsolute(entries, abs []Entry) []Entry {
	out := slices.Clone(entries)
	for _, e := range abs {
		real := realPath(e.Target)
		if slices.ContainsFunc(out, func(x Entry) bool { return realPath(x.Target) == real }) {
			continue
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out
}
