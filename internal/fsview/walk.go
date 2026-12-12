// SPDX-License-Identifier: AGPL-3.0-only

package fsview

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Bounds of the walk of the home directory for run.fs-view-hide patterns
// with a ** segment (specs/credential-injection "Home-wide hide patterns").
// A home directory bigger than this is walked up to the bound, and scrim run
// says where it stopped.
const (
	// WalkMaxDepth is the deepest directory level below home walked.
	WalkMaxDepth = 8
	// WalkMaxEntries bounds the directory entries visited.
	WalkMaxEntries = 200000
	// WalkMaxMatches bounds the files a walk returns.
	WalkMaxMatches = 2000
	// WalkMaxTime bounds the walk's duration.
	WalkMaxTime = 3 * time.Second
)

// walkSkipNames are directories never descended into below home, outside
// the project roots: version control, dependencies, build output and caches.
// .worktrees is walked: a git worktree there is a project, with its own
// .env.
var walkSkipNames = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "vendor": true, ".terraform": true,
	"target": true, "dist": true, "build": true, ".venv": true, "venv": true, "__pycache__": true,
	".cache": true, ".next": true, ".tox": true, ".gradle": true, ".idea": true,
}

// rootSkipNames are the directories skipped inside a project root (the
// working directory's repository and its worktrees): version control,
// dependencies and compiler caches, large trees that hold no copy of the
// project's .env. Build output (build, dist), vendored trees and .worktrees
// are walked there: a build can copy the .env.
var rootSkipNames = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "target": true, ".venv": true, "venv": true,
	"__pycache__": true, ".terraform": true, ".gradle": true, ".tox": true, ".cache": true,
}

// walkSkipHome are home-relative directories that hold no project and can
// be very large.
var walkSkipHome = map[string]bool{
	".local/share/containers": true, ".local/share/Trash": true, ".npm": true, ".rustup": true,
	".cargo/registry": true, "go/pkg": true, "snap": true, ".m2": true, ".var": true,
	".asdf": true, ".pub-cache": true, ".dartServer": true, ".vscode/extensions": true,
	".vscode-server": true, ".mozilla": true, ".librewolf": true, ".config/google-chrome": true,
	".config/chromium": true, ".config/BraveSoftware": true, ".config/Code": true,
	".local/share/Steam": true, ".local/share/flatpak": true, ".nvm": true, ".pyenv": true,
	".sdkman": true, ".gem": true, ".cpan": true, ".gradle": true, ".android": true,
}

// walkClock is the walk's clock and walkEntries its entry bound; tests
// replace them.
var (
	walkClock   = time.Now
	walkEntries = WalkMaxEntries
)

// hasDoubleStar reports whether a pattern has a ** segment.
func hasDoubleStar(pat string) bool {
	for seg := range strings.SplitSeq(pat, "/") {
		if seg == "**" {
			return true
		}
	}
	return false
}

// matchPath matches a home-relative, slash-separated path against a pattern
// whose segments are path.Match patterns or **, which matches any number of
// segments, none included.
func matchPath(pat, rel string) bool {
	return matchSegs(strings.Split(pat, "/"), strings.Split(rel, "/"))
}

func matchSegs(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for i := 0; i <= len(segs); i++ {
				if matchSegs(pat[1:], segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 {
			return false
		}
		if ok, _ := path.Match(pat[0], segs[0]); !ok {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}

// walkHome returns the home-relative paths of the regular files under home
// that match one of the patterns, and of the symbolic links that match and
// lead to a regular file, and why the walk stopped early ("" when it did
// not). first are project roots walked before the rest of home (see
// walkTree). Directory links are not followed; unreadable directories are
// skipped.
func walkHome(home string, patterns []string, first ...string) (matches []string, bound string) {
	return walkTree(home, patterns, true, first...)
}

// walkTree walks root as walkHome walks home; homeSkips applies the
// home-relative skip list. The directories in first (absolute, below root)
// are walked first, each to WalkMaxDepth levels below itself and skipping
// only rootSkipNames, with bounds of their own, so the working directory's
// repository is covered whatever the size and depth of the rest, and does
// not use up the rest's bounds. The rest is walked breadth first,
// one directory level at a time, so a bound cuts off the deepest levels
// rather than every directory that sorts after a large one: the projects a
// few levels below home are covered before deep tool and cache trees.
func walkTree(home string, patterns []string, homeSkips bool, first ...string) (matches []string, bound string) {
	w := &walker{home: home, patterns: patterns, deadline: walkClock().Add(WalkMaxTime)}
	var roots []string
	for _, f := range first {
		if _, ok := under(home, f); ok && !slices.Contains(roots, filepath.Clean(f)) {
			roots = append(roots, filepath.Clean(f))
		}
	}
	for i, r := range roots {
		others := slices.Delete(slices.Clone(roots), i, i+1)
		if b := w.walk(r, rootSkipNames, false, others); b != "" && bound == "" {
			bound = b
		}
	}
	if len(w.matches) >= WalkMaxMatches {
		return w.matches, bound
	}
	w.entries, w.deadline = 0, walkClock().Add(WalkMaxTime)
	if b := w.walk(home, walkSkipNames, homeSkips, roots); b != "" && bound == "" {
		bound = b
	}
	return w.matches, bound
}

// walker is one bounded walk: the entry, match and time bounds are shared by
// every tree it walks.
type walker struct {
	home     string
	patterns []string
	deadline time.Time
	entries  int
	matches  []string
	seen     map[string]bool
}

// walk walks top breadth first to WalkMaxDepth levels below it, skipping the
// directories named in skip, the home-relative skip list with homeSkips,
// and the directories in done (walked already). It returns why it stopped
// early, or "".
func (w *walker) walk(top string, skip map[string]bool, homeSkips bool, done []string) string {
	level := []string{top}
	for depth := 1; len(level) > 0; depth++ {
		var next []string
		for _, dir := range level {
			des, err := os.ReadDir(dir)
			if err != nil {
				continue // an unreadable directory is not hidden; the agent cannot read it either
			}
			for _, d := range des {
				w.entries++
				if w.entries > walkEntries {
					return "more than " + strconv.Itoa(walkEntries) + " entries (walked completely to " +
						strconv.Itoa(depth-1) + " levels below " + w.where(top) + ")"
				}
				if w.entries%1024 == 0 && walkClock().After(w.deadline) {
					return "the walk took longer than " + WalkMaxTime.String() + " (walked completely to " +
						strconv.Itoa(depth-1) + " levels below " + w.where(top) + ")"
				}
				p := filepath.Join(dir, d.Name())
				rel, err := filepath.Rel(w.home, p)
				if err != nil {
					continue
				}
				rel = filepath.ToSlash(rel)
				if d.IsDir() {
					if !skip[d.Name()] && (!homeSkips || !walkSkipHome[rel]) && depth <= WalkMaxDepth &&
						!slices.Contains(done, p) {
						next = append(next, p)
					}
					continue
				}
				if !d.Type().IsRegular() && d.Type()&os.ModeSymlink == 0 {
					continue
				}
				if !w.match(p, rel, d.Type()&os.ModeSymlink != 0) {
					continue
				}
				if len(w.matches) >= WalkMaxMatches {
					return "more than " + strconv.Itoa(WalkMaxMatches) + " matching files"
				}
				if w.seen == nil {
					w.seen = map[string]bool{}
				}
				if !w.seen[rel] {
					w.seen[rel] = true
					w.matches = append(w.matches, rel)
				}
			}
		}
		level = next
	}
	return ""
}

// match reports whether the file at p (rel below home) matches a pattern;
// a symbolic link only when it leads to a regular file.
func (w *walker) match(p, rel string, link bool) bool {
	if !slices.ContainsFunc(w.patterns, func(pat string) bool { return matchPath(pat, rel) }) {
		return false
	}
	if link {
		st, err := os.Stat(p)
		return err == nil && st.Mode().IsRegular()
	}
	return true
}

// where names top in a bound message.
func (w *walker) where(top string) string {
	if top == w.home {
		return "home"
	}
	return top
}
