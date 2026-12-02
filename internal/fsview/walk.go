// SPDX-License-Identifier: AGPL-3.0-only

package fsview

import (
	"io/fs"
	"path"
	"path/filepath"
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

// walkSkipNames are directories never descended into anywhere below home:
// version control, dependencies, build output and caches, as in the project
// scan.
var walkSkipNames = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "vendor": true, ".terraform": true,
	"target": true, "dist": true, "build": true, ".venv": true, "venv": true, "__pycache__": true,
	".cache": true, ".next": true, ".tox": true, ".gradle": true, ".idea": true, ".worktrees": true,
}

// walkSkipHome are home-relative directories that hold no project and can
// be very large.
var walkSkipHome = map[string]bool{
	".local/share/containers": true, ".local/share/Trash": true, ".npm": true, ".rustup": true,
	".cargo/registry": true, "go/pkg": true, "snap": true, ".m2": true, ".var": true,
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
// that match one of the patterns, and why the walk stopped early ("" when it
// did not). Symbolic links are not followed; unreadable directories are
// skipped.
func walkHome(home string, patterns []string) (matches []string, bound string) {
	return walkTree(home, patterns, true)
}

// walkTree walks root as walkHome walks home; homeSkips applies the
// home-relative skip list.
func walkTree(home string, patterns []string, homeSkips bool) (matches []string, bound string) {
	deadline := walkClock().Add(WalkMaxTime)
	entries := 0
	_ = filepath.WalkDir(home, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == home {
				return filepath.SkipAll
			}
			return nil // an unreadable entry is not hidden; the agent cannot read it either
		}
		if p == home {
			return nil
		}
		entries++
		if entries > walkEntries {
			bound = "more than " + strconv.Itoa(walkEntries) + " entries"
			return filepath.SkipAll
		}
		if entries%1024 == 0 && walkClock().After(deadline) {
			bound = "the walk took longer than " + WalkMaxTime.String()
			return filepath.SkipAll
		}
		rel, err := filepath.Rel(home, p)
		if err != nil {
			return nil //nolint:nilerr // outside home: nothing to match
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if walkSkipNames[d.Name()] || homeSkips && walkSkipHome[rel] || strings.Count(rel, "/")+1 > WalkMaxDepth {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		for _, pat := range patterns {
			if matchPath(pat, rel) {
				if len(matches) >= WalkMaxMatches {
					bound = "more than " + strconv.Itoa(WalkMaxMatches) + " matching files"
					return filepath.SkipAll
				}
				matches = append(matches, rel)
				break
			}
		}
		return nil
	})
	return matches, bound
}
