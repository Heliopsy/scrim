// SPDX-License-Identifier: AGPL-3.0-only

package fsview

import (
	"os"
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
// that match one of the patterns, and why the walk stopped early ("" when it
// did not). Symbolic links are not followed; unreadable directories are
// skipped.
func walkHome(home string, patterns []string) (matches []string, bound string) {
	return walkTree(home, patterns, true)
}

// walkTree walks root as walkHome walks home; homeSkips applies the
// home-relative skip list. The walk is breadth first, one directory level
// at a time, so a bound cuts off the deepest levels rather than every
// directory that sorts after a large one: the projects a few levels below
// home are covered before deep tool and cache trees.
func walkTree(home string, patterns []string, homeSkips bool) (matches []string, bound string) {
	deadline := walkClock().Add(WalkMaxTime)
	entries := 0
	level := []string{home}
	for depth := 1; len(level) > 0; depth++ {
		var next []string
		for _, dir := range level {
			des, err := os.ReadDir(dir)
			if err != nil {
				continue // an unreadable directory is not hidden; the agent cannot read it either
			}
			for _, d := range des {
				entries++
				if entries > walkEntries {
					return matches, "more than " + strconv.Itoa(walkEntries) + " entries (walked completely to " +
						strconv.Itoa(depth-1) + " levels below home)"
				}
				if entries%1024 == 0 && walkClock().After(deadline) {
					return matches, "the walk took longer than " + WalkMaxTime.String() + " (walked completely to " +
						strconv.Itoa(depth-1) + " levels below home)"
				}
				p := filepath.Join(dir, d.Name())
				rel, err := filepath.Rel(home, p)
				if err != nil {
					continue
				}
				rel = filepath.ToSlash(rel)
				if d.IsDir() {
					if !walkSkipNames[d.Name()] && (!homeSkips || !walkSkipHome[rel]) &&
						strings.Count(rel, "/")+1 <= WalkMaxDepth {
						next = append(next, p)
					}
					continue
				}
				if !d.Type().IsRegular() {
					continue
				}
				for _, pat := range patterns {
					if matchPath(pat, rel) {
						if len(matches) >= WalkMaxMatches {
							return matches, "more than " + strconv.Itoa(WalkMaxMatches) + " matching files"
						}
						matches = append(matches, rel)
						break
					}
				}
			}
		}
		level = next
	}
	return matches, bound
}
