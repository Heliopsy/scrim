// SPDX-License-Identifier: AGPL-3.0-only

package fsview

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The working directory's git repository (specs/credential-injection "Files
// git tracks unchanged stay visible", "Project roots are walked first").

// gitTimeout bounds each git command the view runs.
const gitTimeout = 5 * time.Second

// projectRoots returns the top directory of the git working tree holding
// dir and every other working tree of the same repository (the main one and
// its linked worktrees), or nil when dir is in no repository. It reads the
// repository's files and runs no git.
func projectRoots(dir string) []string {
	if dir == "" || !filepath.IsAbs(dir) {
		return nil
	}
	var top, dotgit string
	for d := filepath.Clean(dir); ; d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			top, dotgit = d, filepath.Join(d, ".git")
			break
		}
		if d == filepath.Dir(d) {
			return nil
		}
	}
	roots := []string{top}
	gitDir := dotgit
	if st, err := os.Stat(dotgit); err == nil && !st.IsDir() {
		gitDir = readGitFile(dotgit, top)
		if gitDir == "" {
			return roots
		}
	}
	common := gitDir
	if b, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil { //nolint:gosec // the repository's own file
		c := strings.TrimSpace(string(b))
		if !filepath.IsAbs(c) {
			c = filepath.Join(gitDir, c)
		}
		common = filepath.Clean(c)
	} else if filepath.Base(filepath.Dir(gitDir)) == "worktrees" {
		common = filepath.Dir(filepath.Dir(gitDir))
	}
	if filepath.Base(common) == ".git" {
		roots = append(roots, filepath.Dir(common))
	}
	wts, _ := os.ReadDir(filepath.Join(common, "worktrees"))
	for _, w := range wts {
		b, err := os.ReadFile(filepath.Join(common, "worktrees", w.Name(), "gitdir")) //nolint:gosec // the repository's own file
		if err != nil {
			continue
		}
		p := strings.TrimSpace(string(b))
		if filepath.IsAbs(p) && filepath.Base(p) == ".git" {
			roots = append(roots, filepath.Dir(p))
		}
	}
	out := roots[:0]
	for _, r := range roots {
		r = filepath.Clean(r)
		if st, err := os.Stat(r); err == nil && st.IsDir() && !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

// readGitFile reads a .git file ("gitdir: <path>") and returns the
// directory it names.
func readGitFile(p, top string) string {
	b, err := os.ReadFile(p) //nolint:gosec // the repository's own file
	if err != nil {
		return ""
	}
	d, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir:")
	if !ok {
		return ""
	}
	d = strings.TrimSpace(d)
	if !filepath.IsAbs(d) {
		d = filepath.Join(top, d)
	}
	return filepath.Clean(d)
}

// ProjectRoots is projectRoots for the run package: the working trees of
// the repository holding dir.
func ProjectRoots(dir string) []string { return projectRoots(dir) }

// TrackedUnchanged returns the files among files (absolute) that git tracks
// in one of roots and that are the same as in HEAD, so the repository holds
// their content: hiding or replacing one protects nothing and breaks git
// (status shows it changed, add and commit stage what the session sees,
// stash and checkout cannot write it). Symbolic links are not reported: git
// reads the link, not the file it leads to. Without git, or on any git
// error, it reports nothing.
func TrackedUnchanged(roots, files []string) map[string]bool {
	out := map[string]bool{}
	if len(roots) == 0 || len(files) == 0 {
		return out
	}
	if _, err := exec.LookPath("git"); err != nil {
		return out
	}
	byRoot := map[string][]string{}
	for _, f := range files {
		st, err := os.Lstat(f)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		// The innermost root holding f: a worktree under .worktrees is its
		// own working tree, not part of the repository it sits in.
		best := ""
		for _, r := range roots {
			if rel, ok := under(r, f); ok && len(r) > len(best) && !strings.HasPrefix(rel, ".git/") {
				best = r
			}
		}
		if best != "" {
			byRoot[best] = append(byRoot[best], f)
		}
	}
	for root, fs := range byRoot {
		specs := make([]string, 0, len(fs))
		for _, f := range fs {
			rel, _ := under(root, f)
			specs = append(specs, ":(literal)"+rel)
		}
		tracked, ok := gitPaths(root, append([]string{"ls-files", "-z", "--"}, specs...))
		if !ok || len(tracked) == 0 {
			continue
		}
		changed, ok := gitPaths(root, append([]string{"diff", "--name-only", "--no-renames", "-z", "HEAD", "--"}, specs...))
		if !ok {
			continue
		}
		for rel := range tracked {
			if !changed[rel] {
				out[filepath.Join(root, filepath.FromSlash(rel))] = true
			}
		}
	}
	return out
}

// gitRepoVars are the environment variables that point git at another
// repository, index or object store than the one in its directory.
var gitRepoVars = map[string]bool{
	"GIT_DIR": true, "GIT_WORK_TREE": true, "GIT_INDEX_FILE": true, "GIT_OBJECT_DIRECTORY": true,
	"GIT_ALTERNATE_OBJECT_DIRECTORIES": true, "GIT_COMMON_DIR": true, "GIT_NAMESPACE": true, "GIT_PREFIX": true,
	"GIT_OPTIONAL_LOCKS": true, "GIT_TERMINAL_PROMPT": true,
}

// gitPaths runs git in root and returns the NUL-separated paths it prints.
// No variable may point it at another repository, and it takes no optional
// lock and runs no fsmonitor hook.
func gitPaths(root string, args []string) (map[string]bool, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", append([]string{"-c", "core.fsmonitor=false", "-c", "core.quotepath=false"}, args...)...) //nolint:gosec // fixed git arguments
	cmd.Dir = root
	cmd.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		return gitRepoVars[k]
	})
	cmd.Env = append(cmd.Env, "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, false
	}
	out := map[string]bool{}
	for p := range bytes.SplitSeq(stdout.Bytes(), []byte{0}) {
		if len(p) > 0 {
			out[string(p)] = true
		}
	}
	return out, true
}

// showTracked drops the hidden entries of files git tracks unchanged in
// one of roots: those of hide patterns, of the working directory's
// ancestors and of unparsed project files. It returns the entries left and
// the targets it dropped.
func showTracked(entries []Entry, roots []string) ([]Entry, []string) {
	var cands []string
	for _, e := range entries {
		if hideable(e) {
			cands = append(cands, e.Target)
		}
	}
	if len(cands) == 0 || len(roots) == 0 {
		return entries, nil
	}
	keep := TrackedUnchanged(roots, cands)
	if len(keep) == 0 {
		return entries, nil
	}
	var shown []string
	out := slices.DeleteFunc(slices.Clone(entries), func(e Entry) bool {
		if hideable(e) && keep[e.Target] {
			shown = append(shown, e.Target)
			return true
		}
		return false
	})
	slices.Sort(shown)
	return out, slices.Compact(shown)
}

// hideable reports an entry showTracked may drop.
func hideable(e Entry) bool {
	return e.Hidden() && !e.Dir && !e.Own &&
		(e.Origin == HideOrigin || e.Origin == AncestorOrigin || e.Origin == UnparsedOrigin)
}
