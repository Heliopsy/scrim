// SPDX-License-Identifier: AGPL-3.0-only

package fsview

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func link(t *testing.T, target, at string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, at); err != nil {
		t.Fatal(err)
	}
}

func hiddenTargets(p *Plan) map[string]bool {
	out := map[string]bool{}
	for _, e := range p.Entries {
		if e.Hidden() {
			out[e.Target] = true
		}
	}
	return out
}

func nsInput(home, work string) Input {
	return Input{Mode: ModeNamespace, Available: func() Availability { return Availability{Namespace: true} },
		Home: home, PasswdHome: home, SessionDir: filepath.Join(home, ".sess"), Hide: DefaultHide, WorkDir: work}
}

// TestWalkCoversWorktreesAndLinks: the home walk descends into .worktrees
// (a git worktree's .env is a project's .env), and a .env that is a
// symbolic link is hidden by the file it leads to; a link to a directory is
// not.
func TestWalkCoversWorktreesAndLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no filesystem view")
	}
	home := t.TempDir()
	touch(t, home, "code/app/.worktrees/x/.env")
	touch(t, home, "vault/app.vars")
	link(t, "../../vault/app.vars", filepath.Join(home, "code/app/.env"))
	if err := os.MkdirAll(filepath.Join(home, "code/app/envdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	link(t, "envdir", filepath.Join(home, "code/app/.env.d"))
	link(t, "missing", filepath.Join(home, "code/app/.env.gone"))
	got, _ := walkHome(home, []string{"**/.env", "**/.env.*"})
	slices.Sort(got)
	if want := "code/app/.env,code/app/.worktrees/x/.env"; strings.Join(got, ",") != want {
		t.Errorf("walk = %v, want %s", got, want)
	}
	p, err := Build(nsInput(home, ""))
	if err != nil {
		t.Fatal(err)
	}
	h := hiddenTargets(p)
	if !h[filepath.Join(home, "code/app/.worktrees/x/.env")] {
		t.Error("the .env of a worktree under .worktrees is not hidden")
	}
	if !h[filepath.Join(home, "code/app/.env")] && !h[filepath.Join(home, "vault/app.vars")] {
		t.Error("a symlinked .env is not hidden")
	}
}

// TestWalkProjectRootsFirst: the working directory's repository and its
// worktrees are walked before the rest of the home directory, so neither the
// entry bound nor the depth bound drops them.
func TestWalkProjectRootsFirst(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no filesystem view")
	}
	home := t.TempDir()
	for i := range 40 {
		if err := os.MkdirAll(filepath.Join(home, ".aaa", strings.Repeat("d", i+1)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	repo := filepath.Join(home, "a/b/c/d/e/f/g/repo")
	touch(t, repo, ".git/HEAD")
	touch(t, repo, "svc/deep/er/still/.env")
	work := filepath.Join(repo, "svc")
	// A linked worktree outside the repository.
	wt := filepath.Join(home, "wt/feature")
	touch(t, wt, ".env.local")
	if err := os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+filepath.Join(repo, ".git/worktrees/feature")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	touch(t, repo, ".git/worktrees/feature/HEAD")
	if err := os.WriteFile(filepath.Join(repo, ".git/worktrees/feature/gitdir"), []byte(filepath.Join(wt, ".git")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := projectRoots(work); !slices.Contains(got, repo) || !slices.Contains(got, wt) {
		t.Fatalf("project roots = %v, want %s and %s", got, repo, wt)
	}
	defer func(n int) { walkEntries = n }(walkEntries)
	walkEntries = 30
	p, err := Build(nsInput(home, work))
	if err != nil {
		t.Fatal(err)
	}
	h := hiddenTargets(p)
	for _, want := range []string{filepath.Join(repo, "svc/deep/er/still/.env"), filepath.Join(wt, ".env.local")} {
		if !h[want] {
			t.Errorf("%s is not hidden (bound %q)", want, p.HideBound)
		}
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// TestTrackedUnchangedFilesStayVisible: a file git tracks unchanged against
// HEAD is never hidden (its content is in the repository, which the session
// reads, and hiding it breaks git); a tracked file with changes and an
// untracked one are hidden.
func TestTrackedUnchangedFilesStayVisible(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no filesystem view")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	home := t.TempDir()
	repo := filepath.Join(home, "repo")
	touch(t, repo, ".env")
	touch(t, repo, ".env.prod")
	touch(t, repo, ".envrc")
	touch(t, repo, "sub/.env")
	git(t, repo, "init", "-q")
	git(t, repo, "add", ".")
	git(t, repo, "commit", "-q", "-m", "init")
	if err := os.WriteFile(filepath.Join(repo, ".env.prod"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	touch(t, repo, ".env.local")
	p, err := Build(nsInput(home, filepath.Join(repo, "sub")))
	if err != nil {
		t.Fatal(err)
	}
	h := hiddenTargets(p)
	for _, rel := range []string{".env", ".envrc", "sub/.env"} {
		if h[filepath.Join(repo, rel)] {
			t.Errorf("%s is tracked and unchanged but hidden", rel)
		}
		if !slices.Contains(p.Tracked, filepath.Join(repo, rel)) {
			t.Errorf("the plan does not list %s as shown for git: %v", rel, p.Tracked)
		}
	}
	for _, rel := range []string{".env.prod", ".env.local"} {
		if !h[filepath.Join(repo, rel)] {
			t.Errorf("%s is not hidden", rel)
		}
	}
}
