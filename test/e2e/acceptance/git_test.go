// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package acceptance

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// gitSession is what a developer does in a session every day. Each step
// prints a marker so a failure names the step.
const gitSession = `set -u
fail() { echo "ACCEPTANCE-FAIL: $*"; exit 1; }
porcelain() { s=$(git status --porcelain 2>&1) || fail "git status: $s"; [ -z "$s" ] || fail "git status --porcelain is not empty ($1): $s"; }
porcelain "at start"
echo "a local edit" >> README.md
git stash || fail "git stash"
porcelain "after git stash"
git stash pop || fail "git stash pop"
git pull --autostash || fail "git pull --autostash"
grep -q "colleague" CHANGELOG.md || fail "git pull did not bring the colleague's commit"
git checkout -b feature/acceptance || fail "git checkout -b"
git commit -q -am "acceptance: a change made in a session" || fail "git commit"
git push -q -u origin feature/acceptance || fail "git push"
porcelain "at the end"
echo ACCEPTANCE-OK
`

// TestGitWorkflow is scenario 1: the owner's project layout under `scrim
// run`. git must see a clean tree (no file the session view changed, the
// committed .scrim.yaml symbolic link intact, the sops file as committed),
// and stash, pull --autostash, checkout -b, commit and push must work.
func TestGitWorkflow(t *testing.T) {
	w := newWorld(t)
	p := w.newProject("billing")
	script := filepath.Join(w.dir, "git-session.sh")
	w.write(script, gitSession)

	r := w.scrim(p.Dir, []string{"SCRIM_CONFIG=" + w.userCfg + ":" + filepath.Join(p.Dir, ".scrim.yaml")},
		"run", "--", "sh", script)
	t.Logf("scrim run output:\n%s", r.Output())
	if r.Code != 0 || !strings.Contains(r.Stdout, "ACCEPTANCE-OK") {
		for _, l := range strings.Split(r.Output(), "\n") {
			if strings.HasPrefix(l, "ACCEPTANCE-FAIL") {
				t.Errorf("in the session: %s", l)
			}
		}
		t.Fatalf("the git workflow failed in the session (exit %d)", r.Code)
	}

	// Outside the session, nothing changed that git sees, and the pushed
	// branch holds the files as they were committed.
	if s := w.git(p.Dir, "status", "--porcelain"); s != "" {
		t.Errorf("git status after the session: %s", s)
	}
	if fi, err := os.Lstat(filepath.Join(p.Dir, ".scrim.yaml")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf(".scrim.yaml is no longer a symbolic link after the session (%v)", err)
	}
	if mode := w.git(p.Dir, "ls-tree", "origin/feature/acceptance", ".scrim.yaml"); !strings.HasPrefix(mode, "120000 ") {
		t.Errorf("the pushed .scrim.yaml is not a symbolic link: %q", mode)
	}
	if d := w.git(p.Dir, "diff", "--stat", "origin/main", "origin/feature/acceptance", "--", ".", ":!README.md"); d != "" {
		t.Errorf("the pushed commit changed more than README.md:\n%s", d)
	}
	if out := w.git(p.Dir, "ls-tree", "-r", "--name-only", "origin/feature/acceptance"); strings.Contains(out, ".env") {
		t.Errorf("the pushed branch tracks .env:\n%s", out)
	}
	env, err := os.ReadFile(filepath.Join(p.Dir, ".env")) //nolint:gosec // test file
	if err != nil || string(env) != dotenv(p.Values) {
		t.Errorf(".env changed during the session (%v)", err)
	}
}
