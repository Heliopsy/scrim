// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package run

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/leak"
)

// trackedScript works with git inside the session: status, a stash round
// trip, a branch switch, then an edit committed with add -A.
const trackedScript = `set -u
git status --porcelain > "$TEST_OUT/status" 2>&1; echo "status=$?"
cat .envrc > "$TEST_OUT/envrc" 2>&1; echo "envrc=$?"
echo "# local" >> compose.yml
git stash -q 2>"$TEST_OUT/stash.err"; echo "stash=$?"
git stash pop -q 2>>"$TEST_OUT/stash.err"; echo "pop=$?"
git checkout -q -b side 2>"$TEST_OUT/checkout.err" && git checkout -q main 2>>"$TEST_OUT/checkout.err"; echo "checkout=$?"
git add -A 2>"$TEST_OUT/add.err"; echo "add=$?"
git commit -q -m session 2>"$TEST_OUT/commit.err"; echo "commit=$?"
`

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), gitTestEnv()...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func gitTestEnv() []string {
	return []string{"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid"}
}

// TestTrackedProjectFilesKeepGitWorking: a repository tracks an .envrc and a
// compose file with a weak database password. Inside the session, with the
// overlay off (the default) and on, git sees a clean tree, stash, checkout
// and add -A work, and the commit holds the real content, not
// placeholders; the values are registered for redaction either way.
func TestTrackedProjectFilesKeepGitWorking(t *testing.T) {
	requireUserns(t)
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	for _, overlay := range []bool{false, true} {
		name := "real-values"
		if overlay {
			name = "project-overlay"
		}
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, true)
			reg := &registry{}
			h.api.API.SessionValues = reg.set
			home := t.TempDir()
			proj := filepath.Join(home, "proj")
			token, pw := leak.Generate(leak.KindAPIKey).Value(), "postgres"
			envrc := "use flake\nexport DEPLOY_TOKEN=" + token + "\nPATH_add bin\n"
			compose := "services:\n  db:\n    image: docker.io/library/postgres:17\n    environment:\n      POSTGRES_PASSWORD: " + pw + "\n"
			for rel, body := range map[string]string{".envrc": envrc, "compose.yml": compose, "README": "x\n"} {
				p := filepath.Join(proj, rel)
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			gitIn(t, proj, "init", "-q", "-b", "main")
			gitIn(t, proj, "add", ".")
			gitIn(t, proj, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "init")
			outDir := t.TempDir()
			env := setEnv(baseEnv(t, append(gitTestEnv(), "TEST_OUT="+outDir)...), "HOME", home)
			var out, errb syncBuf
			err := Run(context.Background(), Options{
				Command: []string{"sh", "-c", trackedScript}, Environ: env, Dir: proj, Daemon: h.daemon(),
				Stdout: &out, Stderr: &errb, RuntimeDir: t.TempDir(), ScanProject: true, ProjectOverlay: overlay,
				ScanInterval: time.Hour,
				FSView:       FSViewOptions{Mode: fsview.ModeNamespace, Hide: fsview.DefaultHide, PasswdHome: home},
				Network:      NetworkOptions{Mode: NetworkOpen},
			})
			got := out.String()
			read := func(n string) string { b, _ := os.ReadFile(filepath.Join(outDir, n)); return string(b) } //nolint:gosec // test output
			t.Logf("session output:\n%s\nstderr:\n%s\nstatus: %s\nadd: %s\ncommit: %s", got, errb.String(), read("status"), read("add.err"), read("commit.err"))
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			for _, k := range []string{"status", "envrc", "stash", "pop", "checkout", "add", "commit"} {
				if v := lineValue(got, k); v != "0" {
					t.Errorf("%s exit %q in the session: %s", k, v, read(k+".err"))
				}
			}
			if s := read("status"); s != "" {
				t.Errorf("git status in the session is not clean:\n%s", s)
			}
			if read("envrc") != envrc {
				t.Error("the session does not read the real .envrc")
			}
			if b := gitIn(t, proj, "show", "HEAD:compose.yml"); b != compose+"# local\n" {
				t.Errorf("the session's commit holds %q, want the real file with the edit", b)
			}
			if b := gitIn(t, proj, "show", "HEAD:.envrc"); b != envrc {
				t.Error("the session's commit changed .envrc")
			}
			if s := gitIn(t, proj, "status", "--porcelain"); s != "" {
				t.Errorf("the tree is not clean after the session:\n%s", s)
			}
			calls := reg.snapshot()
			if len(calls) == 0 || calls[0][".envrc#DEPLOY_TOKEN"] != token || calls[0]["compose.yml#POSTGRES_PASSWORD"] != pw {
				t.Errorf("the tracked files' values were not registered for redaction")
			}
			if strings.Contains(errb.String(), token) {
				t.Error("scrim run printed a value")
			}
			if overlay && !strings.Contains(errb.String(), "tracked by git and unchanged") {
				t.Errorf("scrim run did not say why the tracked files are not overlaid:\n%s", errb.String())
			}
		})
	}
}
