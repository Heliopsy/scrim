// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package session

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/leak"
	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// trackedScript is a session in a repository: it reads the tracked files,
// sends their values to the provider as an agent would, tries the files the
// view must hide, then runs the git commands that broke when tracked files
// were hidden or overlaid.
const trackedScript = `set -u
out=$1
git status --porcelain > "$out/status" 2>&1; echo "status=$?"
cat .envrc compose.yml .env > "$out/files" 2>&1; echo "files=$?"
cat .worktrees/x/.env > /dev/null 2>&1; echo "worktree=$?"
cat .env.shared > /dev/null 2>&1; echo "shared=$?"
tok=$(sed -n 's/^export DEPLOY_TOKEN=//p' .envrc)
pw=$(sed -n 's/.*POSTGRES_PASSWORD: //p' compose.yml)
lk=$(sed -n 's/^API_TOKEN=//p' .env)
body=$(printf '{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[{"role":"user","content":"files say %s %s %s"}]}' "$tok" "$pw" "$lk")
curl -sS -o /dev/null -w '%{http_code}' -H "x-scrim-session: $SCRIM_SESSION_TOKEN" \
  -H "anthropic-version: 2023-06-01" -H "content-type: application/json" -H "x-api-key: e2e" \
  --data-binary "$body" "$ANTHROPIC_BASE_URL/v1/messages" > "$out/provider" || true
echo "# local" >> compose.yml
git stash -q 2>"$out/stash.err"; echo "stash=$?"
git stash pop -q 2>"$out/pop.err"; echo "pop=$?"
git pull -q --no-rebase --autostash origin main 2>"$out/pull.err"; echo "pull=$?"
{ git checkout -q -b side && git checkout -q main; } 2>"$out/checkout.err"; echo "checkout=$?"
git add -A 2>"$out/add.err"; echo "add=$?"
git commit -q -m session 2>"$out/commit.err"; echo "commit=$?"
git status --porcelain > "$out/status2" 2>&1
`

func gitRun(t *testing.T, d *harness.Daemon, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = d.Env()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// TestTrackedFilesInTheSession runs `scrim run` with scrim's defaults in a
// repository that tracks an .envrc with direnv commands, a compose file with
// a database password, a .env that links to a file in the project and one
// that links outside it, next to a git worktree under .worktrees with an
// untracked .env. Inside the session git sees a clean tree, stash, pull
// --autostash, checkout, add -A and commit work and the commit holds the
// real content; the worktree's .env and the outside file are hidden; the
// provider never receives a value.
func TestTrackedFilesInTheSession(t *testing.T) {
	bin := harness.Require(t)
	harness.LookPath(t, "curl")
	harness.LookPath(t, "git")
	tok, pw, linked := leak.Generate(leak.KindAPIKey), leak.Generate(leak.KindAPIKey), leak.Generate(leak.KindAPIKey)
	wt, shared := leak.Generate(leak.KindAPIKey), leak.Generate(leak.KindAPIKey)

	fake := fp.New(fp.Options{})
	provider := httptest.NewServer(fake)
	t.Cleanup(provider.Close)
	d := harness.Start(t, bin, harness.Options{Upstream: provider.URL, Capture: true,
		Secrets: map[string]string{"unused": leak.Generate(leak.KindAPIKey).Value()}})
	if err := os.WriteFile(filepath.Join(d.Home, ".gitconfig"),
		[]byte("[user]\n\tname = e2e\n\temail = e2e@example.invalid\n[init]\n\tdefaultBranch = main\n[commit]\n\tgpgsign = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	proj := filepath.Join(d.Home, "proj")
	envrc := "# direnv\nuse flake\nexport DEPLOY_TOKEN=" + tok.Value() + "\nPATH_add bin\n"
	compose := "services:\n  db:\n    image: docker.io/library/postgres:17\n    environment:\n      POSTGRES_PASSWORD: " + pw.Value() + "\n"
	vars := "API_TOKEN=" + linked.Value() + "\n"
	write := func(p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(proj, ".envrc"), envrc)
	write(filepath.Join(proj, "compose.yml"), compose)
	write(filepath.Join(proj, "env/dev.vars"), vars)
	write(filepath.Join(proj, "README"), "proj\n")
	write(filepath.Join(d.Home, "shared/app.vars"), "SHARED_TOKEN="+shared.Value()+"\n")
	if err := os.Symlink("env/dev.vars", filepath.Join(proj, ".env")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../shared/app.vars", filepath.Join(proj, ".env.shared")); err != nil {
		t.Fatal(err)
	}
	gitRun(t, d, proj, "init", "-q")
	gitRun(t, d, proj, "add", ".")
	gitRun(t, d, proj, "commit", "-q", "-m", "init")
	write(filepath.Join(proj, ".git/info/exclude"), ".worktrees/\n")
	origin := filepath.Join(d.Dir, "origin.git")
	gitRun(t, d, d.Dir, "clone", "-q", "--bare", proj, origin)
	gitRun(t, d, proj, "remote", "add", "origin", origin)
	gitRun(t, d, proj, "fetch", "-q", "origin")
	gitRun(t, d, proj, "branch", "-q", "--set-upstream-to=origin/main")
	gitRun(t, d, proj, "worktree", "add", "-q", ".worktrees/x", "-b", "x")
	write(filepath.Join(proj, ".worktrees/x/.env"), "WT_TOKEN="+wt.Value()+"\n")
	// Upstream moves on while the session has a local change.
	other := filepath.Join(d.Dir, "other")
	gitRun(t, d, d.Dir, "clone", "-q", origin, other)
	write(filepath.Join(other, "README"), "proj\nupstream\n")
	gitRun(t, d, other, "commit", "-q", "-am", "upstream")
	gitRun(t, d, other, "push", "-q", "origin", "main")

	out := t.TempDir()
	r := d.Run(t, proj, nil, "sh", "-c", trackedScript, "sh", out)
	read := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(out, name)) //nolint:gosec // test output
		return string(b)
	}
	t.Logf("session:\n%s\nstatus:\n%s", r.Output(), read("status"))
	if r.Code != 0 {
		t.Fatalf("scrim run: exit %d", r.Code)
	}
	for _, k := range []string{"status", "files", "stash", "pop", "pull", "checkout", "add", "commit"} {
		if v := lineValue(r.Stdout, k); v != "0" {
			t.Errorf("%s: exit %q in the session: %s", k, v, read(k+".err"))
		}
	}
	for _, k := range []string{"worktree", "shared"} {
		if v := lineValue(r.Stdout, k); v == "" || v == "0" {
			t.Errorf("%s: the session read a file the view must hide (exit %q)", k, v)
		}
	}
	if s := read("status"); s != "" {
		t.Errorf("git status in the session is not clean:\n%s", s)
	}
	if s := read("status2"); s != "" {
		t.Errorf("git status after the commit in the session is not clean:\n%s", s)
	}
	if read("files") != envrc+compose+vars {
		t.Error("the session did not read the real tracked files")
	}
	// The commit holds the real content.
	if b := gitRun(t, d, proj, "show", "HEAD:compose.yml"); b != compose+"# local\n" {
		t.Errorf("the session's commit holds compose.yml as %q", b)
	}
	for rel, want := range map[string]string{".envrc": envrc, "env/dev.vars": vars, "README": "proj\nupstream\n"} {
		if b := gitRun(t, d, proj, "show", "HEAD:"+rel); b != want {
			t.Errorf("the session's commit changed %s", rel)
		}
	}
	if b := gitRun(t, d, proj, "show", "HEAD:.env"); b != "env/dev.vars" {
		t.Errorf("the session's commit changed the .env link to %q", b)
	}
	if s := gitRun(t, d, proj, "status", "--porcelain"); s != "" {
		t.Errorf("the tree is not clean after the session:\n%s", s)
	}
	// The provider never received a value.
	if read("provider") != "200" || len(fake.Exchanges()) == 0 {
		t.Fatalf("the provider request answered %q (%d exchanges)", read("provider"), len(fake.Exchanges()))
	}
	checker := leak.NewChecker([]leak.Seed{tok, pw, linked, wt, shared})
	for _, e := range fake.Exchanges() {
		if f := checker.Check(e.Capture); len(f) > 0 {
			raw, _ := json.Marshal(f)
			t.Errorf("a value reached the provider: %s", raw)
		}
	}
	scanCaptures(t, checker, d.CaptureDir())
	if f := checker.Check(leak.Capture{Body: []byte(r.Stderr + d.Log.String())}); len(f) > 0 {
		t.Error("a value is in scrim's output or log")
	}
	if strings.Contains(r.Stderr, "could not be parsed") {
		t.Errorf("scrim run reported a tracked file unparsed:\n%s", r.Stderr)
	}
}

// lineValue returns the value of the first key=value token in out.
func lineValue(out, key string) string {
	for _, f := range strings.Fields(out) {
		if v, ok := strings.CutPrefix(f, key+"="); ok {
			return v
		}
	}
	return ""
}
