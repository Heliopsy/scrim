// SPDX-License-Identifier: AGPL-3.0-only

package projectscan

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// TestScanEnvrc: a direnv .envrc is a project file. Its assignments are
// read like a dotenv file's, its direnv commands are skipped rather than
// making the file unparsed, and an assignment inside a command line is read
// too, so the session sees the real file with its values redacted.
func TestScanEnvrc(t *testing.T) {
	dir := t.TempDir()
	tok, pw, inline, nested := gen(t), gen(t), gen(t), gen(t)
	write(t, dir, ".envrc", "# direnv\nuse flake\nsource_up\nPATH_add bin\ndotenv_if_exists .env.local\n"+
		"export API_TOKEN="+tok+"\nexport DB_PASSWORD=\""+pw+"\"\n"+
		"[[ -f .envrc.local ]] && source_env .envrc.local\n"+
		"STRIPE_SECRET_KEY="+inline+" layout python3\n"+
		"env SERVICE_TOKEN='"+nested+"' make dev\n"+
		"export GOFLAGS=-mod=mod\n")
	write(t, dir, "sub/prod.envrc", "export OTHER_TOKEN="+gen(t)+"\n")
	r, err := Scan(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Wipe()
	if !slices.Contains(r.Files, ".envrc") || !slices.Contains(r.Files, "sub/prod.envrc") {
		t.Fatalf("scanned files = %v, want the .envrc files", r.Files)
	}
	if len(r.Unparsed) != 0 {
		t.Fatalf("unparsed = %+v, want none: direnv commands are not values", r.Unparsed)
	}
	got := found(r)
	for k, v := range map[string]string{".envrc#API_TOKEN": tok, ".envrc#DB_PASSWORD": pw,
		".envrc#SERVICE_TOKEN": nested} {
		if !slices.Contains(got[k], v) {
			t.Errorf("%s: not found (%d values there)", k, len(got[k]))
		}
	}
	// The assignment at the start of a command line is read to the end of
	// the line, the longest span, which holds the value.
	if vs := got[".envrc#STRIPE_SECRET_KEY"]; len(vs) == 0 || !containsAll(vs, inline) {
		t.Errorf(".envrc#STRIPE_SECRET_KEY: value not covered")
	}
	if _, ok := got[".envrc#GOFLAGS"]; ok {
		t.Error("a setting that is no secret was registered")
	}
}

func containsAll(vs []string, sub string) bool {
	return slices.ContainsFunc(vs, func(v string) bool { return strings.Contains(v, sub) })
}

// TestScanEnvrcUnclosedQuoteFailsClosed: a command line whose quote does
// not close cannot be delimited; the file is unparsed.
func TestScanEnvrcUnclosedQuoteFailsClosed(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".envrc", "use flake\necho \"API_TOKEN="+gen(t)+"\n")
	r, err := Scan(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Wipe()
	if len(r.Unparsed) != 1 || r.Unparsed[0].File != ".envrc" {
		t.Errorf("unparsed = %+v, want .envrc", r.Unparsed)
	}
}

// TestScanFollowsSymlinksInsideTheProject: a project file that is a
// symbolic link to a file inside the project is scanned (its values are
// registered under the link's name); one leading outside the project is
// not read.
func TestScanFollowsSymlinksInsideTheProject(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on Windows")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "proj")
	in, out := gen(t), gen(t)
	write(t, dir, "env/dev.vars", "API_TOKEN="+in+"\n")
	write(t, root, "outside/shared.vars", "API_TOKEN="+out+"\n")
	if err := os.Symlink("env/dev.vars", filepath.Join(dir, ".env")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside/shared.vars", filepath.Join(dir, ".env.shared")); err != nil {
		t.Fatal(err)
	}
	r, err := Scan(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Wipe()
	got := found(r)
	if !slices.Contains(got[".env#API_TOKEN"], in) {
		t.Errorf("the linked .env was not scanned: files %v", r.Files)
	}
	if _, ok := got[".env.shared#API_TOKEN"]; ok || slices.Contains(r.Files, ".env.shared") {
		t.Error("a link leading outside the project was read")
	}
}
