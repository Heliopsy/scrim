// SPDX-License-Identifier: AGPL-3.0-only

package config_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/config"
)

func envOf(environ []string) map[string]string {
	m := map[string]string{}
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			m[k] = v
		}
	}
	return m
}

func TestFindProjectStopsAtTheRepositoryRoot(t *testing.T) {
	w := newWorld(t)
	home := filepath.Join(w.dir, "home")
	repo := filepath.Join(home, "src", "repo")
	sub := filepath.Join(repo, "a", "b")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	if got := config.FindProject(sub, home); got != nil {
		t.Fatalf("no project files: got %v", got)
	}
	// A file above the repository root is not the repository's.
	w.file("home/src/.scrim.yaml", header)
	if got := config.FindProject(sub, home); got != nil {
		t.Fatalf("file above the repository root was taken: %v", got)
	}
	tracked := w.file("home/src/repo/.scrim.yaml", header)
	local := w.file("home/src/repo/.scrim.local.yaml", header)
	if got := config.FindProject(sub, home); !slices.Equal(got, []string{tracked, local}) {
		t.Fatalf("FindProject = %v, want %v", got, []string{tracked, local})
	}
	// The home directory itself is never a project.
	w.file("home/.scrim.yaml", header)
	if got := config.FindProject(home, home); got != nil {
		t.Fatalf("home directory taken as a project: %v", got)
	}
}

func TestResolveSessionLayersTheProjectOverTheUserConfig(t *testing.T) {
	w := newWorld(t)
	user := w.file("home/.config/scrim/config.yaml", header+"log:\n  level: warn\napprovals:\n  timeout: 1m\n")
	repo := filepath.Join(w.dir, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	tracked := w.file("repo/.scrim.yaml", header+"log:\n  level: debug\n")
	local := w.file("repo/.scrim.local.yaml", header+"approvals:\n  timeout: 3m\n")

	s, err := config.ResolveSession(nil, envOf(w.environ), repo, w.sysDir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.Base, []string{user}) || !slices.Equal(s.Project, []string{tracked, local}) || s.Explicit {
		t.Fatalf("session = %+v", s)
	}
	c, err := config.Build(s.Options(w.opts()))
	if err != nil {
		t.Fatal(err)
	}
	if got := w.level.Get(c); got != "debug" {
		t.Fatalf("log.level = %q, want the project's debug", got)
	}
	if got := w.timeout.Get(c).String(); got != "3m0s" {
		t.Fatalf("approvals.timeout = %s, want the local file's 3m", got)
	}
	if got := c.Files(); !slices.Equal(got, []string{user, tracked, local}) {
		t.Fatalf("files = %v", got)
	}
	if s.Root != repo {
		t.Fatalf("root %q, want the repository %s", s.Root, repo)
	}

	// Outside any project: the user config alone.
	s, err = config.ResolveSession(nil, envOf(w.environ), w.dir, w.sysDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Project) != 0 {
		t.Fatalf("project outside a repository: %v", s.Project)
	}
	c, err = config.Build(s.Options(w.opts()))
	if err != nil {
		t.Fatal(err)
	}
	if got := w.level.Get(c); got != "warn" {
		t.Fatalf("log.level = %q, want the user config's warn", got)
	}
}

// SCRIM_CONFIG listing the repository's files (a launcher that resolved
// them itself) names the project; the user config stays the base, read
// once even when SCRIM_CONFIG lists it too.
func TestResolveSessionTakesScrimConfigAsTheProject(t *testing.T) {
	w := newWorld(t)
	user := w.file("home/.config/scrim/config.yaml", header+"log:\n  level: warn\n")
	target := w.file("repo/_setup/scrim/config.yaml", header+"log:\n  level: debug\n")
	link := filepath.Join(w.dir, "repo", ".scrim.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	local := w.file("repo/.scrim.local.yaml", header+"approvals:\n  timeout: 5m\n")
	w.setenv(config.EnvConfig + "=" + strings.Join([]string{user, link, local}, string(os.PathListSeparator)))

	s, err := config.ResolveSession(nil, envOf(w.environ), w.dir, w.sysDir)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Explicit || !slices.Equal(s.Base, []string{user}) || !slices.Equal(s.Project, []string{link, local}) {
		t.Fatalf("session = %+v", s)
	}
	if want := filepath.Join(w.dir, "repo"); s.Root != want {
		t.Fatalf("root %q, want the directory holding the files, %s", s.Root, want)
	}
	c, err := config.Build(s.Options(w.opts()))
	if err != nil {
		t.Fatal(err)
	}
	if w.level.Get(c) != "debug" || w.timeout.Get(c).String() != "5m0s" {
		t.Fatalf("log.level %s, approvals.timeout %s", w.level.Get(c), w.timeout.Get(c))
	}

	// The daemon's own build ignores SCRIM_CONFIG.
	o := w.opts()
	o.BaseOnly = true
	c, err = config.Build(o)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Files(); !slices.Equal(got, []string{user}) {
		t.Fatalf("base-only files = %v, want the user config only", got)
	}
}

func TestSessionHashFollowsContent(t *testing.T) {
	w := newWorld(t)
	p := w.file("repo/.scrim.yaml", header+"log:\n  level: debug\n")
	h1, err := config.SessionHash([]string{p})
	if err != nil || h1 == "" {
		t.Fatalf("hash %q, %v", h1, err)
	}
	if h, _ := config.SessionHash([]string{p}); h != h1 {
		t.Fatal("hash is not stable")
	}
	w.file("repo/.scrim.yaml", header+"log:\n  level: info\n")
	if h, _ := config.SessionHash([]string{p}); h == h1 {
		t.Fatal("hash did not change with the content")
	}
	if h, err := config.SessionHash(nil); h != "" || err != nil {
		t.Fatalf("no files: %q, %v", h, err)
	}
	if _, err := config.SessionHash([]string{filepath.Join(w.dir, "missing.yaml")}); err == nil {
		t.Fatal("missing file hashed")
	}
}

func TestWithoutConfigEnv(t *testing.T) {
	got := config.WithoutConfigEnv([]string{"A=1", config.EnvConfig + "=/x.yaml", "SCRIM_LOG_LEVEL=debug"})
	if !slices.Equal(got, []string{"A=1", "SCRIM_LOG_LEVEL=debug"}) {
		t.Fatalf("got %v", got)
	}
}
