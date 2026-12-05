// SPDX-License-Identifier: AGPL-3.0-only

package fsview

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func touch(t *testing.T, root, rel string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMatchPath(t *testing.T) {
	for _, c := range []struct {
		pat, rel string
		want     bool
	}{
		{"**/.env", ".env", true},
		{"**/.env", "a/b/c/.env", true},
		{"**/.env", "a/.envrc", false},
		{"**/.env.*", "p/.env.local", true},
		{"**/*.example", "p/.env.example", true},
		{"src/**/secret.txt", "src/secret.txt", true},
		{"src/**/secret.txt", "src/a/b/secret.txt", true},
		{"src/**/secret.txt", "other/secret.txt", false},
		{".ssh/id_*", ".ssh/id_ed25519", true},
		{".ssh/id_*", ".ssh/sub/id_ed25519", false},
	} {
		if got := matchPath(c.pat, c.rel); got != c.want {
			t.Errorf("matchPath(%q, %q) = %v", c.pat, c.rel, got)
		}
	}
}

// TestHomeWideHide is the default run.fs-view-hide over a home with several
// projects: every .env file is hidden, not their examples, not a directory
// named .env (a Python virtual environment), not files in skipped
// directories or beyond the depth bound.
func TestHomeWideHide(t *testing.T) {
	home := t.TempDir()
	for _, rel := range []string{
		"proj-a/.env", "proj-a/.env.local", "proj-a/.env.example", "work/x/y/proj-b/prod.env",
		"proj-c/node_modules/pkg/.env", ".cache/tool/.env", ".local/share/containers/storage/.env",
		"a/b/c/d/e/f/g/h/i/.env", ".ssh/id_ed25519", ".ssh/id_ed25519.pub",
	} {
		touch(t, home, rel)
	}
	if err := os.MkdirAll(filepath.Join(home, "py/.env/bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, bound, err := expandHide(home, DefaultHide)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{".ssh/id_ed25519", "proj-a/.env", "proj-a/.env.local", "work/x/y/proj-b/prod.env"}
	if strings.Join(got, ",") != strings.Join(want, ",") || bound != "" {
		t.Errorf("hidden = %v (bound %q), want %v", got, bound, want)
	}
}

func TestHomeWideHideBounds(t *testing.T) {
	home := t.TempDir()
	touch(t, home, "a/.env")
	defer func(c func() time.Time) { walkClock = c }(walkClock)
	start := time.Now()
	calls := 0
	walkClock = func() time.Time { calls++; return start.Add(time.Duration(calls*calls) * WalkMaxTime) }
	for i := range 1100 {
		touch(t, home, filepath.Join("many", strings.Repeat("d", 1+i%7), "f"+string(rune('a'+i%26))+strings.Repeat("x", i/26)))
	}
	_, bound, err := expandHide(home, []string{"**/.env"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bound, "longer than") {
		t.Errorf("the walk was not bounded in time: %q", bound)
	}
}

func TestCheckPatternDoubleStar(t *testing.T) {
	for _, bad := range []string{"**", "**/", "a**/x", "/**/.env"} {
		if checkPattern(bad) == nil {
			t.Errorf("checkPattern(%q) accepted it", bad)
		}
	}
	for _, ok := range []string{"**/.env", "projects/**/.env.*"} {
		if err := checkPattern(ok); err != nil {
			t.Errorf("checkPattern(%q): %v", ok, err)
		}
	}
}

// TestOverlayEntries: an overlaid project file replaces a hide pattern's
// entry for the same file, read-only, and a scanned file without values
// stays visible; outside the namespace view nothing is overlaid and the plan
// says why.
func TestOverlayEntries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no filesystem view")
	}
	home := t.TempDir()
	touch(t, home, "proj/.env")
	touch(t, home, "proj/.env.local")
	touch(t, home, "other/.env")
	sess := t.TempDir()
	src := filepath.Join(sess, "fsview", "overlay", "0.copy")
	touch(t, sess, "fsview/overlay/0.copy")
	in := Input{Mode: ModeAuto, Available: func() Availability { return Availability{Namespace: true} }, Home: home, PasswdHome: home,
		SessionDir: sess, Hide: DefaultHide,
		Overlay: []Overlay{{Target: filepath.Join(home, "proj/.env"), Source: src}},
		Visible: []string{filepath.Join(home, "proj/.env.local")}}
	p, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	byTarget := map[string]Entry{}
	for _, e := range p.Entries {
		byTarget[e.Target] = e
	}
	if e := byTarget[filepath.Join(home, "proj/.env")]; e.Source != src || !e.ReadOnly || e.Origin != OverlayOrigin {
		t.Errorf("overlay entry = %+v", e)
	}
	if _, ok := byTarget[filepath.Join(home, "proj/.env.local")]; ok {
		t.Errorf("a scanned file without values is hidden")
	}
	if e, ok := byTarget[filepath.Join(home, "other/.env")]; !ok || !e.Hidden() {
		t.Errorf("another project's .env is not hidden: %+v", e)
	}
	if p.Overlaid != 1 || p.OverlaySkipped != "" {
		t.Errorf("overlaid %d, skipped %q", p.Overlaid, p.OverlaySkipped)
	}

	in.Available = func() Availability { return Availability{Reason: "no userns here"} }
	in.Mode = ModeAuto
	p, err = Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if p.Overlaid != 0 || !strings.Contains(p.OverlaySkipped, "no userns here") {
		t.Errorf("home mirror: overlaid %d, skipped %q", p.Overlaid, p.OverlaySkipped)
	}
}

// TestAncestorsAlwaysHidden: the .env files of the working directory's
// parents are hidden even when the home walk stops at its bound at once, in
// the namespace view at any absolute path; the home mirror hides those under
// $HOME and lists the rest as not covered.
func TestAncestorsAlwaysHidden(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no filesystem view")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	work := filepath.Join(home, "code", "app", "svc")
	touch(t, home, "code/.env")
	touch(t, home, "code/app/.env.production")
	touch(t, home, "code/app/notes.txt")
	touch(t, root, ".env") // above the home directory
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	defer func(n int) { walkEntries = n }(walkEntries)
	walkEntries = 1 // the home walk stops at once
	sess := t.TempDir()
	yes := func() Availability { return Availability{Namespace: true} }
	p, err := Build(Input{Mode: ModeNamespace, Available: yes, Home: home, PasswdHome: home, SessionDir: sess,
		Hide: DefaultHide, WorkDir: work})
	if err != nil {
		t.Fatal(err)
	}
	hidden := map[string]bool{}
	for _, e := range p.Entries {
		if e.Hidden() {
			hidden[e.Target] = true
		}
	}
	for _, want := range []string{filepath.Join(home, "code/.env"), filepath.Join(home, "code/app/.env.production"), filepath.Join(root, ".env")} {
		if !hidden[want] {
			t.Errorf("%s is not hidden (walk bound %q)", want, p.HideBound)
		}
	}
	if hidden[filepath.Join(home, "code/app/notes.txt")] {
		t.Error("a file that is no .env was hidden")
	}

	p, err = Build(Input{Mode: ModeHome, Home: home, PasswdHome: home, SessionDir: t.TempDir(), Hide: DefaultHide, WorkDir: work})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.Uncovered, filepath.Join(root, ".env")) {
		t.Errorf("the home mirror does not list the .env above $HOME as not covered: %v", p.Uncovered)
	}
}

// TestAbsoluteHidePatterns: absolute patterns, with and without **, are
// hidden at their paths; a negation takes matches out.
func TestAbsoluteHidePatterns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no filesystem view")
	}
	root := t.TempDir()
	touch(t, root, "srv/app/.env")
	touch(t, root, "opt/a/b/.env")
	touch(t, root, "opt/a/.env.example")
	touch(t, root, "opt/a/keep.txt")
	pats := []string{filepath.Join(root, "srv/app/.env"), filepath.Join(root, "opt") + "/**/.env*", "!**/*.example"}
	p, err := Build(Input{Mode: ModeNamespace, Available: func() Availability { return Availability{Namespace: true} },
		Home: t.TempDir(), PasswdHome: t.TempDir(), SessionDir: t.TempDir(), Hide: pats})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range p.Entries {
		got = append(got, strings.TrimPrefix(e.Target, root))
	}
	slices.Sort(got)
	if strings.Join(got, ",") != "/opt/a/b/.env,/srv/app/.env" {
		t.Errorf("hidden = %v", got)
	}
}

// TestWalkHomeShallowFirst: the walk is breadth first, so a project's .env a
// few levels down is hidden even when a large tree sorting before it
// exhausts the entry bound.
func TestWalkHomeShallowFirst(t *testing.T) {
	home := t.TempDir()
	for i := range 50 {
		if err := os.MkdirAll(filepath.Join(home, ".aaa-tool", "a", "b", "c", strconv.Itoa(i), "x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	env := filepath.Join(home, "src", "shop", ".env")
	if err := os.MkdirAll(filepath.Dir(env), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(env, []byte("K=v\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer func(n int) { walkEntries = n }(walkEntries)
	walkEntries = 30
	got, bound := walkHome(home, []string{"**/.env"})
	if !slices.Contains(got, "src/shop/.env") {
		t.Errorf("matches = %v, want src/shop/.env (bound %q)", got, bound)
	}
	if !strings.Contains(bound, "levels below home") {
		t.Errorf("bound = %q, want the level reached", bound)
	}
}
