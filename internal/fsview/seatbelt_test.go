// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package fsview

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// refMatch is the namespace view's matching, the reference the translation
// must agree with: path.Match per segment, ** for any number of segments.
func refMatch(pat, rel string) bool {
	return refSegs(strings.Split(pat, "/"), strings.Split(rel, "/"))
}

func refSegs(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for i := 0; i <= len(segs); i++ {
				if refSegs(pat[1:], segs[i:]) {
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

// TestGlobRegex checks the translation against the reference matcher on a
// set of paths, in their own case and upper-cased (APFS is case-insensitive
// by default, so the rule must hold for both).
func TestGlobRegex(t *testing.T) {
	const home = "/Users/dev"
	paths := []string{
		".ssh/id_ed25519", ".ssh/id_ed25519.pub", ".ssh/id_rsa", ".ssh/known_hosts", ".ssh/sub/id_x",
		".env", "proj/.env", "proj/a/b/.env", "proj/.env.local", "proj/.env.example", "proj/prod.env",
		"proj/.envrc", "proj/env", ".aws/credentials", ".aws/config", "a.b", "axb", "a/b", "x1", "xa", "x/1",
		"proj/a/b/c/d/e/f/g/h/i/.env", "dir with space/.env", "café/.env",
	}
	patterns := []string{
		".ssh/id_*", ".ssh/id_*.pub", "**/.env", "**/.env.*", "**/*.env", "**/*.example", ".aws/credentials",
		"a.b", "a?b", "x[0-9]", "x[^0-9]", "proj/**/.env", "proj/**", "*/.env", "dir with space/.env",
		`a\.b`, "x[abc]", "a[^0-9]b",
	}
	for _, pat := range patterns {
		base := home
		if strings.HasPrefix(pat, "**/") {
			base = ""
		}
		body, err := globRegex(base, pat)
		if err != nil {
			t.Errorf("%q: %v", pat, err)
			continue
		}
		re, err := regexp.Compile(anchor(body) + "$")
		if err != nil {
			t.Errorf("%q: regex %q does not compile: %v", pat, body, err)
			continue
		}
		for _, rel := range paths {
			want := refMatch(pat, rel)
			for _, p := range []string{home + "/" + rel, dataVolume + home + "/" + rel} {
				if got := re.MatchString(p); got != want {
					t.Errorf("%q on %s: regex %v, glob %v (%s)", pat, p, got, want, re)
				}
				if up := asciiUpper(p); want && !re.MatchString(up) {
					t.Errorf("%q does not match %s in upper case", pat, up)
				}
			}
		}
		if base == "" && refMatch(pat, "proj/.env") && !re.MatchString("/opt/elsewhere/proj/.env") {
			t.Errorf("%q with a leading ** does not match outside the home directory", pat)
		}
	}
}

func asciiUpper(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}, s)
}

// TestGlobRegexRefuses: what cannot be written as an exact rule is refused,
// never approximated.
func TestGlobRegexRefuses(t *testing.T) {
	for _, pat := range []string{`a\`, "[a-Z]", "[a-]", `[\]]`, "x[", `a"b`, "a**b/c", "[^]", "x]y", "a^b", "a\tb", "[0-z]"} {
		if body, err := globRegex("/Users/dev", pat); err == nil {
			t.Errorf("%q translated to %q, want a refusal", pat, body)
		}
	}
	for _, p := range []string{"/Users/a\"b", `/Users/a\b`, "/Users/a\nb", "relative"} {
		if _, err := literalRegex(p); err == nil {
			t.Errorf("path %q accepted", p)
		}
	}
	if _, err := SeatbeltProfile(SeatbeltInput{Homes: []string{"/Users/dev"}, Hide: []string{"[a-Z]"}}); err == nil ||
		!strings.Contains(err.Error(), "cannot be translated") {
		t.Errorf("untranslatable pattern: %v", err)
	}
	if _, err := SeatbeltProfile(SeatbeltInput{Homes: []string{"/Users/dev"}, Deny: []string{`/tmp/a"b`}}); err == nil {
		t.Error("a path with a quote was written into the profile")
	}
}

// sbRule is one parsed rule of a generated profile.
type sbRule struct {
	allow   bool
	ops     []string
	re      *regexp.Regexp
	regular bool   // (vnode-type REGULAR-FILE)
	socket  string // remote unix-socket path-literal
}

var (
	ruleRE   = regexp.MustCompile(`^\((allow|deny) ([a-z*\- ]+?) (\(.*\))\)$`)
	regexRE  = regexp.MustCompile(`\(regex #"([^"]*)"\)`)
	socketRE = regexp.MustCompile(`\(remote unix-socket \(path-literal "([^"]*)"\)\)`)
)

// parseProfile reads a generated profile back into rules, failing on a line
// it does not know: the evaluator below then covers every rule.
func parseProfile(t *testing.T, prof string) []sbRule {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(prof), "\n")
	if lines[0] != "(version 1)" {
		t.Fatalf("first line %q", lines[0])
	}
	var out []sbRule
	for _, l := range lines[1:] {
		if strings.HasPrefix(l, ";") || l == "(allow default)" {
			continue
		}
		m := ruleRE.FindStringSubmatch(l)
		if m == nil {
			t.Fatalf("unknown line %q", l)
		}
		r := sbRule{allow: m[1] == "allow", ops: strings.Fields(m[2]), regular: strings.Contains(m[3], "(vnode-type REGULAR-FILE)")}
		if s := socketRE.FindStringSubmatch(m[3]); s != nil {
			r.socket = s[1]
		} else if x := regexRE.FindStringSubmatch(m[3]); x != nil {
			re, err := regexp.Compile(x[1])
			if err != nil {
				t.Fatalf("rule %q: %v", l, err)
			}
			r.re = re
		} else {
			t.Fatalf("no filter in %q", l)
		}
		out = append(out, r)
	}
	return out
}

func opMatches(ops []string, op string) bool {
	for _, o := range ops {
		if o == op || (strings.HasSuffix(o, "*") && strings.HasPrefix(op, strings.TrimSuffix(o, "*"))) {
			return true
		}
	}
	return false
}

// allowed evaluates the rules as Seatbelt does: the last matching rule
// wins, and the default allows.
func allowed(rules []sbRule, op, p string, regular bool) bool {
	ok := true
	for _, r := range rules {
		if !opMatches(r.ops, op) || r.re == nil || !r.re.MatchString(p) || (r.regular && !regular) {
			continue
		}
		ok = r.allow
	}
	return ok
}

func socketDenied(rules []sbRule, p string) bool {
	for _, r := range rules {
		if r.socket == p && !r.allow && opMatches(r.ops, "network-outbound") {
			return true
		}
	}
	return false
}

// TestSeatbeltProfile evaluates a generated profile: hidden paths are
// denied by any spelling, ! patterns uncover only exact matches of earlier
// patterns, never scrim's own files or a hidden directory's contents, and
// the admin socket cannot be connected to.
func TestSeatbeltProfile(t *testing.T) {
	// The kernel checks resolved paths: /var/folders is /private/var/folders.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	realHome := filepath.Join(root, "real-home")
	write(t, filepath.Join(realHome, ".ssh/id_ed25519"), "key")
	write(t, filepath.Join(realHome, ".ssh/id_ed25519.pub"), "pub")
	write(t, filepath.Join(realHome, ".config/gcloud/creds.json"), "x")
	write(t, filepath.Join(realHome, ".ssh/own.pub"), "own")
	// HOME is a symbolic link, as /var is to /private/var.
	home := filepath.Join(root, "home")
	if err := os.Symlink(realHome, home); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "state/scrim")
	write(t, filepath.Join(outside, "ca/key.pem"), "k")
	sock := filepath.Join(root, "run/admin.sock")
	prof, err := SeatbeltProfile(SeatbeltInput{
		Homes: []string{home},
		Hide:  []string{".ssh/id_*", "!.ssh/id_*.pub", ".config/gcloud", "!.config/gcloud/*.json", "**/.env", "!**/*.example", ".ssh/*.pub"},
		Paths: []string{".aws/credentials"},
		Entries: []Entry{
			{Target: filepath.Join(home, ".ssh/id_ed25519"), Origin: HideOrigin},
			{Target: outside, Dir: true, Origin: "state directory", Own: true},
		},
		Deny:    []string{sock, filepath.Join(root, "run/daemon.json")},
		Sockets: []string{sock},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("profile:\n%s", prof)
	rules := parseProfile(t, prof)
	for _, c := range []struct {
		path    string
		regular bool
		allow   bool
	}{
		{home + "/.ssh/id_ed25519", true, false},
		{realHome + "/.ssh/id_ed25519", true, false},
		{asciiUpper(realHome + "/.ssh/id_ed25519"), true, false},
		{dataVolume + realHome + "/.ssh/id_ed25519", true, false},
		{home + "/.ssh/id_rsa", true, false},               // not there yet: the pattern holds
		{home + "/.ssh/id_ed25519.pub", true, false},       // uncovered by !, hidden again by .ssh/*.pub
		{home + "/.ssh/known_hosts", true, true},           // never hidden
		{home + "/.config/gcloud", false, false},           // a hidden directory ...
		{home + "/.config/gcloud/creds.json", true, false}, // ... whole: ! does not reach inside
		{home + "/.aws/credentials", true, false},          // profile path, absent: hidden
		{home + "/proj/a/.env", true, false},
		{"/opt/proj/.env", true, false},    // ** anywhere
		{home + "/proj/.env", false, true}, // a directory named .env (a virtualenv)
		{home + "/proj/x.env.example", true, true},
		{outside + "/ca/key.pem", true, false},
		{root + "/run/daemon.json", true, false},
		{root + "/run/agent.sock", true, true}, // the agent API next to the admin socket
		{home + "/notes.txt", true, true},
	} {
		if got := allowed(rules, "file-read-data", c.path, c.regular); got != c.allow {
			t.Errorf("read %s: allowed %v, want %v", c.path, got, c.allow)
		}
		if got := allowed(rules, "file-write-data", c.path, c.regular); got != c.allow {
			t.Errorf("write %s: allowed %v, want %v", c.path, got, c.allow)
		}
	}
	// Moving a hidden path's parent would move it out from under its rule.
	for _, dir := range []string{home + "/.ssh", realHome + "/.ssh", realHome, filepath.Dir(outside), home + "/.config"} {
		if allowed(rules, "file-write-unlink", dir, false) {
			t.Errorf("rename of %s allowed", dir)
		}
	}
	if !allowed(rules, "file-write-unlink", home+"/proj", false) {
		t.Error("rename of an unrelated directory denied")
	}
	if !socketDenied(rules, sock) {
		t.Errorf("admin socket %s can be connected to", sock)
	}
	if real, _ := filepath.EvalSymlinks(root); real != root && !socketDenied(rules, filepath.Join(real, "run/admin.sock")) {
		t.Error("admin socket's real path can be connected to")
	}
}

// TestBuildSeatbelt: auto picks the Seatbelt view where it works and the
// namespace view does not, and a replacement is hidden rather than shown.
func TestBuildSeatbelt(t *testing.T) {
	dir, sess, gen := home(t)
	sb := func() Availability { return Availability{Seatbelt: true, Reason: "no namespaces"} }
	for _, mode := range []string{ModeAuto, ModeSeatbelt} {
		p, err := Build(Input{Mode: mode, Available: sb, Home: dir, PasswdHome: dir, SessionDir: sess, Hide: DefaultHide,
			Paths: []Path{{Home: ".aws/credentials", Source: gen, Origin: "aws"}}})
		if err != nil {
			t.Fatal(err)
		}
		if p.Mode != ModeSeatbelt || p.Fallback != "" {
			t.Fatalf("%s: plan = %+v", mode, p)
		}
		m := byHome(p.Entries)
		if e := m[".aws/credentials"]; !e.Hidden() {
			t.Errorf("%s: replacement shown under Seatbelt: %+v", mode, e)
		}
		if _, ok := m[".ssh/id_ed25519"]; !ok {
			t.Errorf("%s: entries = %v", mode, m)
		}
	}
	if _, err := Build(Input{Mode: ModeSeatbelt, Available: no, Home: dir, SessionDir: sess}); err == nil ||
		!strings.Contains(err.Error(), "run.fs-view is seatbelt") {
		t.Errorf("seatbelt without sandbox-exec: %v", err)
	}
	if g := Gaps(ModeSeatbelt); len(g) == 0 || !strings.Contains(strings.Join(g, " "), "fixed path") {
		t.Errorf("seatbelt gaps = %v", g)
	}
}
