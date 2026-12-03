// SPDX-License-Identifier: AGPL-3.0-only

package projectscan

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
)

// fakePlaceholder stands in for the daemon's: a bracket placeholder per
// value, and a shaped one made of letters and digits of the same length.
func fakePlaceholder(f Finding) (shaped, bracket string) {
	sum := sha256.Sum256([]byte(plain(f)))
	h := hex.EncodeToString(sum[:])
	bracket = "\u27e6scrim:project:01" + h[:16] + "\u27e7"
	shaped = strings.Repeat("Q", len(plain(f)))
	return shaped, bracket
}

// TestRenderReplacesOnlyTheValues is the overlay copy: every format keeps its
// comments, quotes, export, keys and other lines byte for byte, a URL
// password is replaced alone and percent-encoded, an escaped double-quoted
// value takes the decoded value's placeholder, and no value is left.
func TestRenderReplacesOnlyTheValues(t *testing.T) {
	dir := t.TempDir()
	v := map[string]string{}
	for _, k := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		v[k] = gen(t)
	}
	env := "# keep this comment\r\n" +
		"export OPENAI_API_KEY=" + v["a"] + "\n" +
		"STRIPE_SECRET_KEY=\"" + v["b"] + "\" # live key\n" +
		"SINGLE_TOKEN='" + v["c"] + "'\n" +
		"DATABASE_URL=postgres://app:" + v["d"] + "@db.internal:5432/app?sslmode=require\n" +
		"ESCAPED_SECRET=\"" + v["e"] + "\\nmore\"\n" +
		"PORT=8080\n" +
		"DEBUG=true\n"
	write(t, dir, ".env", env)
	write(t, dir, "config/app.yaml", "database:\n  host: db.internal\n  password: "+v["f"]+"\n  pool: 5\n")
	write(t, dir, "appsettings.json", "{\n  \"ApiKey\": \""+v["g"]+"\",\n  \"Timeout\": 30\n}\n")

	r, err := Scan(dir, Options{KeepContent: true})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Wipe()
	want := []string{".env", "appsettings.json", "config/app.yaml"}
	if got := r.FilesWithFindings(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("files with findings = %v", got)
	}
	var seen []string
	place := func(f Finding) (string, error) {
		seen = append(seen, f.Key)
		if f.Key == "ESCAPED_SECRET" && !f.Decoded() {
			t.Errorf("an escaped value got its raw form, not the decoded one the application reads")
		}
		s, b := fakePlaceholder(f)
		if f.Key == "SINGLE_TOKEN" {
			s = "has'quote" // not safe anywhere: the bracket form is used
		}
		return Fit(f, s, b), nil
	}
	out, err := r.Render(".env", place)
	if err != nil {
		t.Fatal(err)
	}
	got := string(out)
	for k, val := range v {
		if strings.Contains(got, val) {
			t.Errorf("value %s left in the copy", k)
		}
	}
	lines := strings.Split(got, "\n")
	if lines[0] != "# keep this comment\r" || lines[6] != "PORT=8080" || lines[7] != "DEBUG=true" || lines[8] != "" {
		t.Errorf("unchanged lines changed:\n%s", got)
	}
	if lines[1] != "export OPENAI_API_KEY="+strings.Repeat("Q", len(v["a"])) {
		t.Errorf("export line = %q", lines[1])
	}
	if !strings.HasPrefix(lines[2], "STRIPE_SECRET_KEY=\"Q") || !strings.HasSuffix(lines[2], "\" # live key") {
		t.Errorf("double-quoted line = %q", lines[2])
	}
	if !strings.HasPrefix(lines[3], "SINGLE_TOKEN='\u27e6scrim:project:01") || !strings.HasSuffix(lines[3], "\u27e7'") {
		t.Errorf("single-quoted line with an unsafe shaped placeholder = %q", lines[3])
	}
	// Only the password of the DSN changes, and the URL still parses with
	// the placeholder as its password.
	dsn := strings.TrimPrefix(lines[4], "DATABASE_URL=")
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("the DSN no longer parses: %v", err)
	}
	pw, _ := u.User.Password()
	if u.User.Username() != "app" || u.Host != "db.internal:5432" || u.RawQuery != "sslmode=require" || pw != strings.Repeat("Q", len(v["d"])) {
		t.Errorf("DSN = %q", dsn)
	}
	if !strings.HasPrefix(lines[5], "ESCAPED_SECRET=\"") || strings.Contains(lines[5], "more") {
		t.Errorf("escaped line = %q", lines[5])
	}

	y, err := r.Render("config/app.yaml", place)
	if err != nil {
		t.Fatal(err)
	}
	if string(y) != "database:\n  host: db.internal\n  password: "+strings.Repeat("Q", len(v["f"]))+"\n  pool: 5\n" {
		t.Errorf("yaml copy = %q", y)
	}
	j, err := r.Render("appsettings.json", place)
	if err != nil {
		t.Fatal(err)
	}
	if string(j) != "{\n  \"ApiKey\": \""+strings.Repeat("Q", len(v["g"]))+"\",\n  \"Timeout\": 30\n}\n" {
		t.Errorf("json copy = %q", j)
	}
}

func TestRenderFailsClosed(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".env", "API_TOKEN="+gen(t)+"\n")
	r, err := Scan(dir, Options{KeepContent: true})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Wipe()
	if out, err := r.Render(".env", func(Finding) (string, error) { return "", ErrChanged }); err == nil || out != nil {
		t.Errorf("Render returned a copy although a value had no placeholder")
	}
	r2, _ := Scan(dir, Options{})
	defer r2.Wipe()
	if _, err := r2.Render(".env", func(Finding) (string, error) { return "x", nil }); err != ErrNoContent {
		t.Errorf("Render without kept content: %v", err)
	}
}

func TestFitPercentEncodesAURLPassword(t *testing.T) {
	f := Finding{inURL: true}
	if got := Fit(f, "", "\u27e6scrim:a-b:01ff\u27e7"); got != "%E2%9F%A6scrim%3Aa-b%3A01ff%E2%9F%A7" {
		t.Errorf("Fit = %q", got)
	}
	if got := Fit(f, "abc~DEF-123", "x"); got != "abc~DEF-123" {
		t.Errorf("a URL-safe shaped placeholder was not kept: %q", got)
	}
	if got := Fit(Finding{quote: '"'}, "ab$cd", "b"); got != "b" {
		t.Errorf("a shaped placeholder with $ was written into a file: %q", got)
	}
}

func TestPlaceholdersAreNotValues(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".env", "API_TOKEN=\u27e6scrim:project-env-api-token:01abcdef0123456789\u27e7\n")
	r, err := Scan(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Wipe()
	if len(r.Findings) != 0 {
		t.Errorf("a placeholder copied into a project file was taken for a value")
	}
}

func TestScanRecordsURLHosts(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".env", "ACME_API_URL=https://api.acme.test/v1\nDATABASE_URL=postgres://u:"+gen(t)+"@DB.Internal:5432/x\nNOT_URL=hello\n")
	r, err := Scan(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Wipe()
	got := map[string]string{}
	for _, u := range r.URLs {
		got[u.Key] = u.Host
	}
	if got["ACME_API_URL"] != "api.acme.test" || got["DATABASE_URL"] != "db.internal" || len(got) != 2 {
		t.Errorf("URL hosts = %v", got)
	}
}
