// SPDX-License-Identifier: AGPL-3.0-only

package projectscan

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

// parseDotenv is a reference reading of a dotenv file for the tests: the
// value of every KEY, last occurrence wins, as the session's programs would
// read it (quotes removed, escapes in double quotes decoded, comments
// dropped). It follows the reading documented in dotenv.go.
func parseDotenv(t *testing.T, b []byte) map[string]string {
	t.Helper()
	b = bytes.TrimPrefix(b, []byte(bom))
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	out := map[string]string{}
	key := regexp.MustCompile(`^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.\-]*)[ \t]*[=:][ \t]*`)
	for len(s) > 0 {
		l, rest, _ := strings.Cut(s, "\n")
		if tl := strings.TrimLeft(l, " \t"); tl == "" || tl[0] == '#' {
			s = rest
			continue
		}
		m := key.FindStringSubmatchIndex(l)
		if m == nil {
			s = rest // a bare key
			continue
		}
		k := l[m[2]:m[3]]
		v := s[m[1]:]
		if v != "" && strings.ContainsRune("\"'`", rune(v[0])) {
			q := v[0]
			end := 1
			for end < len(v) && v[end] != q {
				if v[end] == '\\' && q != '\'' {
					end++
				}
				end++
			}
			val := v[1:end]
			if q == '"' {
				val = string(unescape([]byte(val)))
			}
			out[k] = val
			after := v[min(end+1, len(v)):]
			_, s, _ = strings.Cut(after, "\n")
			continue
		}
		val := l[m[1]:]
		if c := commentStart([]byte(val)); c >= 0 {
			val = val[:c]
		}
		out[k] = strings.TrimRight(val, " \t")
		s = rest
	}
	return out
}

// matrixValue is a generated value of the given shape.
func matrixValue(t *testing.T, prefix string) string {
	t.Helper()
	return prefix + strings.TrimPrefix(gen(t), "sk_")
}

// TestDotenvFormatMatrix is the dotenv matrix: every format a .env file
// is written in. The copy parses to the same keys, with every secret value
// replaced and no line of any value left anywhere in it; references, empty
// and non-secret values parse as before.
func TestDotenvFormatMatrix(t *testing.T) {
	pemBody := []string{matrixValue(t, "MIIE"), matrixValue(t, "Qk9"), matrixValue(t, "x2Z")}
	pem := "-----BEGIN PRIVATE KEY-----\n" + strings.Join(pemBody, "\n") + "\n-----END PRIVATE KEY-----"
	single := []string{matrixValue(t, "s1"), matrixValue(t, "s2")}
	secrets := map[string]string{
		"PEM_PRIVATE_KEY":    pem,
		"SINGLE_MULTI_TOKEN": strings.Join(single, "\n"),
		"ESCAPED_SECRET":     matrixValue(t, "e") + `\n` + matrixValue(t, "f"),
		"EXPORTED_TOKEN":     matrixValue(t, "x"),
		"SPACED_API_KEY":     matrixValue(t, "sp"),
		"CRLF_SECRET":        matrixValue(t, "cr"),
		"INLINE_TOKEN":       matrixValue(t, "in"),
		"QUOTED_HASH_SECRET": matrixValue(t, "qh") + "#" + matrixValue(t, "qi"),
		"EQUALS_PASSWORD":    matrixValue(t, "eq") + "=" + matrixValue(t, "er"),
		"DUP_TOKEN":          matrixValue(t, "d1"),
		"BACKTICK_SECRET":    matrixValue(t, "bt"),
		"SERVICE_JSON_KEY":   `{"type":"service_account","private_key":"` + matrixValue(t, "pk") + `"}`,
		"TRAILING_TOKEN":     matrixValue(t, "tr"),
		"app.secret-key":     matrixValue(t, "dot"),
		"SHORT_PASSWORD":     "hunter2",
		"LAST_SECRET":        matrixValue(t, "last"),
		"QUOTE_START_PASS":   "\"" + matrixValue(t, "qs") + "\"" + matrixValue(t, "qt"),
		"SINGLE_ESC_TOKEN":   "'" + matrixValue(t, "se") + "\\'" + matrixValue(t, "sf") + "'",
	}
	dupFirst := matrixValue(t, "d0")
	atPass, pctPass := "p@"+matrixValue(t, "at"), "p%40"+matrixValue(t, "pc")
	env := bom +
		"# a comment line\n" +
		"PEM_PRIVATE_KEY=\"" + secrets["PEM_PRIVATE_KEY"] + "\"\n" +
		"SINGLE_MULTI_TOKEN='" + secrets["SINGLE_MULTI_TOKEN"] + "'\n" +
		"ESCAPED_SECRET=\"" + secrets["ESCAPED_SECRET"] + "\"\n" +
		"export EXPORTED_TOKEN=" + secrets["EXPORTED_TOKEN"] + "\n" +
		"export BARE_KEY\n" +
		"SPACED_API_KEY = " + secrets["SPACED_API_KEY"] + "\n" +
		"CRLF_SECRET=" + secrets["CRLF_SECRET"] + "\r\n" +
		"INLINE_TOKEN=" + secrets["INLINE_TOKEN"] + " # inline comment\n" +
		"QUOTED_HASH_SECRET=\"" + secrets["QUOTED_HASH_SECRET"] + "\" # quoted with a comment\n" +
		"EQUALS_PASSWORD=" + secrets["EQUALS_PASSWORD"] + "\n" +
		"EMPTY_SECRET=\n" +
		"EMPTY_QUOTED_TOKEN=\"\"\n" +
		"DUP_TOKEN=" + dupFirst + "\n" +
		"DUP_TOKEN=" + secrets["DUP_TOKEN"] + "\n" +
		"INTERP_SECRET=${OTHER_SECRET}\n" +
		"REF_TOKEN=$OTHER_TOKEN\n" +
		"BACKTICK_SECRET=`" + secrets["BACKTICK_SECRET"] + "`\n" +
		"SERVICE_JSON_KEY='" + secrets["SERVICE_JSON_KEY"] + "'\n" +
		"TRAILING_TOKEN=" + secrets["TRAILING_TOKEN"] + "   \n" +
		"app.secret-key=" + secrets["app.secret-key"] + "\n" +
		"SHORT_PASSWORD=" + secrets["SHORT_PASSWORD"] + "\n" +
		"AT_DB_URL=postgres://app:" + atPass + "@db.internal:5432/app\n" +
		"PCT_DB_URL=postgres://app:" + pctPass + "@db.internal/app\n" +
		"PORT=8080\n" +
		"PUBLIC_URL=https://example.test/a#b\n" +
		"QUOTE_START_PASS=" + secrets["QUOTE_START_PASS"] + "\n" +
		"SINGLE_ESC_TOKEN=" + secrets["SINGLE_ESC_TOKEN"] + "\n" +
		"LAST_SECRET=" + secrets["LAST_SECRET"] // no trailing newline

	dir := t.TempDir()
	write(t, dir, ".env", env)
	r, err := Scan(dir, Options{KeepContent: true})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Wipe()
	if len(r.Unparsed) != 0 {
		t.Fatalf("the matrix was not parsed: %+v", r.Unparsed)
	}
	out, err := r.Render(".env", func(f Finding) (string, error) {
		s, b := fakePlaceholder(f)
		return Fit(f, s, b), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	before, after := parseDotenv(t, []byte(env)), parseDotenv(t, out)
	if len(before) != len(after) {
		t.Errorf("the copy has %d keys, the file %d", len(after), len(before))
	}
	all := map[string]string{"AT_DB_URL": atPass, "PCT_DB_URL": pctPass, "DUP_TOKEN#1": dupFirst}
	for k, v := range secrets {
		all[k] = v
	}
	for k, v := range all {
		for _, frag := range strings.FieldsFunc(v, func(r rune) bool { return r == '\n' || r == '#' || r == '=' || r == '"' || r == '@' }) {
			if len(frag) >= 6 && bytes.Contains(out, []byte(frag)) {
				t.Errorf("%s: part of its value is left in the copy", k)
			}
		}
	}
	for k, v := range secrets {
		got, ok := after[k]
		if !ok || got == v || got == "" {
			t.Errorf("%s: not replaced (present %v)", k, ok)
		}
	}
	if got := after["SHORT_PASSWORD"]; got != strings.Repeat("Q", len(secrets["SHORT_PASSWORD"])) {
		t.Errorf("a short password does not get its placeholder: %q", got)
	}
	for _, k := range []string{"PORT", "PUBLIC_URL", "INTERP_SECRET", "REF_TOKEN", "EMPTY_SECRET", "EMPTY_QUOTED_TOKEN"} {
		if after[k] != before[k] {
			t.Errorf("%s changed: %q, was %q", k, after[k], before[k])
		}
	}
	for _, k := range []string{"AT_DB_URL", "PCT_DB_URL"} {
		if !strings.HasPrefix(after[k], "postgres://app:") || !strings.Contains(after[k], "@db.internal") {
			t.Errorf("%s: the URL around the password changed: %q", k, after[k])
		}
	}
	if !bytes.HasPrefix(out, []byte(bom)) || !bytes.Contains(out, []byte("\r\n")) || bytes.HasSuffix(out, []byte("\n")) {
		t.Error("the copy lost the byte order mark, the CRLF line or the missing final newline")
	}
}

// TestDotenvUnparsedFailsClosed: lines the dotenv parsers read differently,
// or that are not KEY=VALUE, make the file unparsed: it is hidden, never
// copied.
func TestDotenvUnparsedFailsClosed(t *testing.T) {
	v := gen(t)
	for name, body := range map[string]string{
		"unterminated quote":     "API_TOKEN=\"" + v + "\nOTHER=1\n",
		"text after multi-line":  "PEM_KEY=\"" + v + "\n" + v + "\"tail\n",
		"not key value":          "API_TOKEN " + v + "\n",
		"unterminated multiline": "PEM_KEY='-----BEGIN\n" + v + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, ".env", body)
			r, err := Scan(dir, Options{KeepContent: true})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Wipe()
			if len(r.Unparsed) != 1 {
				t.Fatalf("unparsed = %+v", r.Unparsed)
			}
			if out, err := r.Render(".env", func(Finding) (string, error) { return "x", nil }); err != ErrUnparsed || out != nil {
				t.Errorf("an unparsed file was rendered: %v", err)
			}
			if len(r.FilesWithFindings()) != 0 {
				t.Error("an unparsed file is listed for the overlay")
			}
		})
	}
}

// TestYAMLBlockScalarFailsClosed: a secret key whose value is a YAML block
// is on the lines below; the file is hidden.
func TestYAMLBlockScalarFailsClosed(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "config/app.yaml", "db:\n  password: |\n    "+gen(t)+"\n")
	r, err := Scan(dir, Options{KeepContent: true})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Wipe()
	if len(r.Unparsed) != 1 || r.Unparsed[0].File != "config/app.yaml" {
		t.Errorf("unparsed = %+v", r.Unparsed)
	}
}

// TestAllKeys: with all-keys, a value under a key whose name does not say
// secret is replaced too, and a URL is replaced whole; references, empty
// values, comments and booleans are not.
func TestAllKeys(t *testing.T) {
	dir := t.TempDir()
	stripe, url, num := gen(t), "https://u:"+gen(t)+"@api.example.test/", "12345678901234"
	write(t, dir, "deploy/.envrc", "export STRIPE="+stripe+"\nWEBHOOK="+url+"\nDEBUG=true\nREF=${OTHER}\nEMPTY=\n# STRIPE=commented\nACCOUNT="+num+"\n")
	p, err := ParsePattern("all-keys:**/.envrc")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Scan(dir, Options{KeepContent: true, Extra: []Pattern{p}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Wipe()
	got := map[string]bool{}
	for _, f := range r.Findings {
		got[f.Key] = true
	}
	for _, k := range []string{"STRIPE", "WEBHOOK", "ACCOUNT"} {
		if !got[k] {
			t.Errorf("%s not found with all-keys", k)
		}
	}
	for _, k := range []string{"DEBUG", "REF", "EMPTY"} {
		if got[k] {
			t.Errorf("%s taken for a value", k)
		}
	}
	// Without all-keys, STRIPE is no secret by its name.
	r2, _ := Scan(dir, Options{Extra: []Pattern{{Glob: "**/.envrc"}}})
	defer r2.Wipe()
	if len(r2.Findings) != 1 || r2.Findings[0].Key != "WEBHOOK.password" {
		t.Errorf("without all-keys: %d findings", len(r2.Findings))
	}
}

func TestParsePattern(t *testing.T) {
	for _, bad := range []string{"", "**", "/abs/.env", "../x", "a**/b", "all-keys:"} {
		if _, err := ParsePattern(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if p, err := ParsePattern("all-keys:config/**/*.secrets"); err != nil || !p.AllKeys || p.Glob != "config/**/*.secrets" {
		t.Errorf("all-keys entry = %+v %v", p, err)
	}
	if !MatchGlob("config/**/*.secrets", "config/a/b/x.secrets") || MatchGlob("config/**/*.secrets", "other/x.secrets") {
		t.Error("MatchGlob")
	}
}
