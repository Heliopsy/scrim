// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package tools

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/leak"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// overlayScript is what a session does with an overlaid project: read the
// project's .env and a sibling project's, load the .env as a program would,
// send the inferred-bound key to its host and to another host, and send an
// unbound value. Each step prints its status.
const overlayScript = `
cat .env; echo "--- end of .env"
cat matrix.env; echo "--- end of matrix.env"
cat "$HOME/other/.env" >/dev/null 2>&1; echo "sibling=$?"
set -a; . ./.env; set +a
curl -sS --max-time 10 -H "Authorization: Bearer $ACME_API_KEY" https://` + harness.APIHost + `/v1/whoami; echo " bound=$?"
curl -sS --max-time 10 -o /dev/null -w 'elsewhere=%{http_code}' -H "Authorization: Bearer $ACME_API_KEY" https://` + harness.OtherHost + `/a; echo
curl -sS --max-time 10 -o /dev/null -w 'unbound=%{http_code}' -H "Authorization: Bearer $MYSTERY_SECRET" https://` + harness.OtherHost + `/b; echo
`

// TestProjectOverlay is the project file overlay (run.project-overlay on, the
// stricter mode) with a real scrim proxy and curl under scrim run: inside the
// session the project's .env shows placeholders and the real values are not readable, the key
// bound by the URL in the same file reaches its host as the real value and
// is refused toward another host, an unbound value is refused everywhere,
// and another project's .env under the home directory is hidden.
func TestProjectOverlay(t *testing.T) {
	bin := harness.Require(t)
	harness.LookPath(t, "curl")
	key, mystery, sibling := leak.Generate(leak.KindAPIKey), leak.Generate(leak.KindAPIKey), leak.Generate(leak.KindPassword)
	api := &echoAPI{token: key.Value()}
	other := &echoAPI{}
	pki := harness.NewPKI(t)
	harness.ServeTLS(t, pki, harness.APIHost, api)
	harness.ServeTLS(t, pki, harness.OtherHost, other)
	d := harness.Start(t, bin, harness.Options{
		// The store holds nothing the project uses.
		Secrets:    map[string]string{"unrelated": leak.Generate(leak.KindPassword).Value()},
		Upstream:   "http://" + harness.FreePort(t),
		UpstreamCA: pki.CAPEM,
	})
	proj := filepath.Join(d.Home, "shop")
	files := map[string]string{
		filepath.Join(proj, ".env"): "# shop settings\nACME_API_URL=https://" + harness.APIHost + "/v1\n" +
			"ACME_API_KEY=" + key.Value() + "\nMYSTERY_SECRET=\"" + mystery.Value() + "\"\nPORT=8080\n",
		filepath.Join(d.Home, "other", ".env"): "DB_PASSWORD=" + sibling.Value() + "\n",
	}
	for p, body := range files {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	matrix, mseeds, keys := dotenvMatrix()
	if err := os.WriteFile(filepath.Join(proj, "matrix.env"), []byte(matrix), 0o600); err != nil {
		t.Fatal(err)
	}
	checker := leak.NewChecker(append([]leak.Seed{key, mystery, sibling}, mseeds...))

	r := d.Run(t, proj, []string{"SCRIM_RUN_PROJECT_OVERLAY=true"}, "sh", "-c", overlayScript)
	out := r.Output()
	t.Logf("session output:\n%s", out)
	if r.Code != 0 {
		t.Fatalf("scrim run exit %d", r.Code)
	}
	if f := checker.Check(leak.Capture{Body: []byte(out)}); len(f) > 0 {
		raw, _ := json.Marshal(f)
		t.Fatalf("the session saw a real value: %s", raw)
	}
	env, _, _ := strings.Cut(r.Stdout, "--- end of .env")
	if !strings.Contains(env, "# shop settings\nACME_API_URL=https://"+harness.APIHost+"/v1\nACME_API_KEY=") ||
		!strings.Contains(env, "\nPORT=8080\n") || !strings.Contains(env, "MYSTERY_SECRET=\"") {
		t.Errorf("the copy of .env lost its other lines:\n%s", env)
	}
	_, rest, _ := strings.Cut(r.Stdout, "--- end of .env\n")
	copyOf, _, _ := strings.Cut(rest, "--- end of matrix.env")
	for _, k := range keys {
		if !strings.Contains(copyOf, k+"=") && !strings.Contains(copyOf, k+" = ") {
			t.Errorf("matrix.env copy lost key %s", k)
		}
	}
	for _, keep := range []string{"INTERP_SECRET=${OTHER_SECRET}", "REF_TOKEN=$OTHER_TOKEN", "PORT=8080", "EMPTY_SECRET="} {
		if !strings.Contains(copyOf, keep) {
			t.Errorf("matrix.env copy changed %q", keep)
		}
	}
	// A short value is registered like any other: its placeholder, not the
	// value or asterisks.
	if !strings.Contains(copyOf, "SHORT_PASSWORD=") || strings.Contains(copyOf, "SHORT_PASSWORD=hunter2") ||
		strings.Contains(copyOf, "SHORT_PASSWORD=*******") {
		t.Errorf("matrix.env copy does not show the short password's placeholder")
	}
	if v := lineValue(r.Stdout, "sibling"); v == "" || v == "0" {
		t.Errorf("another project's .env was readable (exit %q)", v)
	}
	if got := api.requests(); len(got) != 1 || got[0].Auth != "Bearer "+key.Value() {
		t.Errorf("the bound host did not receive the real key (%d requests)", len(got))
	}
	if !strings.Contains(r.Stdout, "bound=0") {
		t.Errorf("the request to the bound host failed")
	}
	for _, k := range []string{"elsewhere", "unbound"} {
		if v := lineValue(r.Stdout, k); v != "403" && v != "503" {
			t.Errorf("%s: status %q, want a refusal", k, v)
		}
	}
	if got := other.requests(); len(got) != 0 {
		t.Errorf("another host received %d requests carrying a placeholder", len(got))
	}
	for _, want := range []string{
		".env: shown with placeholders, read-only",
		"ACME_API_KEY (line 3): injected toward " + harness.APIHost,
		"MYSTERY_SECRET (line 4): unbound",
	} {
		if !strings.Contains(r.Stderr, want) {
			t.Errorf("scrim run did not print %q", want)
		}
	}
}

// dotenvMatrix is a dotenv file in every format the overlay reads (the
// same matrix as projectscan's TestDotenvFormatMatrix, with generated
// values): its text, the values that must not be left in the copy, and the
// keys the copy must keep.
func dotenvMatrix() (string, []leak.Seed, []string) {
	var seeds []leak.Seed
	v := func() string {
		s := leak.Generate(leak.KindAPIKey)
		seeds = append(seeds, s)
		return s.Value()
	}
	env := "\xef\xbb\xbf# comment\n" +
		"PEM_PRIVATE_KEY=\"-----BEGIN PRIVATE KEY-----\n" + v() + "\n" + v() + "\n-----END PRIVATE KEY-----\"\n" +
		"SINGLE_MULTI_TOKEN='" + v() + "\n" + v() + "'\n" +
		"ESCAPED_SECRET=\"" + v() + "\\n" + v() + "\"\n" +
		"export EXPORTED_TOKEN=" + v() + "\n" +
		"SPACED_API_KEY = " + v() + "\n" +
		"CRLF_SECRET=" + v() + "\r\n" +
		"INLINE_TOKEN=" + v() + " # comment\n" +
		"QUOTED_HASH_SECRET=\"" + v() + "#" + v() + "\" # comment\n" +
		"EQUALS_PASSWORD=" + v() + "=" + v() + "\n" +
		"EMPTY_SECRET=\n" +
		"DUP_TOKEN=" + v() + "\n" +
		"DUP_TOKEN=" + v() + "\n" +
		"INTERP_SECRET=${OTHER_SECRET}\n" +
		"REF_TOKEN=$OTHER_TOKEN\n" +
		"BACKTICK_SECRET=`" + v() + "`\n" +
		"SERVICE_JSON_KEY='{\"private_key\":\"" + v() + "\"}'\n" +
		"TRAILING_TOKEN=" + v() + "   \n" +
		"app.secret-key=" + v() + "\n" +
		"SHORT_PASSWORD=hunter2\n" +
		"AT_DB_URL=postgres://app:p@" + v() + "@db.internal:5432/app\n" +
		"PCT_DB_URL=postgres://app:p%40" + v() + "@db.internal/app\n" +
		"PORT=8080\n" +
		"LAST_SECRET=" + v()
	keys := []string{"PEM_PRIVATE_KEY", "SINGLE_MULTI_TOKEN", "ESCAPED_SECRET", "EXPORTED_TOKEN", "SPACED_API_KEY", "CRLF_SECRET",
		"INLINE_TOKEN", "QUOTED_HASH_SECRET", "EQUALS_PASSWORD", "DUP_TOKEN", "BACKTICK_SECRET", "SERVICE_JSON_KEY",
		"TRAILING_TOKEN", "app.secret-key", "AT_DB_URL", "PCT_DB_URL", "LAST_SECRET"}
	return env, seeds, keys
}
