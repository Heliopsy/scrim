// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/fsview"
)

// fakeCertutil records certutil calls and creates nothing.
type fakeCertutil struct {
	missing bool
	calls   []string
}

func (f *fakeCertutil) LookPath(name string) (string, error) {
	if f.missing {
		return "", errors.New("not found")
	}
	return "/usr/bin/" + name, nil
}

func (f *fakeCertutil) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args[:3], " "))
	return nil, nil
}

func useCertutil(t *testing.T, f *fakeCertutil) {
	old := nssRunner
	nssRunner = f
	t.Cleanup(func() { nssRunner = old })
}

func caFile(t *testing.T) string {
	p := filepath.Join(t.TempDir(), FileCA)
	if err := os.WriteFile(p, []byte("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func activeView(mode string) *fsview.Plan {
	return &fsview.Plan{Mode: mode, Entries: []fsview.Entry{{Target: "/x/.env", Origin: fsview.AncestorOrigin}}}
}

func TestSessionNSSDBMountsOverTheUsersDatabase(t *testing.T) {
	home := t.TempDir()
	real := filepath.Join(home, ".pki", "nssdb")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	f := &fakeCertutil{}
	useCertutil(t, f)
	dir := t.TempDir()
	v := activeView(fsview.ModeNamespace)
	w, err := showSessionNSSDB(context.Background(), v, dir, home, caFile(t), true, false)
	if err != nil || w != "" {
		t.Fatalf("warning %q, error %v", w, err)
	}
	src := filepath.Join(dir, "fsview", "nssdb")
	want := fsview.Entry{Home: ".pki/nssdb", Target: real, Source: src, Dir: true, Origin: nssOrigin}
	if got := v.Entries[len(v.Entries)-1]; got != want {
		t.Fatalf("entry %+v, want %+v", got, want)
	}
	if !slices.Contains(f.calls, "certutil -d sql:"+src+" -N") || !slices.Contains(f.calls, "certutil -d sql:"+src+" -A") {
		t.Errorf("certutil calls %q: want a new database at %s with scrim's CA", f.calls, src)
	}
	for _, c := range f.calls {
		if strings.Contains(c, real) {
			t.Errorf("the user's database was touched: %s", c)
		}
	}
	// Once is enough.
	if _, err := showSessionNSSDB(context.Background(), v, dir, home, caFile(t), true, false); err != nil || len(v.Entries) != 2 {
		t.Errorf("second call: %d entries (%v)", len(v.Entries), err)
	}
}

func TestSessionNSSDBNeverCreatesTheUsersDirectory(t *testing.T) {
	home := t.TempDir()
	useCertutil(t, &fakeCertutil{})
	v := activeView(fsview.ModeNamespace)
	w, err := showSessionNSSDB(context.Background(), v, t.TempDir(), home, caFile(t), true, false)
	if err != nil || !strings.Contains(w, "does not exist") {
		t.Fatalf("warning %q, error %v", w, err)
	}
	if len(v.Entries) != 1 {
		t.Errorf("entries %+v", v.Entries)
	}
	if _, err := os.Stat(filepath.Join(home, ".pki")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("~/.pki was created: %v", err)
	}
}

func TestSessionNSSDBIsQuietWithoutBrowsers(t *testing.T) {
	home := t.TempDir()
	useCertutil(t, &fakeCertutil{missing: true})
	for _, mode := range []string{fsview.ModeNamespace, fsview.ModeHome} {
		v := activeView(mode)
		w, err := showSessionNSSDB(context.Background(), v, t.TempDir(), home, caFile(t), false, false)
		if err != nil || w != "" || len(v.Entries) != 1 {
			t.Errorf("mode %s: warning %q, error %v, entries %d: want nothing without a browser", mode, w, err, len(v.Entries))
		}
	}
	// A Chromium user without certutil is told.
	if err := os.MkdirAll(filepath.Join(home, ".pki", "nssdb"), 0o700); err != nil {
		t.Fatal(err)
	}
	if w, _ := showSessionNSSDB(context.Background(), activeView(fsview.ModeNamespace), t.TempDir(), home, caFile(t), false, false); !strings.Contains(w, "certutil") {
		t.Errorf("warning %q: want certutil named", w)
	}
}

func TestSessionNSSDBInTheHomeMirror(t *testing.T) {
	home := t.TempDir()
	useCertutil(t, &fakeCertutil{})
	v := activeView(fsview.ModeHome)
	w, err := showSessionNSSDB(context.Background(), v, t.TempDir(), home, caFile(t), true, false)
	if err != nil || w != "" {
		t.Fatalf("warning %q, error %v", w, err)
	}
	if got := v.Entries[len(v.Entries)-1]; got.Home != ".pki/nssdb" || got.Source == "" {
		t.Errorf("entry %+v: want the mirror to link the session database", got)
	}
}

func TestSessionNSSDBWithoutCertutilOrView(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".pki", "nssdb"), 0o700); err != nil {
		t.Fatal(err)
	}
	useCertutil(t, &fakeCertutil{missing: true})
	v := activeView(fsview.ModeNamespace)
	w, err := showSessionNSSDB(context.Background(), v, t.TempDir(), home, caFile(t), true, false)
	if err != nil || !strings.Contains(w, "certutil was not found") || len(v.Entries) != 1 {
		t.Fatalf("warning %q, error %v, entries %d", w, err, len(v.Entries))
	}
	for _, mode := range []string{fsview.ModeOff, fsview.ModeSeatbelt} {
		v := activeView(mode)
		if w, err := showSessionNSSDB(context.Background(), v, t.TempDir(), home, caFile(t), true, false); w != "" || err != nil || len(v.Entries) != 1 {
			t.Errorf("mode %s: warning %q, error %v", mode, w, err)
		}
	}
}

// jsonString is s as a JSON string literal (a Windows path has backslashes).
func jsonString(t *testing.T, s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBrowserMCPServers(t *testing.T) {
	project := t.TempDir()
	home := t.TempDir()
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(project, ".mcp.json"), `{"mcpServers":{
		"web":{"command":"npx","args":["@playwright/mcp@latest"]},
		"db":{"command":"pg-mcp"}}}`)
	write(filepath.Join(home, ".claude.json"), `{"mcpServers":{
		"chrome-devtools":{"command":"npx","args":["chrome-devtools-mcp@latest"]},
		"brokered-browser":{"command":"npx","args":["@playwright/mcp"]}},
		"projects":{`+jsonString(t, project)+`:{"mcpServers":{"pptr":{"command":"puppeteer-mcp"}}},
		"/elsewhere":{"mcpServers":{"other-browser":{"command":"x"}}}}}`)
	got := browserMCPServers(project, home, []string{"brokered-browser"})
	if want := []string{"chrome-devtools", "pptr", "web"}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	w := browserDisplayWarning(got)
	for _, s := range []string{"chrome-devtools, pptr, web", "--headless", "display: true", "on purpose"} {
		if !strings.Contains(w, s) {
			t.Errorf("warning %q lacks %q", w, s)
		}
	}
	if browserDisplayWarning(nil) != "" || len(browserMCPServers(t.TempDir(), t.TempDir(), nil)) != 0 {
		t.Error("no browser server: want no warning")
	}
}
