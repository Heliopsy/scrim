// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/leak"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/projectscan"
)

// registry records PUT /v1/sessions/self/values calls.
type registry struct {
	mu    sync.Mutex
	calls []map[string]string // name to value, per call
	fail  error
	// floor marks values shorter than it unprotected, as a data plane
	// that refuses short values reports them.
	floor int
}

// set records the values and answers as the daemon does: a placeholder
// per value (a digest of it, as the real one is an HMAC) and the hinted
// hosts as its binding.
func (r *registry) set(_ context.Context, _ string, values []localapi.NamedValue) ([]localapi.RegisteredValue, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := map[string]string{}
	var out []localapi.RegisteredValue
	for _, v := range values {
		rv := localapi.RegisteredValue{Name: v.Name, Hosts: v.Hosts, Via: v.Via}
		_ = v.Value.Expose(func(b []byte) error {
			m[v.Name] = string(b)
			rv.Unprotected = len(b) < r.floor
			sum := sha256.Sum256(b)
			rv.Placeholder = "\u27e6scrim:project:01" + hex.EncodeToString(sum[:8]) + "\u27e7"
			return nil
		})
		v.Value.Wipe()
		out = append(out, rv)
	}
	if r.fail != nil {
		return nil, r.fail
	}
	r.calls = append(r.calls, m)
	return out, nil
}

func (r *registry) snapshot() []map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]map[string]string(nil), r.calls...)
}

func TestRunRegistersProjectValuesBeforeTheAgentStarts(t *testing.T) {
	h := newHarness(t, true)
	reg := &registry{}
	h.api.API.SessionValues = reg.set
	work := t.TempDir()
	key, later := leak.Generate(leak.KindAPIKey), leak.Generate(leak.KindAPIKey)
	if err := os.WriteFile(filepath.Join(work, ".env"), []byte("OPENAI_API_KEY="+key.Value()+"\nDEBUG=true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb syncBuf
	err := Run(context.Background(), Options{
		Command: []string{selfAgent(t)},
		Environ: baseEnv(t, envAgent+"=rewrite", "TEST_LATER_VALUE="+later.Value()),
		Dir:     work, Daemon: h.daemon(), Stdout: &out, Stderr: &errb, RuntimeDir: t.TempDir(),
		ScanProject: true, ScanInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("run: %v\nstderr: %s", err, errb.String())
	}
	calls := reg.snapshot()
	if len(calls) < 2 {
		t.Fatalf("%d registrations, want the start and the change", len(calls))
	}
	if calls[0][".env#OPENAI_API_KEY"] != key.Value() || len(calls[0]) != 1 {
		t.Errorf("first registration has %d values and not the .env key", len(calls[0]))
	}
	last := calls[len(calls)-1]
	if last[".env#LATER_API_TOKEN"] != later.Value() {
		t.Errorf("the rewritten .env value was not registered (last registration: %d values)", len(last))
	}
	if strings.Contains(errb.String(), key.Value()) || strings.Contains(out.String(), key.Value()) {
		t.Error("scrim run printed a project value")
	}
	if !strings.Contains(errb.String(), "1 secret values in project files are redacted") {
		t.Errorf("no notice about the project values:\n%s", errb.String())
	}
}

// TestRunRegistersShortProjectValues: short and default values under a
// secret key are registered like any other; a data plane that still
// reports some of them unprotected gets a warning naming them, without
// their values, and the run goes on.
func TestRunRegistersShortProjectValues(t *testing.T) {
	h := newHarness(t, true)
	reg := &registry{floor: 4}
	h.api.API.SessionValues = reg.set
	work := t.TempDir()
	key := leak.Generate(leak.KindAPIKey)
	env := "OPENAI_API_KEY=" + key.Value() + "\nPOSTGRES_PASSWORD=postgres\nPIN_SECRET=q7z\n"
	if err := os.WriteFile(filepath.Join(work, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb syncBuf
	err := Run(context.Background(), Options{
		Command: []string{"true"}, Environ: baseEnv(t), Dir: work, Daemon: h.daemon(),
		Stdout: &out, Stderr: &errb, RuntimeDir: t.TempDir(), ScanProject: true,
	})
	if err != nil {
		t.Fatalf("run: %v\nstderr: %s", err, errb.String())
	}
	calls := reg.snapshot()
	if len(calls) == 0 {
		t.Fatal("nothing registered")
	}
	if c := calls[0]; c[".env#POSTGRES_PASSWORD"] != "postgres" || c[".env#PIN_SECRET"] != "q7z" || len(c) != 3 {
		t.Errorf("first registration has %d values, want all 3 including the short ones", len(c))
	}
	if !strings.Contains(errb.String(), "3 secret values in project files are redacted") ||
		!strings.Contains(errb.String(), "1 secret values in project files are NOT redacted") ||
		!strings.Contains(errb.String(), ".env:3 PIN_SECRET") {
		t.Errorf("no warning naming the unprotected value:\n%s", errb.String())
	}
	for _, v := range []string{key.Value(), "q7z"} {
		if strings.Contains(errb.String(), v) || strings.Contains(out.String(), v) {
			t.Error("scrim run printed a project value")
		}
	}
}

func TestRunRefusesWhenProjectValuesCannotBeRegistered(t *testing.T) {
	h := newHarness(t, true)
	h.api.API.SessionValues = (&registry{fail: errors.New("data plane down")}).set
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, ".env"), []byte("STRIPE_SECRET_KEY="+leak.Generate(leak.KindAPIKey).Value()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(work, "started")
	var errb syncBuf
	err := Run(context.Background(), Options{
		Command: []string{"sh", "-c", "touch " + marker},
		Environ: baseEnv(t), Dir: work, Daemon: h.daemon(), Stderr: &errb, RuntimeDir: t.TempDir(), ScanProject: true,
	})
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("run: %v, want refused", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the agent started although its project values were not registered")
	}
}

// TestAgentCannotRegisterValues: the agent holds the session token, but
// registering project values (and so learning or changing their bindings)
// is the scrim run process's alone. The agent's call is refused and the
// daemon never sees its value; scrim run's own registration went through.
func TestAgentCannotRegisterValues(t *testing.T) {
	h := newHarness(t, true)
	reg := &registry{}
	h.api.API.SessionValues = reg.set
	work := t.TempDir()
	key, guess := leak.Generate(leak.KindAPIKey), leak.Generate(leak.KindPassword)
	if err := os.WriteFile(filepath.Join(work, ".env"), []byte("OPENAI_API_KEY="+key.Value()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb syncBuf
	err := Run(context.Background(), Options{
		Command: []string{selfAgent(t)}, Environ: baseEnv(t, envAgent+"=register", "TEST_GUESS="+guess.Value()),
		Dir: work, Daemon: h.daemon(), Stdout: &out, Stderr: &errb, RuntimeDir: t.TempDir(), ScanProject: true,
	})
	if err != nil {
		t.Fatalf("run: %v\nstderr: %s", err, errb.String())
	}
	if !strings.Contains(out.String(), "register=forbidden") {
		t.Errorf("the agent's registration was not refused: %q", out.String())
	}
	calls := reg.snapshot()
	if len(calls) != 1 || calls[0][".env#OPENAI_API_KEY"] != key.Value() {
		t.Fatalf("registrations = %d, want scrim run's one", len(calls))
	}
	for _, c := range calls {
		if _, ok := c[".env#GUESSED_PASSWORD"]; ok {
			t.Error("the agent's value reached the daemon")
		}
	}
}

// TestOverlayHidesUnprotectedValues: the copy shows a placeholder for every
// registered value, and asterisks for one the data plane reports it does
// not redact, so the copy never suggests a placeholder stands for it.
func TestOverlayHidesUnprotectedValues(t *testing.T) {
	work := t.TempDir()
	key := leak.Generate(leak.KindAPIKey).Value()
	if err := os.WriteFile(filepath.Join(work, ".env"), []byte("OPENAI_API_KEY="+key+"\nPIN_SECRET=q7z\nDB_PASSWORD=root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := projectscan.Scan(work, projectscan.Options{KeepContent: true})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Wipe()
	if len(res.Findings) != 3 {
		t.Fatalf("%d findings, want 3", len(res.Findings))
	}
	reg := []localapi.RegisteredValue{
		{Placeholder: "⟦scrim:project:01aa⟧"},
		{Placeholder: "⟦scrim:project:01bb⟧", Unprotected: true},
		{Placeholder: "⟦scrim:project:01cc⟧"},
	}
	out, err := res.Render(".env", placer(res, reg))
	if err != nil {
		t.Fatal(err)
	}
	if want := "OPENAI_API_KEY=⟦scrim:project:01aa⟧\nPIN_SECRET=***\nDB_PASSWORD=⟦scrim:project:01cc⟧\n"; string(out) != want {
		t.Errorf("copy is\n%s\nwant\n%s", out, want)
	}
	d := describe(res, reg, []string{".env"})
	if len(d) != 1 || len(d[0].Keys) != 3 || d[0].Keys[0].Unprotected || !d[0].Keys[1].Unprotected ||
		!strings.Contains(d[0].Keys[1].String(), "NOT redacted") {
		t.Errorf("overlay description %+v", d)
	}
}
