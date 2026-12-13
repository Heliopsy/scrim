// SPDX-License-Identifier: AGPL-3.0-only

package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/secret"
)

func TestValuesFramingRoundTrip(t *testing.T) {
	in := []NamedValue{{Name: ".env#A_TOKEN", Value: secret.FromString("value-one-123"), Hosts: []string{"api.a.test"}, Via: "provider"},
		{Name: "config/app.yaml#password", Value: secret.FromString("value\x00two\n")}}
	body, err := EncodeValues(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeValues(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || out[0].Name != in[0].Name || !out[1].Value.Equal(in[1].Value) ||
		strings.Join(out[0].Hosts, ",") != "api.a.test" || out[0].Via != "provider" || len(out[1].Hosts) != 0 {
		t.Fatalf("round trip lost values or hints: %d", len(out))
	}
	// The older framing, without hints, still decodes.
	old, err := encodeValues(in, false)
	if err != nil {
		t.Fatal(err)
	}
	if o, err := decodeValues(old, false); err != nil || len(o) != 2 || len(o[0].Hosts) != 0 {
		t.Fatalf("old framing: %v", err)
	}
	for _, bad := range [][]byte{{0xff}, {3, 'a'}, {1, 'a', 0}, {1, 'a', 9, 'x'}} {
		if _, err := DecodeValues(bad); err == nil {
			t.Errorf("DecodeValues(%v) accepted a malformed body", bad)
		}
	}
}

func TestSessionValuesRoute(t *testing.T) {
	var mu sync.Mutex
	got := map[string]map[string]string{}
	hints := map[string][]string{}
	var ended []string
	h := startWith(t, func(s *Server) {
		s.SessionValues = func(_ context.Context, sid string, vs []NamedValue) ([]RegisteredValue, error) {
			mu.Lock()
			defer mu.Unlock()
			m := map[string]string{}
			var out []RegisteredValue
			for _, v := range vs {
				_ = v.Value.Expose(func(b []byte) error { m[v.Name] = string(b); return nil })
				v.Value.Wipe()
				hints[v.Name] = append([]string{v.Via}, v.Hosts...)
				out = append(out, RegisteredValue{Name: v.Name, Placeholder: "\u27e6scrim:x:01ab\u27e7", Hosts: v.Hosts, Via: v.Via})
			}
			got[sid] = m
			return out, nil
		}
		s.SessionEnded = func(id string) { mu.Lock(); ended = append(ended, id); mu.Unlock() }
	})
	val := "proj-" + strings.Repeat("9f", 12)
	vals := []NamedValue{{Name: ".env#API_TOKEN", Value: secret.FromString(val), Hosts: []string{"api.example.test"}, Via: "a URL"}}

	// Only a session registers values.
	if _, err := h.peer.RegisterValues(bg, vals); codeOf(t, err) != agenttools.CodeInvalid {
		t.Fatalf("peer registration: %v", err)
	}
	m, err := h.peer.Mint(bg, MintInput{Name: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(h.socket, m.Token)
	defer c.Close()
	out, err := c.RegisterValues(bg, vals)
	if err != nil || out.Registered != 1 || len(out.Values) != 1 || out.Values[0].Placeholder == "" ||
		strings.Join(out.Values[0].Hosts, ",") != "api.example.test" {
		t.Fatalf("register: %v %+v", err, out)
	}
	mu.Lock()
	if strings.Join(hints[".env#API_TOKEN"], ",") != "a URL,api.example.test" {
		t.Errorf("the server got hints %v", hints[".env#API_TOKEN"])
	}
	mu.Unlock()
	mu.Lock()
	if got[m.Session.ID][".env#API_TOKEN"] != val {
		t.Errorf("the server did not receive the value for session %s", m.Session.ID)
	}
	mu.Unlock()
	if vals[0].Value.Wiped() {
		t.Error("RegisterValues wiped the caller's value")
	}
	raw, _ := json.Marshal(h.audit.All())
	if strings.Contains(string(raw), val) {
		t.Error("the audit log holds a registered value")
	}
	if !strings.Contains(string(raw), ToolSessionValues) {
		t.Error("the registration is not audited")
	}
	if err := c.EndSession(bg); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ended) != 1 || ended[0] != m.Session.ID {
		t.Errorf("SessionEnded got %v, want the ended session", ended)
	}
}

func TestSessionApprovalsRoute(t *testing.T) {
	h := startWith(t, func(s *Server) {
		s.SessionApprovals = func(_ context.Context, sid string) ([]PendingApproval, error) {
			return []PendingApproval{{ID: "ap-" + sid, Action: "egress", Host: "paste.example", Always: true}}, nil
		}
	})
	if _, err := h.peer.SessionApprovals(bg); codeOf(t, err) != agenttools.CodeForbidden {
		t.Fatalf("peer: %v", err)
	}
	m, err := h.peer.Mint(bg, MintInput{Name: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(h.socket, m.Token)
	defer c.Close()
	got, err := c.SessionApprovals(bg)
	if err != nil || len(got) != 1 || got[0].ID != "ap-"+m.Session.ID || !got[0].Always {
		t.Fatalf("session: %v %+v", err, got)
	}
}

// fakeConfigs is a SessionConfigs that records what it was asked.
type fakeConfigs struct {
	mu       sync.Mutex
	prepared int
	asked    int
	bound    map[string][]string
	canceled int
	fail     error
	bindErr  error
}

func (f *fakeConfigs) Prepare(_ context.Context, files []string) (PreparedConfig, error) {
	f.mu.Lock()
	f.prepared++
	f.mu.Unlock()
	if f.fail != nil {
		return PreparedConfig{}, f.fail
	}
	return PreparedConfig{
		MintedConfig: MintedConfig{Profile: "p1", Warnings: []string{"state.backend applies to the whole daemon"}},
		Bind: func(_ context.Context, id string) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.bindErr != nil {
				return f.bindErr
			}
			f.bound[id] = files
			return nil
		},
		Cancel: func() { f.mu.Lock(); f.canceled++; f.mu.Unlock() },
	}, nil
}

func (f *fakeConfigs) KnownOwnPaths() []OwnPath {
	return []OwnPath{{Path: "/other/repo/secrets", Origin: "stores.other.root"}}
}

func (f *fakeConfigs) OwnPaths(_ context.Context, files []string) ([]OwnPath, error) {
	f.mu.Lock()
	f.asked++
	f.mu.Unlock()
	out := make([]OwnPath, 0, len(files))
	for _, p := range files {
		out = append(out, OwnPath{Path: p, Origin: "config file", ReadOnly: true})
	}
	return append(out, OwnPath{Path: "/repo/secrets", Origin: "stores.repo.root"}), nil
}

func TestMintBindsTheSessionConfiguration(t *testing.T) {
	fc := &fakeConfigs{bound: map[string][]string{}}
	h := startWith(t, func(s *Server) {
		s.SessionConfigs = fc
		s.OwnPaths = func() []OwnPath {
			return []OwnPath{{Path: "/home/u/.config/scrim/config.yaml", Origin: "config file", ReadOnly: true}}
		}
	})
	repo, file := repoConfig(t)
	own, err := h.peer.OwnPathsWith(bg, SessionConfig{Files: []string{file}, Root: repo})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, p := range own {
		paths = append(paths, p.Path)
	}
	if strings.Join(paths, ",") != "/home/u/.config/scrim/config.yaml,/other/repo/secrets,/repo/secrets,"+file {
		t.Fatalf("own paths %v", paths)
	}
	m, err := h.peer.Mint(bg, MintInput{Name: "agent", Config: &SessionConfig{Files: []string{file}, Root: repo}})
	if err != nil {
		t.Fatal(err)
	}
	if m.Config.Profile != "p1" || len(m.Config.Warnings) != 1 {
		t.Fatalf("minted config %+v", m.Config)
	}
	fc.mu.Lock()
	if strings.Join(fc.bound[m.Session.ID], ",") != file {
		t.Errorf("bound %v", fc.bound)
	}
	fc.mu.Unlock()
}

func TestMintRefusesAConfigurationThatCannotServe(t *testing.T) {
	fc := &fakeConfigs{bound: map[string][]string{}, fail: errors.New("store repo is defined differently")}
	h := startWith(t, func(s *Server) { s.SessionConfigs = fc })
	repo, file := repoConfig(t)
	cfg := &SessionConfig{Files: []string{file}, Root: repo}
	_, err := h.peer.Mint(bg, MintInput{Config: cfg})
	if codeOf(t, err) != agenttools.CodeInvalid || !strings.Contains(err.Error(), "defined differently") {
		t.Fatalf("mint: %v", err)
	}
	// Without a SessionConfigs, config files are refused rather than
	// ignored: the session would run on another configuration.
	h2 := startWith(t, nil)
	if _, err := h2.peer.Mint(bg, MintInput{Config: cfg}); codeOf(t, err) != agenttools.CodeInvalid {
		t.Fatalf("mint without session configs: %v", err)
	}
	// A failed bind ends the session it minted.
	fc2 := &fakeConfigs{bound: map[string][]string{}, bindErr: errors.New("push failed")}
	var ended []string
	h3 := startWith(t, func(s *Server) {
		s.SessionConfigs = fc2
		s.SessionEnded = func(id string) { ended = append(ended, id) }
	})
	if _, err := h3.peer.Mint(bg, MintInput{Config: cfg}); codeOf(t, err) != agenttools.CodeUnavailable {
		t.Fatalf("mint with a failing bind: %v", err)
	}
	if len(ended) != 1 {
		t.Fatalf("ended %v", ended)
	}
}

// repoConfig is a repository with a .scrim.yaml: its root and the file.
func repoConfig(t *testing.T) (string, string) {
	t.Helper()
	repo, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(repo, ".scrim.yaml")
	if err := os.WriteFile(file, []byte("apiVersion: scrim.dev/v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return repo, file
}

// TestSessionCannotNameConfigFiles: a process of a scrim run session, with
// its token or without it, cannot get the daemon to read config files of
// its choosing: the mint and the own-paths query are refused before the
// files reach SessionConfigs.
func TestSessionCannotNameConfigFiles(t *testing.T) {
	fc := &fakeConfigs{bound: map[string][]string{}}
	h := startWith(t, func(s *Server) { s.SessionConfigs = fc })
	m, err := h.peer.Mint(bg, MintInput{Name: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	repo, file := repoConfig(t)
	cfg := SessionConfig{Files: []string{file}, Root: repo}
	sc := NewClient(h.socket, m.Token)
	defer sc.Close()
	// This test process is now the root of a session: as a session
	// (token) and as a process of its tree (no token).
	for name, c := range map[string]*Client{"session token": sc, "process of the session": h.peer} {
		if _, err := c.Mint(bg, MintInput{Name: "escalate", Config: &cfg}); codeOf(t, err) != agenttools.CodeForbidden {
			t.Errorf("%s: mint with config files: %v, want forbidden", name, err)
		}
		if _, err := c.OwnPathsWith(bg, cfg); codeOf(t, err) != agenttools.CodeForbidden {
			t.Errorf("%s: own paths with config files: %v, want forbidden", name, err)
		}
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if fc.prepared != 0 || fc.asked != 0 {
		t.Fatalf("a session's config files reached the daemon: prepared %d, own paths %d", fc.prepared, fc.asked)
	}
}

func TestCheckConfigFiles(t *testing.T) {
	repo, file := repoConfig(t)
	if got, err := CheckConfigFiles([]string{file}, repo); err != nil || len(got) != 1 || got[0] != file {
		t.Fatalf("a file in its repository: %v, %v", got, err)
	}
	outside := filepath.Join(t.TempDir(), "evil.yaml")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(repo, ".scrim.local.yaml")
	if err := os.Symlink(outside, link); err != nil {
		link = "" // Windows without the privilege to create links
	}
	for _, c := range []struct {
		name  string
		files []string
		root  string
		want  string
	}{
		{"no root", []string{file}, "", "no root"},
		{"relative root", []string{file}, "repo", "not an absolute path"},
		{"relative file", []string{".scrim.yaml"}, repo, "not an absolute path"},
		{"dot-dot", []string{repo + "/../" + filepath.Base(repo) + "/.scrim.yaml"}, repo, "must not contain"},
		{"outside the root", []string{outside}, repo, "not inside"},
		{"a link out of the root", []string{link}, repo, "outside"},
		{"root is a file", []string{file}, file, "not a directory"},
		{"missing", []string{filepath.Join(repo, "gone.yaml")}, repo, "gone.yaml"}, // the OS words "not found" differently
	} {
		if slices.Contains(c.files, "") {
			continue
		}
		if _, err := CheckConfigFiles(c.files, c.root); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

func TestSessionAsksRoute(t *testing.T) {
	exp := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
	h := startWith(t, func(s *Server) {
		s.SessionAsks = func(_ context.Context, sid string) ([]PendingAsk, error) {
			return []PendingAsk{{ID: "ask_" + sid, Ref: "bao://kv/x", Prompt: "token", URL: "http://127.0.0.1:1/entry/t", ExpiresAt: exp}}, nil
		}
	})
	if _, err := h.peer.SessionAsks(bg); codeOf(t, err) != agenttools.CodeForbidden {
		t.Fatalf("peer: %v", err)
	}
	m, err := h.peer.Mint(bg, MintInput{Name: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(h.socket, m.Token)
	defer c.Close()
	got, err := c.SessionAsks(bg)
	if err != nil || len(got) != 1 || got[0].ID != "ask_"+m.Session.ID || got[0].URL != "http://127.0.0.1:1/entry/t" || !got[0].ExpiresAt.Equal(exp) {
		t.Fatalf("session: %v %+v", err, got)
	}
}

// TestMintWaitsForTheDataPlane: a mint without config files is answered
// only after SessionApplied returned for the new session, so its agent's
// first connection already proves the session; when it fails the session
// is ended and the mint fails. A mint whose configuration was bound does
// not wait again (the bind pushed already).
func TestMintWaitsForTheDataPlane(t *testing.T) {
	var mu sync.Mutex
	var applied []string
	h := startWith(t, func(s *Server) {
		s.SessionApplied = func(_ context.Context, id string) error {
			mu.Lock()
			defer mu.Unlock()
			applied = append(applied, id)
			return nil
		}
	})
	m, err := h.peer.Mint(bg, MintInput{Name: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	got := slices.Clone(applied)
	mu.Unlock()
	if len(got) != 1 || got[0] != m.Session.ID {
		t.Fatalf("applied %v before the mint was answered, want [%s]", got, m.Session.ID)
	}

	var ended []string
	h2 := startWith(t, func(s *Server) {
		s.SessionApplied = func(context.Context, string) error { return errors.New("push failed") }
		s.SessionEnded = func(id string) { ended = append(ended, id) }
	})
	if _, err := h2.peer.Mint(bg, MintInput{Name: "agent"}); codeOf(t, err) != agenttools.CodeUnavailable ||
		!strings.Contains(err.Error(), "data plane") {
		t.Fatalf("mint with a data plane that did not take the session: %v", err)
	}
	if len(ended) != 1 {
		t.Fatalf("ended %v", ended)
	}

	fc := &fakeConfigs{bound: map[string][]string{}}
	calls := 0
	h3 := startWith(t, func(s *Server) {
		s.SessionConfigs = fc
		s.SessionApplied = func(context.Context, string) error { calls++; return nil }
	})
	repo, file := repoConfig(t)
	if _, err := h3.peer.Mint(bg, MintInput{Config: &SessionConfig{Files: []string{file}, Root: repo}}); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("a bound session waited for the data plane again (%d calls)", calls)
	}
}
