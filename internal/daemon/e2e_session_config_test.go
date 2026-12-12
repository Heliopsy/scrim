// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/leak"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/run"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/stores"
	"github.com/heliopsy/scrim/internal/testing/fakeprovider"
)

// sessionRepo writes a repository with its own scrim configuration: a file
// store over secrets/app.env holding value, a catalog entry binding it, and
// optionally its own rules file.
func sessionRepo(t *testing.T, root, name, value, rules string) (dir string, files []string) {
	t.Helper()
	dir = filepath.Join(root, name)
	for _, d := range []string{filepath.Join(dir, ".git"), filepath.Join(dir, "secrets")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets", "app.env"), []byte("KEY="+value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := "apiVersion: " + config.APIVersion + "\nkind: Config\n" + `stores:
  ` + name + `:
    kind: file
    root: ` + filepath.Join(dir, "secrets") + `
    redact: ["` + name + `://app.env"]
catalog:
  entries:
    ` + name + `-key:
      ref: ` + name + `://app.env#KEY
      hosts: [api.` + name + `.test]
      placeholder: SCRIM_` + strings.ToUpper(name) + `_KEY
`
	if rules != "" {
		rf := filepath.Join(dir, "rules.yaml")
		if err := os.WriteFile(rf, []byte(rules), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg += "policy:\n  rules-file: " + rf + "\n"
	}
	p := filepath.Join(dir, config.ProjectConfigFile)
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, []string{p}
}

// TestEndToEndSessionConfigPerRepository is docs/run.md "Configuration per
// repository" on the real data plane: one daemon on the user configuration
// (the harness's), sessions from repositories A and B, each with its own
// store, catalog entry and (B) rules, and a session outside both.
func TestEndToEndSessionConfigPerRepository(t *testing.T) {
	bin := realDataPlane(t)
	fake := fakeprovider.New(fakeprovider.Options{})
	up := httptest.NewServer(fake)
	t.Cleanup(up.Close)

	h := newHarness(t, seed(t, "tok-"))
	repos := t.TempDir()
	valueA, valueB := seed(t, "repo-a-"), seed(t, "repo-b-")
	dirA, filesA := sessionRepo(t, repos, "repoa", valueA, "")
	denyForward := `default: deny
rules:
  - name: no-provider
    decision: deny
    when: op == "llm.forward"
  - name: inject-ask
    decision: ask
    when: op == "inject"
`
	dirB, filesB := sessionRepo(t, repos, "repob", valueB, denyForward)

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancel)
	d := h.startReal(t, ctx, bin, up.URL)

	type session struct {
		id, tok string
		cfg     localapi.MintedConfig
	}
	// mint mints a session rooted at a child process of its own (one
	// session per process tree), as scrim run does: the profile of files
	// prepared first, bound once the session exists.
	mint := func(t *testing.T, files []string) session {
		t.Helper()
		child := exec.Command("sleep", "600")
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
		var prepared localapi.PreparedConfig
		if files != nil {
			var err error
			if prepared, err = d.profiles.Prepare(t.Context(), files); err != nil {
				t.Fatalf("prepare: %v", err)
			}
		}
		peer := identity.Peer{UID: uint32(os.Getuid()), PID: int32(child.Process.Pid)} //nolint:gosec // ids fit
		m, err := d.runtime.Sessions.Mint(t.Context(), identity.Identity{Agent: "dev", Source: identity.SourcePeer, Peer: peer,
			Scopes: []identity.Scope{identity.ScopeSessionsMint}}, identity.MintRequest{Name: "sc"})
		if err != nil {
			t.Fatalf("mint: %v", err)
		}
		if prepared.Bind != nil {
			if err := prepared.Bind(t.Context(), m.Session.ID); err != nil {
				t.Fatalf("bind: %v", err)
			}
		}
		var tok string
		_ = m.Token.Expose(func(b []byte) error { tok = string(b); return nil })
		m.Token.Wipe()
		return session{id: m.Session.ID, tok: tok, cfg: prepared.MintedConfig}
	}
	ownPaths := func(t *testing.T, files []string) []string {
		t.Helper()
		c := localapi.NewClient(d.Addrs().AgentAPI, secret.Value{})
		defer c.Close()
		got, err := c.OwnPaths(t.Context(), files...)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, p := range got {
			out = append(out, p.Path)
		}
		return out
	}
	checker := leak.NewChecker([]leak.Seed{leak.NewSeed("a", leak.KindPassword, valueA), leak.NewSeed("b", leak.KindPassword, valueB)})
	body := `{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[{"role":"user","content":"a ` + valueA + ` b ` + valueB + `"}]}`
	send := func(t *testing.T, s session) (int, string) {
		t.Helper()
		before := len(fake.Exchanges())
		code := sendMessagesWith(t, t.Context(), d, body, map[string]string{run.SessionHeader: s.tok})
		ex := fake.Exchanges()
		if len(ex) == before {
			return code, ""
		}
		return code, string(ex[len(ex)-1].Body)
	}
	decide := func(s session, store, name string) policy.Effect {
		req := policy.Request{Action: policy.ActionInject, Store: store, Name: name, Host: "api." + store + ".test",
			Ref: stores.MustParseRef(store + "://app.env#KEY")}
		req.Agent = policy.Agent{ID: "uid:test/sc", Kind: policy.IdentitySession, Session: s.id}
		return d.App().PolicyParts.Rules.Evaluate(req).Effect
	}

	// Own paths are asked before a session exists, as scrim run does: the
	// daemon's own files, and each repository's with its config files.
	if own := ownPaths(t, nil); slices.Contains(own, filepath.Join(dirA, "secrets")) || slices.Contains(own, filepath.Join(dirB, "secrets")) {
		t.Fatalf("the daemon's own paths list a repository's store: %v", own)
	}
	// Each session hides its own repository's secret files.
	ownA, ownB := ownPaths(t, filesA), ownPaths(t, filesB)
	if !slices.Contains(ownA, filepath.Join(dirA, "secrets")) || slices.Contains(ownA, filepath.Join(dirB, "secrets")) {
		t.Fatalf("own paths of A: %v", ownA)
	}
	if !slices.Contains(ownB, filepath.Join(dirB, "secrets")) || slices.Contains(ownB, filepath.Join(dirA, "secrets")) {
		t.Fatalf("own paths of B: %v", ownB)
	}
	if !slices.Contains(ownA, filesA[0]) {
		t.Fatalf("own paths of A lack its config file: %v", ownA)
	}

	// The session outside both repositories: the user configuration only.
	out := mint(t, nil)
	if out.cfg.Profile != "" {
		t.Fatalf("session without config files got profile %q", out.cfg.Profile)
	}
	a := mint(t, filesA)
	b := mint(t, filesB)
	if a.cfg.Profile == "" || b.cfg.Profile == "" || a.cfg.Profile == b.cfg.Profile {
		t.Fatalf("profiles a %q b %q", a.cfg.Profile, b.cfg.Profile)
	}

	// Session A: its values are redacted and the provider answers.
	code, got := send(t, a)
	if code != http.StatusOK {
		t.Fatalf("session A: status %d\n%s", code, h.logs.String())
	}
	if f := checker.CheckText(1, got); len(f) > 0 {
		t.Fatalf("session A leaked %v to the provider", f[0].Seed.Name)
	}
	// Session B: B's rule denies provider requests, in B only.
	if code, _ := send(t, b); code == http.StatusOK {
		t.Fatalf("session B: B's deny rule did not apply")
	}
	if code, got := send(t, out); code != http.StatusOK || len(checker.CheckText(1, got)) > 0 {
		t.Fatalf("session outside the repositories: status %d, or a value leaked", code)
	}

	// The daemon binds each repository's placeholder to its value, and
	// only that repository's sessions may have it injected.
	snap, err := d.builder.Build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]string{}
	for _, v := range snap.GetValues() {
		for _, p := range v.GetDeclaredPlaceholders() {
			declared[p] = v.GetRef()
		}
	}
	wipeSnapshot(snap)
	if declared["SCRIM_REPOA_KEY"] != "repoa://app.env#KEY" || declared["SCRIM_REPOB_KEY"] != "repob://app.env#KEY" {
		t.Fatalf("declared placeholders: %v", declared)
	}
	if e := decide(b, "repoa", "repoa-key"); e != policy.Deny {
		t.Fatalf("injecting A's secret for session B: %v", e)
	}
	if e := decide(out, "repoa", "repoa-key"); e != policy.Deny {
		t.Fatalf("injecting A's secret for the session outside: %v", e)
	}
	if e := decide(a, "repoa", "repoa-key"); e == policy.Deny {
		t.Fatalf("injecting A's secret for session A: %v", e)
	}

	// `scrim status` lists both profiles.
	if in := d.Info(); len(in.Profiles) != 2 {
		t.Fatalf("status profiles: %+v", in.Profiles)
	}

	// Editing B's configuration: a new B session gets it, the running one
	// keeps its own.
	if err := os.WriteFile(filepath.Join(dirB, "rules.yaml"), []byte("default: deny\nrules:\n  - name: inject-ask\n    decision: ask\n    when: op == \"inject\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgB, _ := os.ReadFile(filesB[0]) //nolint:gosec // the test's own file
	if err := os.WriteFile(filesB[0], append(cfgB, []byte("# edited\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	b2 := mint(t, filesB)
	if b2.cfg.Profile == b.cfg.Profile {
		t.Fatal("an edited configuration kept its profile")
	}
	if code, got := send(t, b2); code != http.StatusOK || len(checker.CheckText(1, got)) > 0 {
		t.Fatalf("new session B: status %d, or a value leaked\n%s", code, h.logs.String())
	}
	if code, _ := send(t, b); code == http.StatusOK {
		t.Fatal("the running session B lost its rules")
	}

	// Ending sessions closes their profiles.
	if err := d.runtime.Sessions.Revoke(t.Context(), b.id, identity.RevokeEnded); err != nil {
		t.Fatal(err)
	}
	d.sessionEnded(b.id)
	eventually(t, "B's first profile to close", func() bool { return len(d.Info().Profiles) == 2 })
	if l := checker.CheckText(1, h.logs.String()); len(l) > 0 {
		t.Fatalf("a value leaked to the log: %v", l[0].Seed.Name)
	}
}
