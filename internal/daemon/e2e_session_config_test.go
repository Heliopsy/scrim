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

	mint := func(t *testing.T, files []string) scSession { return scMint(t, d, files) }
	ownPaths := func(t *testing.T, files []string) []string { return scOwnPaths(t, d, files) }
	checker := leak.NewChecker([]leak.Seed{leak.NewSeed("a", leak.KindPassword, valueA), leak.NewSeed("b", leak.KindPassword, valueB)})
	body := `{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[{"role":"user","content":"a ` + valueA + ` b ` + valueB + `"}]}`
	send := func(t *testing.T, s scSession) (int, string) { return scSend(t, d, fake, body, s) }
	decide := func(s scSession, store, name string) policy.Effect {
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
	scEnd(t, d, b)
	eventually(t, "B's first profile to close", func() bool { return len(d.Info().Profiles) == 2 })
	if l := checker.CheckText(1, h.logs.String()); len(l) > 0 {
		t.Fatalf("a value leaked to the log: %v", l[0].Seed.Name)
	}
}

// scSession is a session minted by scMint.
type scSession struct {
	id, tok string
	cfg     localapi.MintedConfig
}

// scMint mints a session rooted at a child process of its own (one session
// per process tree), as scrim run does: the profile of files prepared
// first, bound once the session exists.
func scMint(t *testing.T, d *Daemon, files []string) scSession {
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
	return scSession{id: m.Session.ID, tok: tok, cfg: prepared.MintedConfig}
}

// scEnd ends a session as its scrim run does.
func scEnd(t *testing.T, d *Daemon, s scSession) {
	t.Helper()
	if err := d.runtime.Sessions.Revoke(t.Context(), s.id, identity.RevokeEnded); err != nil {
		t.Fatal(err)
	}
	d.sessionEnded(s.id)
}

// scOwnPaths asks the agent API for scrim's own paths, outside any session,
// as scrim run does before it mints.
func scOwnPaths(t *testing.T, d *Daemon, files []string) []string {
	t.Helper()
	c := localapi.NewClient(d.Addrs().AgentAPI, secret.Value{})
	defer c.Close()
	var cfg localapi.SessionConfig
	if len(files) > 0 {
		cfg = localapi.SessionConfig{Files: files, Root: filepath.Dir(files[0])}
	}
	got, err := c.OwnPathsWith(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range got {
		out = append(out, p.Path)
	}
	return out
}

// scSend sends body to the provider as session s and returns the status and
// what the provider received ("" when nothing reached it).
func scSend(t *testing.T, d *Daemon, fake *fakeprovider.Server, body string, s scSession) (int, string) {
	t.Helper()
	before := len(fake.Exchanges())
	code := sendMessagesWith(t, t.Context(), d, body, map[string]string{run.SessionHeader: s.tok})
	ex := fake.Exchanges()
	if len(ex) == before {
		return code, ""
	}
	return code, string(ex[len(ex)-1].Body)
}

// TestEndToEndSessionConfigOutlivesItsSessions: a repository's secret files
// stay hidden, and its values redacted, in every session once the daemon
// has seen its configuration, after its own sessions ended and across a
// daemon restart; only its configuration files going away drops them.
func TestEndToEndSessionConfigOutlivesItsSessions(t *testing.T) {
	bin := realDataPlane(t)
	fake := fakeprovider.New(fakeprovider.Options{})
	up := httptest.NewServer(fake)
	t.Cleanup(up.Close)
	h := newHarness(t, seed(t, "tok-"))
	repos := t.TempDir()
	valueA, valueB := seed(t, "repo-a-"), seed(t, "repo-b-")
	_, filesA := sessionRepo(t, repos, "repoa", valueA, "")
	dirB, filesB := sessionRepo(t, repos, "repob", valueB, "")
	secretsB := filepath.Join(dirB, "secrets")
	checker := leak.NewChecker([]leak.Seed{leak.NewSeed("b", leak.KindPassword, valueB)})
	body := `{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[{"role":"user","content":"b ` + valueB + `"}]}`
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancel)

	d := h.startReal(t, ctx, bin, up.URL)
	b := scMint(t, d, filesB)
	scEnd(t, d, b)

	// checkHidden: a session in A, and one outside any repository, hide B's
	// store and redact B's value; neither may have B's secret injected.
	checkHidden := func(t *testing.T, d *Daemon, when string) {
		t.Helper()
		for _, files := range [][]string{filesA, nil} {
			if own := scOwnPaths(t, d, files); !slices.Contains(own, secretsB) || !slices.Contains(own, filesB[0]) {
				t.Fatalf("%s: own paths for %v lack B's store and config: %v", when, files, own)
			}
			s := scMint(t, d, files)
			code, got := scSend(t, d, fake, body, s)
			if code != http.StatusOK {
				t.Fatalf("%s: status %d\n%s", when, code, h.logs.String())
			}
			if f := checker.CheckText(1, got); len(f) > 0 {
				t.Fatalf("%s: B's value reached the provider from a session with config %v", when, files)
			}
			scEnd(t, d, s)
		}
		snap, err := d.builder.Build(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer wipeSnapshot(snap)
		for _, v := range snap.GetValues() {
			if strings.HasPrefix(v.GetRef(), "repob://") && (len(v.GetBoundHosts()) > 0 || len(v.GetDeclaredPlaceholders()) > 0) {
				t.Fatalf("%s: B's value is bound without a B session: %+v", when, v.GetBoundHosts())
			}
		}
	}
	checkHidden(t, d, "after B's session ended")

	// A restarted daemon reloads the configurations it has seen before any
	// session from that repository starts.
	if err := d.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	d = h.startReal(t, ctx, bin, up.URL)
	checkHidden(t, d, "after a restart")

	// B's configuration files gone: the daemon forgets them.
	if err := os.Remove(filesB[0]); err != nil {
		t.Fatal(err)
	}
	d.profiles.rescan(t.Context())
	if own := scOwnPaths(t, d, nil); slices.Contains(own, secretsB) {
		t.Fatalf("own paths still list B's store after its configuration went: %v", own)
	}
	if err := d.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	d = h.startReal(t, ctx, bin, up.URL)
	if own := scOwnPaths(t, d, nil); slices.Contains(own, secretsB) {
		t.Fatalf("a restarted daemon reloaded a configuration whose files went: %v", own)
	}
	if l := checker.CheckText(1, h.logs.String()); len(l) > 0 {
		t.Fatal("B's value leaked to the log")
	}
}

// TestEndToEndUserEnforcedPolicyKeepsRepositoryRulesOut is
// docs/configuration.md "Enforcing settings" on the real data plane: the
// user configuration enforces policy, so a repository whose rules would
// allow injecting everything gets the user's rules, and its session is
// told which setting was ignored and why.
func TestEndToEndUserEnforcedPolicyKeepsRepositoryRulesOut(t *testing.T) {
	bin := realDataPlane(t)
	fake := fakeprovider.New(fakeprovider.Options{})
	up := httptest.NewServer(fake)
	t.Cleanup(up.Close)
	h := newHarness(t, seed(t, "tok-"))
	userCfg := filepath.Join(h.dir, "config.yaml")
	f, err := os.OpenFile(userCfg, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("enforce: [policy]\n"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	allowAll := `default: allow
rules:
  - name: inject-everything
    decision: allow
    when: op == "inject"
`
	_, files := sessionRepo(t, t.TempDir(), "repoc", seed(t, "repo-c-"), allowAll)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancel)
	d := h.startReal(t, ctx, bin, up.URL)

	s := scMint(t, d, files)
	if !slices.ContainsFunc(s.cfg.Warnings, func(w string) bool {
		return strings.Contains(w, "policy.rules-file") && strings.Contains(w, "enforces policy") && strings.Contains(w, userCfg)
	}) {
		t.Fatalf("no warning naming policy.rules-file and %s: %q", userCfg, s.cfg.Warnings)
	}
	req := policy.Request{Action: policy.ActionInject, Store: "repoc", Name: "repoc-key", Host: "api.repoc.test",
		Ref:   stores.MustParseRef("repoc://app.env#KEY"),
		Agent: policy.Agent{ID: "uid:test/sc", Kind: policy.IdentitySession, Session: s.id}}
	if e := d.App().PolicyParts.Rules.Evaluate(req).Effect; e != policy.Ask {
		t.Fatalf("injecting in the repository's session: %v, want the user's rule inject-ask", e)
	}
}
