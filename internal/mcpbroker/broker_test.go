// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package mcpbroker

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/breakglass"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/gate"
	"github.com/heliopsy/scrim/internal/grant"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/state/memstate"
	"github.com/heliopsy/scrim/internal/testing/fakemcp"
)

// TestMain doubles as the fake MCP server: the broker starts this test
// binary with FAKE_MCP_SERVER=1 in its configured environment.
func TestMain(m *testing.M) {
	if os.Getenv(fakemcp.EnvMode) == "1" {
		fakemcp.Main()
	}
	if pid := os.Getenv(envReadEnviron); pid != "" {
		os.Exit(readEnviron(pid))
	}
	os.Exit(m.Run())
}

type recAuditor struct {
	mu      sync.Mutex
	entries []agenttools.AuditEntry
}

func (a *recAuditor) Record(_ context.Context, e agenttools.AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, e)
	return nil
}

type brokerRig struct {
	b     *Broker
	tok   string
	red   *verbatim
	audit *recAuditor
	mu    sync.Mutex
	reg   map[string]int
	ep    localapi.Endpoints
}

func newBroker(t *testing.T, rules []policy.RuleSpec, extra string) *brokerRig {
	t.Helper()
	return newBrokerAs(t, rules, extra, "", "")
}

// newBrokerAs is newBroker with the fake server's as: field and exec.user.
func newBrokerAs(t *testing.T, rules []policy.RuleSpec, extra, as, execUser string) *brokerRig {
	t.Helper()
	ctx := context.Background()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r := &brokerRig{tok: genToken(t), audit: &recAuditor{}, reg: map[string]int{}}
	r.red = &verbatim{value: r.tok}
	f := filepath.Join(t.TempDir(), "config.yaml")
	data := "apiVersion: " + config.APIVersion + "\nkind: " + config.FileKind + `
mcp:
  servers:
    fake:
      command: ` + self + `
      env:
        FAKE_MCP_SERVER: "1"
        FAKE_MCP_TOKEN: {secret: "env:SCRIM_TEST_MCP_TOKEN"}
      network: direct
      display: true
      deny-tools: [secret_tool]
` + extra
	if as != "" {
		data = strings.Replace(data, "      network: direct\n", "      network: direct\n      as: "+as+"\n", 1)
	}
	if execUser != "" {
		data += "exec:\n  user: \"" + execUser + "\"\n"
	}
	if err := os.WriteFile(f, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Build(config.Options{ConfigPaths: []string{f},
		Environ: []string{"HOME=" + t.TempDir(), "SCRIM_TEST_MCP_TOKEN=" + r.tok}})
	if err != nil {
		t.Fatal(err)
	}
	st := memstate.New()
	bg, err := breakglass.New(ctx, st, false)
	if err != nil {
		t.Fatal(err)
	}
	live, err := policy.NewLive(policy.Config{Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	limits := func(policy.GrantSettings) grant.Limits { return grant.Limits{Default: time.Minute, Max: time.Hour} }
	apps, err := approval.New(approval.Options{State: st, Signer: approval.RandomSigner(), BreakGlass: bg, Timeout: time.Second,
		PollInterval: 5 * time.Millisecond,
		Grants: func(string) (grant.Limits, policy.GrantSettings) {
			return limits(policy.GrantSettings{}), policy.GrantSettings{}
		}})
	if err != nil {
		t.Fatal(err)
	}
	g := &gate.Gate{Engine: bg.Engine(live), Rules: live, Grants: grant.NewService(st, bg), Approvals: apps,
		BreakGlass: bg, State: st, Limits: limits}
	r.b, err = New(Deps{
		Config:  func() *config.Config { return cfg },
		Resolve: func(ctx context.Context, ref config.SecretRef) (secret.Value, error) { return cfg.ResolveRef(ctx, ref) },
		Register: func(_ context.Context, session, server string, values []localapi.NamedValue) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.reg[session+"/"+server] = len(values)
			for _, v := range values {
				v.Value.Wipe()
			}
			return nil
		},
		Gate: g, Redact: r.red.redact, Auditor: r.audit,
		Endpoints: func() localapi.Endpoints { return r.ep },
		Environ:   func() []string { return []string{"DISPLAY=:42", "SCRIM_CANARY=from-scrim"} },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.b.Close)
	return r
}

func session(id string) identity.Identity {
	return identity.Identity{Agent: "claude", Source: identity.SourceSession, SessionID: id,
		Peer: identity.Peer{UID: uint32(os.Geteuid()), PID: int32(os.Getpid())}, Scopes: identity.AllScopes} //nolint:gosec // test
}

// client is the agent's end of a served connection.
type client struct {
	t    *testing.T
	conn net.Conn
	rd   *bufio.Reader
	done chan error
}

func (r *brokerRig) connect(t *testing.T, id identity.Identity, name string) *client {
	t.Helper()
	c, err := r.b.Start(context.Background(), id, name, secret.Value{})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	ours, theirs := net.Pipe()
	cl := &client{t: t, conn: ours, rd: bufio.NewReader(ours), done: make(chan error, 1)}
	go func() { cl.done <- c.Serve(context.Background(), theirs) }()
	t.Cleanup(func() { _ = ours.Close(); c.Close() })
	return cl
}

func (c *client) call(id int, method, tool string) map[string]any {
	c.t.Helper()
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if tool != "" {
		req["params"] = map[string]any{"name": tool}
	}
	raw, _ := json.Marshal(req)
	_ = c.conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.conn.Write(append(raw, '\n')); err != nil {
		c.t.Fatal(err)
	}
	line, err := c.rd.ReadString('\n')
	if err != nil {
		c.t.Fatalf("reading: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		c.t.Fatal(err)
	}
	return m
}

func TestBrokerRunsTheConfiguredServerOutsideWithRedaction(t *testing.T) {
	t.Setenv("SCRIM_CANARY_TEST_PROCESS", "inherited")
	r := newBroker(t, nil, "")
	c := r.connect(t, session("s1"), "fake")
	if got := c.call(1, "initialize", ""); got["result"] == nil {
		t.Fatalf("initialize: %v", got)
	}
	got := c.call(2, "tools/call", "whoami")
	text := resultText(t, got)
	if strings.Contains(text, r.tok) || !strings.Contains(text, "token="+placeholder) {
		t.Fatalf("whoami as the agent sees it: %q", text)
	}
	names := strings.Split(resultText(t, c.call(3, "tools/call", "env_names")), "\n")
	want := []string{"DISPLAY", "FAKE_MCP_SERVER", "FAKE_MCP_TOKEN", "HOME", "LANG", "LOGNAME", "PATH", "USER"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("the server's environment has %v, want exactly %v: nothing inherited", names, want)
	}
	if got := c.call(4, "tools/call", "secret_tool"); !strings.Contains(resultText(t, got), "deny-tools") {
		t.Errorf("a deny-listed tool ran: %v", got)
	}
	r.mu.Lock()
	if r.reg["s1/fake"] != 1 {
		t.Errorf("registered %d values for redaction before start, want 1", r.reg["s1/fake"])
	}
	r.mu.Unlock()
	raw, _ := json.Marshal(r.audit.entries)
	if strings.Contains(string(raw), r.tok) {
		t.Fatal("the token reached the audit log")
	}
}

func TestBrokerStartsConfiguredServersOnly(t *testing.T) {
	r := newBroker(t, nil, "")
	for _, name := range []string{"sh", "/bin/sh", "../fake", "fake --help"} {
		_, err := r.b.Start(context.Background(), session("s1"), name, secret.Value{})
		if agenttools.CodeOf(err) != agenttools.CodeNotFound {
			t.Errorf("%q: %v, want not_found", name, err)
		}
	}
	if _, err := r.b.Start(context.Background(), identity.Identity{Agent: "claude", Source: identity.SourcePeer,
		Peer: identity.Peer{UID: 1}, Scopes: identity.AllScopes}, "fake", secret.Value{}); agenttools.CodeOf(err) != agenttools.CodeForbidden {
		t.Errorf("a caller without a session: %v, want forbidden", err)
	}
}

func TestBrokerPolicyRules(t *testing.T) {
	r := newBroker(t, []policy.RuleSpec{{Name: "no-whoami", Decision: "deny",
		When: `op == "mcp.tool" && tool.name == "fake/whoami"`}}, "")
	c := r.connect(t, session("s1"), "fake")
	if got := c.call(1, "tools/call", "whoami"); !strings.Contains(resultText(t, got), "scrim refused fake/whoami") {
		t.Errorf("a rule's deny was not applied: %v", got)
	}
	if got := c.call(2, "tools/call", "env_names"); strings.Contains(resultText(t, got), "refused") {
		t.Errorf("an allow-listed tool was refused: %v", got)
	}
}

func TestBrokerSessionEndStopsTheServer(t *testing.T) {
	r := newBroker(t, nil, "")
	c := r.connect(t, session("s2"), "fake")
	text := resultText(t, c.call(1, "tools/call", "whoami"))
	_, after, _ := strings.Cut(text, "pid=")
	pid, err := strconv.Atoi(strings.Fields(after)[0])
	if err != nil {
		t.Fatalf("whoami: %q", text)
	}
	r.b.SessionEnded("s2")
	select {
	case err := <-c.done:
		t.Logf("serve: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the session ended")
	}
	if err := syscall.Kill(pid, 0); err == nil {
		t.Errorf("the server (pid %d) outlived its session", pid)
	}
	if _, err := io.ReadAll(c.rd); err != nil && !strings.Contains(err.Error(), "closed") {
		t.Logf("agent side: %v", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if n, ok := r.reg["s2/fake"]; !ok || n != 0 {
		t.Errorf("the server's values stay in the redaction set after it stopped (%d)", n)
	}
}

func TestBrokerNewBridgeReplacesTheOld(t *testing.T) {
	r := newBroker(t, nil, "")
	first := r.connect(t, session("s3"), "fake")
	first.call(1, "tools/call", "whoami")
	second := r.connect(t, session("s3"), "fake")
	select {
	case err := <-first.done:
		t.Logf("first serve: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the first bridge's server was not stopped")
	}
	if got := second.call(1, "tools/call", "whoami"); !strings.Contains(resultText(t, got), placeholder) {
		t.Errorf("the second bridge: %v", got)
	}
}

func TestBrokerSessionInfo(t *testing.T) {
	r := newBroker(t, nil, `    proxied:
      command: /bin/true
`)
	out, err := r.b.Session(context.Background(), session("s4"), map[string]string{"DISPLAY": ":7", "PATH": "/evil"})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || out[0].Name != "fake" || out[1].Name != "proxied" {
		t.Fatalf("servers: %+v", out)
	}
	if !out[0].SameUser || out[0].Network != NetworkDirect || !out[0].Display {
		t.Errorf("fake: %+v; it runs as the caller's own user", out[0])
	}
	if !strings.Contains(out[1].Problem, "forward proxy") {
		t.Errorf("proxied: %+v; network: scrim without a forward proxy cannot start", out[1])
	}
	// The display is the one scrim run passed first; other names are not
	// kept, and a later call cannot change it.
	if _, err := r.b.Session(context.Background(), session("s4"), map[string]string{"DISPLAY": ":8"}); err != nil {
		t.Fatal(err)
	}
	if got := string(joinEnv(r.b.displayEnv("s4"))); got != "DISPLAY=:7" {
		t.Errorf("display env %q, want DISPLAY=:7", got)
	}
	if got := string(joinEnv(r.b.displayEnv("other"))); got != "DISPLAY=:42" {
		t.Errorf("display env without a scrim run's %q, want scrim's own DISPLAY=:42", got)
	}
}

func joinEnv(env [][]byte) []byte {
	var out []byte
	for i, e := range env {
		if i > 0 {
			out = append(out, ' ')
		}
		out = append(out, e...)
	}
	return out
}

// TestBrokerScrimNetwork: network: scrim sends the server through scrim's
// forward proxy as the session and trusts scrim's CA, with files that go
// when the server stops.
func TestBrokerScrimNetwork(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	r := newBroker(t, nil, `    proxied:
      command: `+self+`
      env: {FAKE_MCP_SERVER: "1"}
`)
	r.ep = localapi.Endpoints{ForwardProxy: "127.0.0.1:9791", CAPEM: "-----BEGIN CERTIFICATE-----\nc2NyaW0=\n-----END CERTIFICATE-----\n"}
	c := r.connect(t, session("s-net"), "proxied")
	names := resultText(t, c.call(1, "tools/call", "env_names"))
	for _, want := range []string{"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"} {
		if !strings.Contains(names, want+"\n") && !strings.HasSuffix(names, want) {
			t.Errorf("%s missing from the server's environment: %s", want, names)
		}
	}
	if strings.Contains(names, "DISPLAY") {
		t.Error("a server without display: true got the display")
	}
	r.b.mu.Lock()
	conn := r.b.live["s-net/proxied"]
	r.b.mu.Unlock()
	if conn == nil || conn.tmp == "" {
		t.Fatal("no CA directory")
	}
	dir := conn.tmp
	if _, err := os.Stat(filepath.Join(dir, "ca-bundle.pem")); err != nil {
		t.Fatalf("CA bundle: %v", err)
	}
	r.b.SessionEnded("s-net")
	if err := <-c.done; err != nil {
		t.Logf("serve: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the CA directory outlived the server: %v", err)
	}
}

// TestBrokerStoreSecretDecided: each store secret a server gets is decided
// as op == "exec" with tool.name mcp:<name>; a rule's deny stops the start
// before anything is resolved.
func TestBrokerStoreSecretDecided(t *testing.T) {
	extra := `    stored:
      command: /bin/true
      network: direct
      env: {T: {secret: "bao://kv/agents/x#token"}}
`
	r := newBroker(t, []policy.RuleSpec{{Name: "no-mcp-secrets", Decision: "deny",
		When: `op == "exec" && tool.name == "mcp:stored"`}}, extra)
	_, err := r.b.Start(context.Background(), session("s-st"), "stored", secret.Value{})
	if agenttools.CodeOf(err) != agenttools.CodeDenied || !strings.Contains(err.Error(), "bao://kv/agents/x#token") {
		t.Fatalf("a denied store secret: %v", err)
	}
	// Allowed by the configuration, it is resolved (and here fails: there
	// is no store).
	r = newBroker(t, nil, extra)
	_, err = r.b.Start(context.Background(), session("s-st"), "stored", secret.Value{})
	if agenttools.CodeOf(err) != agenttools.CodeUnavailable || !strings.Contains(err.Error(), "could not be resolved") {
		t.Fatalf("an allowed store secret without a store: %v", err)
	}
	last := r.audit.entries[len(r.audit.entries)-1]
	if last.Tool != ToolServer || last.Ref != "bao://kv/agents/x#token" || last.Rule != "mcp.servers.stored" {
		t.Errorf("audit entry %+v", last)
	}
}
