// SPDX-License-Identifier: AGPL-3.0-only

// Package mcpbroker runs brokered MCP servers (specs/agent-tools "Brokered
// MCP servers"): MCP servers declared in scrim's configuration under
// mcp.servers that need a secret, a display or their own network, which an
// agent's session under `scrim run` cannot give them.
//
// The daemon starts each server outside the session, as scrim's own user
// or exec.user, with an environment built from nothing: the configured
// variables and arguments, secret references resolved by scrim from its
// stores, the display variables of the session's scrim run when the server
// asks for them, and scrim's forward proxy unless the server's network is
// direct. Its secret values are in the redaction set before it starts.
//
// The agent reaches the server through `scrim mcp bridge <name>`, which
// scrim run registers in the agent's MCP configuration: a stdio relay over
// the session's local agent API socket, authenticated by the session token.
// The agent names a configured server and nothing else, so it cannot start
// a command of its own. Every message from the server goes through the data
// plane's redactor and the exec broker's own check (Relay); every tool call
// goes through the server's tool lists and the policy engine.
//
// One process runs per session and server, started when the bridge
// connects and killed when it disconnects, when the session ends, when a
// new bridge for the same server replaces it and when scrim exits.
package mcpbroker

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/execbroker"
	"github.com/heliopsy/scrim/internal/gate"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/stores"
)

// Audit tool names.
const (
	// ToolServer is a server start.
	ToolServer = "mcp.server"
	// ToolBridge is the attribute decisions over a server's tool calls
	// carry.
	ToolBridge = "mcp.bridge"
)

// DisplayVars are the variables display: true passes to a server.
var DisplayVars = []string{"DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR"}

// Deps are what a Broker is built from. Every field but Logger, Now and
// Environ is required.
type Deps struct {
	// Config returns the configuration in force.
	Config func() *config.Config
	// Resolve resolves a secret reference; the caller wipes the value.
	Resolve func(ctx context.Context, ref config.SecretRef) (secret.Value, error)
	// Register puts a session's server's values in the redaction set and
	// returns once the data plane applied them; nil values remove them.
	// It owns the values.
	Register func(ctx context.Context, session, server string, values []localapi.NamedValue) error
	Gate     *gate.Gate
	Redact   Redactor
	Auditor  agenttools.Auditor
	// Endpoints are scrim's listeners and CA, for network: scrim.
	Endpoints func() localapi.Endpoints
	Logger    *slog.Logger
	Now       func() time.Time
	// Environ is scrim's own environment, where display variables come
	// from for a caller that passed none; nil is os.Environ.
	Environ func() []string

	// start starts a process; tests replace it.
	start func(s procSpec) (*process, error)
}

// Broker starts brokered MCP servers.
type Broker struct {
	d       Deps
	mu      sync.Mutex
	display map[string]map[string]string
	live    map[string]*Conn
	closed  bool
}

// New returns a Broker.
func New(d Deps) (*Broker, error) {
	if d.Config == nil || d.Resolve == nil || d.Register == nil || d.Gate == nil || d.Redact == nil || d.Auditor == nil || d.Endpoints == nil {
		return nil, errors.New("mcpbroker: config, resolve, register, gate, redact, auditor and endpoints are required")
	}
	if d.Logger == nil {
		d.Logger = slog.New(slog.DiscardHandler)
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Environ == nil {
		d.Environ = os.Environ
	}
	if d.start == nil {
		d.start = startProcess
	}
	return &Broker{d: d, display: map[string]map[string]string{}, live: map[string]*Conn{}}, nil
}

func refuse(code agenttools.Code, format string, args ...any) error {
	return agenttools.Errorf(code, format, args...)
}

// Session implements localapi.MCPBroker.
func (b *Broker) Session(_ context.Context, id identity.Identity, display map[string]string) ([]localapi.MCPServerInfo, error) {
	if !id.Known() {
		return nil, refuse(agenttools.CodeUnauthenticated, "the caller has no agent identity")
	}
	cfg := b.d.Config()
	servers, err := ServersFrom(cfg)
	if err != nil {
		b.d.Logger.Warn("mcp.servers is not usable", "error", err)
		return nil, refuse(agenttools.CodeUnavailable, "mcp.servers is not configured correctly")
	}
	if id.SessionID != "" && len(display) > 0 {
		vars := map[string]string{}
		for _, k := range DisplayVars {
			if v, ok := display[k]; ok && !strings.ContainsRune(v, 0) {
				vars[k] = v
			}
		}
		b.mu.Lock()
		if _, set := b.display[id.SessionID]; !set {
			b.display[id.SessionID] = vars
		}
		b.mu.Unlock()
	}
	out := make([]localapi.MCPServerInfo, 0, len(servers))
	for _, name := range sortedKeys(servers) {
		s := servers[name]
		info := localapi.MCPServerInfo{Name: name, Network: s.Network, Display: s.Display, As: s.As}
		who, err := b.account(cfg, s)
		if err != nil {
			info.Problem = agenttools.Public(err).Message
		} else {
			info.User = who.Name
			if info.User == "" {
				info.User = strconv.FormatUint(uint64(who.UID), 10)
			}
			if uid, local := execbroker.LocalUID(id); local && uid == who.UID {
				info.SameUser = true
			}
		}
		if s.Network == NetworkScrim && b.d.Endpoints().ForwardProxy == "" && info.Problem == "" {
			info.Problem = "network: scrim needs scrim's forward proxy, which is not listening"
		}
		out = append(out, info)
	}
	return out, nil
}

// account is who the server runs as.
func (b *Broker) account(cfg *config.Config, s *Server) (execbroker.Account, error) {
	spec := ""
	if s.As == AsExecUser {
		spec = execbroker.User.Get(cfg)
		if spec == "" {
			return execbroker.Account{}, refuse(agenttools.CodeUnavailable, "mcp.servers.%s.as is exec-user but exec.user is not set", s.Name)
		}
	}
	who, err := execbroker.ResolveAccount(spec)
	if err != nil {
		b.d.Logger.Warn("the user of an MCP server cannot be resolved", "server", s.Name, "error", err)
		return execbroker.Account{}, refuse(agenttools.CodeUnavailable, "the user MCP server %s runs as cannot be resolved", s.Name)
	}
	if who.UID == 0 {
		return execbroker.Account{}, refuse(agenttools.CodeUnavailable, "MCP server %s would run as root; brokered servers never do (set exec.user and as: exec-user)", s.Name)
	}
	return who, nil
}

// Start implements localapi.MCPBroker.
func (b *Broker) Start(ctx context.Context, id identity.Identity, name string, token secret.Value) (localapi.MCPConn, error) {
	entry := agenttools.AuditEntry{Agent: id.Agent, Principal: id.Principal(), Source: string(id.Source), SessionID: id.SessionID,
		UID: id.Peer.UID, PID: id.Peer.PID, Tool: ToolServer, Detail: "server " + name}
	c, err := b.start(ctx, id, name, token, &entry)
	entry.Time = b.d.Now().UTC()
	switch {
	case err == nil:
		entry.Outcome = agenttools.OutcomeOK
	case agenttools.CodeOf(err) == agenttools.CodeDenied || agenttools.CodeOf(err) == agenttools.CodeForbidden:
		entry.Outcome = agenttools.OutcomeDenied
	case agenttools.CodeOf(err) == agenttools.CodeUnauthenticated || agenttools.CodeOf(err) == agenttools.CodeNotFound:
		entry.Outcome = agenttools.OutcomeRefused
	default:
		entry.Outcome = agenttools.OutcomeError
	}
	if err != nil {
		entry.Detail += ": " + agenttools.Public(err).Message
	}
	if aerr := b.d.Auditor.Record(ctx, entry); aerr != nil {
		b.d.Logger.Error("audit write failed", "tool", ToolServer, "error", aerr)
		if err == nil {
			c.Close()
			return nil, refuse(agenttools.CodeUnavailable, "the audit log is unavailable")
		}
	}
	if err != nil {
		return nil, agenttools.Public(err)
	}
	return c, nil
}

func (b *Broker) start(ctx context.Context, id identity.Identity, name string, token secret.Value, entry *agenttools.AuditEntry) (*Conn, error) {
	if !id.Known() {
		return nil, refuse(agenttools.CodeUnauthenticated, "the caller has no agent identity")
	}
	if id.SessionID == "" {
		return nil, refuse(agenttools.CodeForbidden, "brokered MCP servers are served to scrim run sessions only")
	}
	if !id.Has(identity.ScopeSecretsRequest) {
		return nil, refuse(agenttools.CodeForbidden, "the caller's identity lacks scope %s", identity.ScopeSecretsRequest)
	}
	cfg := b.d.Config()
	servers, err := ServersFrom(cfg)
	if err != nil {
		b.d.Logger.Warn("mcp.servers is not usable", "error", err)
		return nil, refuse(agenttools.CodeUnavailable, "mcp.servers is not configured correctly")
	}
	s := servers[name]
	if s == nil {
		return nil, refuse(agenttools.CodeNotFound, "MCP server %q is not configured in mcp.servers; the bridge starts configured servers only", name)
	}
	who, err := b.account(cfg, s)
	if err != nil {
		return nil, err
	}
	execPath := execbroker.Path.Get(cfg)
	path := s.Command
	if !filepath.IsAbs(path) {
		if path = execbroker.LookPath(s.Command, execPath); path == "" {
			return nil, refuse(agenttools.CodeUnavailable, "MCP server %s: %s is not found in exec.path", name, s.Command)
		}
	}
	var refs []string
	for _, r := range s.Refs() {
		refs = append(refs, r.Display())
	}
	entry.Ref = strings.Join(refs, ",")

	// Each store secret the server receives is decided as op == "exec",
	// the same as a command the exec broker runs with it: the server's
	// configuration is its allow list, and rules still deny or ask.
	for _, r := range s.Refs() {
		if r.Kind() != config.RefStore {
			continue
		}
		ref, err := stores.ParseRef(string(r))
		if err != nil {
			return nil, refuse(agenttools.CodeUnavailable, "MCP server %s: reference %s cannot be parsed", name, r.Display())
		}
		g := *b.d.Gate
		g.Engine = defaultTo{Engine: g.Engine, effect: policy.Allow, rule: "mcp.servers." + name,
			reason: "mcp.servers." + name + " is configured with this secret"}
		v := g.Check(ctx, policy.Request{Agent: id.PolicyAgent(), Action: policy.ActionExec, Ref: ref, Store: ref.Scheme,
			Tool: "mcp:" + name, Command: s.rendered(), Time: b.d.Now()},
			gate.Options{Wait: true, Attrs: map[string]string{"tool": ToolServer, "mcp_server": name}})
		entry.Rule, entry.Decision = v.Rule, string(v.Status)
		if !v.Allowed() {
			reason := v.Reason
			if reason == "" {
				reason = "denied by policy"
			}
			return nil, refuse(agenttools.CodeDenied, "MCP server %s with %s: %s", name, r.Display(), reason)
		}
	}

	c := &Conn{b: b, server: s, session: id.SessionID, id: id, log: b.d.Logger.With("server", name, "session", id.SessionID)}
	c.release = sync.OnceFunc(c.releaseOnce)
	ok := false
	defer func() {
		if !ok {
			c.release()
		}
	}()
	resolve := func(v Value, what string) ([]byte, error) {
		if !v.Secret() {
			return []byte(v.Text), nil
		}
		val, err := b.d.Resolve(ctx, v.Ref)
		if err != nil {
			b.d.Logger.Warn("resolving a secret for an MCP server failed", "server", name, "ref", v.Ref.Display(), "error", err)
			return nil, refuse(agenttools.CodeUnavailable, "MCP server %s: %s could not be resolved", name, v.Ref.Display())
		}
		c.values = append(c.values, val)
		c.named = append(c.named, what)
		var out []byte
		_ = val.Expose(func(raw []byte) error { out = append([]byte(nil), raw...); return nil })
		c.track(out)
		return out, nil
	}
	argv := [][]byte{[]byte(filepath.Base(path))}
	for i, a := range s.Args {
		v, err := resolve(a, "arg"+strconv.Itoa(i))
		if err != nil {
			return nil, err
		}
		argv = append(argv, v)
	}
	env := baseEnv(execPath, who)
	if s.Display {
		env = append(env, b.displayEnv(id.SessionID)...)
	}
	if s.Network == NetworkScrim {
		netEnv, dir, err := b.scrimNetwork(id, token, who, c)
		if err != nil {
			return nil, err
		}
		c.tmp = dir
		env = append(env, netEnv...)
	}
	for _, e := range s.Env {
		v, err := resolve(e.Value, e.Name)
		if err != nil {
			return nil, err
		}
		kv := append([]byte(e.Name+"="), v...)
		c.track(kv)
		env = append(env, kv)
	}

	// The values are redacted before the server can print one.
	if len(c.values) > 0 {
		named := make([]localapi.NamedValue, 0, len(c.values))
		for i, v := range c.values {
			var cp secret.Value
			_ = v.Expose(func(raw []byte) error { cp = secret.New(raw); return nil })
			named = append(named, localapi.NamedValue{Name: c.named[i], Value: cp})
		}
		if err := b.d.Register(ctx, id.SessionID, name, named); err != nil {
			b.d.Logger.Warn("adding an MCP server's values to the redaction set failed", "server", name, "error", err)
			return nil, refuse(agenttools.CodeUnavailable, "MCP server %s: its secrets could not be added to the redaction set", name)
		}
		c.registered = true
	}

	dir := who.Home
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		if c.tmp == "" {
			if c.tmp, err = scratchDir(who); err != nil {
				return nil, refuse(agenttools.CodeUnavailable, "MCP server %s: its working directory could not be created", name)
			}
		}
		dir = c.tmp
	}
	p, err := b.d.start(procSpec{path: path, argv: argv, env: env, dir: dir, who: who})
	c.wipe()
	if err != nil {
		b.d.Logger.Warn("starting an MCP server failed", "server", name, "error", err)
		return nil, refuse(agenttools.CodeUnavailable, "MCP server %s could not be started", name)
	}
	c.proc = p
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		p.kill()
		return nil, refuse(agenttools.CodeUnavailable, "scrim is stopping")
	}
	key := id.SessionID + "/" + name
	old := b.live[key]
	b.live[key] = c
	b.mu.Unlock()
	if old != nil {
		// One server per session and name: a new bridge (the agent
		// restarted its MCP client) replaces the old one.
		old.Close()
	}
	c.log.Info("MCP server started", "pid", p.pid(), "network", s.Network, "user", who.Name)
	ok = true
	return c, nil
}

// displayEnv is the session's display variables, or scrim's own when its
// scrim run passed none.
func (b *Broker) displayEnv(session string) [][]byte {
	b.mu.Lock()
	vars, ok := b.display[session]
	b.mu.Unlock()
	if !ok {
		vars = map[string]string{}
		for _, kv := range b.d.Environ() {
			k, v, _ := strings.Cut(kv, "=")
			if slices.Contains(DisplayVars, k) {
				vars[k] = v
			}
		}
	}
	var out [][]byte
	for _, k := range DisplayVars {
		if v, ok := vars[k]; ok {
			out = append(out, []byte(k+"="+v))
		}
	}
	return out
}

// scrimNetwork is the environment that sends the server's traffic through
// scrim's forward proxy as the session, trusting scrim's CA, and the
// directory holding the CA files.
func (b *Broker) scrimNetwork(id identity.Identity, token secret.Value, who execbroker.Account, c *Conn) ([][]byte, string, error) {
	ep := b.d.Endpoints()
	if ep.ForwardProxy == "" {
		return nil, "", refuse(agenttools.CodeUnavailable, "MCP server %s has network: scrim, but scrim's forward proxy is not listening; set network: direct or proxy.forward-listen", c.server.Name)
	}
	host := strings.TrimPrefix(ep.ForwardProxy, "http://")
	dir, err := scratchDir(who)
	if err != nil {
		return nil, "", refuse(agenttools.CodeUnavailable, "MCP server %s: its CA files could not be written", c.server.Name)
	}
	ca := filepath.Join(dir, "scrim-ca.pem")
	bundle := filepath.Join(dir, "ca-bundle.pem")
	if err := writeOwned(ca, []byte(ep.CAPEM), who); err != nil {
		_ = os.RemoveAll(dir)
		return nil, "", refuse(agenttools.CodeUnavailable, "MCP server %s: its CA files could not be written", c.server.Name)
	}
	if err := writeOwned(bundle, append(systemRoots(), []byte("\n"+ep.CAPEM)...), who); err != nil {
		_ = os.RemoveAll(dir)
		return nil, "", refuse(agenttools.CodeUnavailable, "MCP server %s: its CA files could not be written", c.server.Name)
	}
	proxy := []byte("http://" + host)
	if !token.IsZero() {
		_ = token.Expose(func(t []byte) error {
			proxy = []byte("http://" + id.SessionID + ":" + string(t) + "@" + host)
			return nil
		})
	}
	c.track(proxy)
	var env [][]byte
	for _, v := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		kv := append([]byte(v+"="), proxy...)
		c.track(kv)
		env = append(env, kv)
	}
	env = append(env, []byte("NO_PROXY=localhost,127.0.0.1,::1"), []byte("no_proxy=localhost,127.0.0.1,::1"))
	for _, v := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "AWS_CA_BUNDLE"} {
		env = append(env, []byte(v+"="+bundle))
	}
	env = append(env, []byte("NODE_EXTRA_CA_CERTS="+ca))
	return env, dir, nil
}

// systemRoots is the host's CA bundle, where one of the usual files has it.
func systemRoots() []byte {
	for _, f := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"} {
		if b, err := os.ReadFile(f); err == nil { // #nosec G304 -- fixed system paths
			return b
		}
	}
	return nil
}

// baseEnv is every server's environment before its own: nothing of
// scrim's or the agent's environment is inherited.
func baseEnv(path string, who execbroker.Account) [][]byte {
	home := who.Home
	if home == "" {
		home = "/"
	}
	env := [][]byte{[]byte("PATH=" + path), []byte("HOME=" + home), []byte("LANG=C.UTF-8")}
	if who.Name != "" {
		env = append(env, []byte("USER="+who.Name), []byte("LOGNAME="+who.Name))
	}
	return env
}

// SessionEnded stops a session's servers and forgets its display.
func (b *Broker) SessionEnded(session string) {
	b.mu.Lock()
	delete(b.display, session)
	var stop []*Conn
	for k, c := range b.live {
		if strings.HasPrefix(k, session+"/") {
			stop = append(stop, c)
		}
	}
	b.mu.Unlock()
	for _, c := range stop {
		c.Close()
	}
}

// Close stops every server; Start refuses afterwards.
func (b *Broker) Close() {
	b.mu.Lock()
	b.closed = true
	stop := make([]*Conn, 0, len(b.live))
	for _, c := range b.live {
		stop = append(stop, c)
	}
	b.mu.Unlock()
	for _, c := range stop {
		c.Close()
	}
}

// Conn is one running server.
type Conn struct {
	b       *Broker
	server  *Server
	session string
	id      identity.Identity
	log     *slog.Logger
	proc    *process
	tmp     string
	// values are the resolved secrets, for the relay's own check; named
	// says where each went.
	values     []secret.Value
	named      []string
	registered bool
	bufs       [][]byte

	mu      sync.Mutex
	agent   io.Closer
	closed  bool
	done    chan struct{}
	release func()
}

func (c *Conn) track(b []byte) { c.bufs = append(c.bufs, b) }

func (c *Conn) wipe() {
	for _, b := range c.bufs {
		secret.WipeBytes(b)
	}
	c.bufs = nil
}

// Serve implements localapi.MCPConn.
func (c *Conn) Serve(ctx context.Context, agent io.ReadWriteCloser) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = agent.Close()
		return errors.New("the MCP server was stopped")
	}
	c.agent = agent
	c.done = make(chan struct{})
	c.mu.Unlock()
	defer close(c.done)
	drained := make(chan struct{})
	go func() { defer close(drained); c.drainStderr(ctx) }()
	r := &Relay{Server: c.server.Name, Tools: c.server.Tools, Decide: c.decide, Redact: c.b.d.Redact, Values: c.values, Log: c.log}
	err := r.Run(ctx, agent, c.proc.stdin, c.proc.stdout, c.stop)
	// The process group is dead, so its standard error ends.
	<-drained
	c.release()
	return err
}

// stop kills the server and closes the agent's connection.
func (c *Conn) stop() {
	c.mu.Lock()
	agent, proc := c.agent, c.proc
	c.mu.Unlock()
	if proc != nil {
		proc.kill()
	}
	if agent != nil {
		_ = agent.Close()
	}
}

// Close implements localapi.MCPConn: it stops the server, and releases
// everything when Serve never ran.
func (c *Conn) Close() {
	c.mu.Lock()
	already := c.closed
	c.closed = true
	serving := c.done
	c.mu.Unlock()
	if already {
		return
	}
	c.stop()
	if serving == nil {
		c.release()
		return
	}
	<-serving
}

// releaseOnce waits for the process, removes the server's values from the
// redaction set and forgets it. It runs once, through release.
func (c *Conn) releaseOnce() {
	// Close may run stop at the same time, so proc is taken under mu.
	c.mu.Lock()
	proc := c.proc
	c.proc = nil
	c.mu.Unlock()
	if proc != nil {
		proc.kill()
		proc.wait()
		c.log.Info("MCP server stopped")
	}
	c.wipe()
	if c.registered {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := c.b.d.Register(ctx, c.session, c.server.Name, nil); err != nil {
			c.log.Warn("removing an MCP server's values from the redaction set failed", "error", err)
		}
		cancel()
		c.registered = false
	}
	for _, v := range c.values {
		v.Wipe()
	}
	c.values = nil
	if c.tmp != "" {
		_ = os.RemoveAll(c.tmp)
		c.tmp = ""
	}
	c.b.mu.Lock()
	if k := c.session + "/" + c.server.Name; c.b.live[k] == c {
		delete(c.b.live, k)
	}
	c.b.mu.Unlock()
}

// drainStderr logs the server's standard error at debug level, each line
// redacted and cut; a line that cannot be redacted is not logged.
func (c *Conn) drainStderr(ctx context.Context) {
	sc := bufio.NewScanner(c.proc.stderr)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for sc.Scan() {
		if !c.log.Enabled(ctx, slog.LevelDebug) {
			continue
		}
		red, err := c.b.d.Redact(ctx, []byte(sc.Text()))
		if err != nil || execbroker.Leaks(red, c.values) {
			secret.WipeBytes(red)
			continue
		}
		line := string(red)
		secret.WipeBytes(red)
		if len(line) > 1024 {
			line = line[:1024] + "..."
		}
		c.log.Debug("MCP server stderr", "line", line)
	}
}

// decide runs one tool call through the policy engine as op == "mcp.tool"
// with tool.name "<server>/<tool>". A tool on the allow list is allowed
// unless a rule denies or asks; a tool on the ask list waits for an
// approval unless a rule denies it.
func (c *Conn) decide(ctx context.Context, tool string, verdict Verdict) error {
	g := *c.b.d.Gate
	name := c.server.Name
	if verdict == Ask {
		g.Engine = forceAsk{Engine: g.Engine, rule: "mcp.servers." + name + ".ask-tools",
			reason: "mcp.servers." + name + ".ask-tools lists " + tool}
	} else {
		g.Engine = defaultTo{Engine: g.Engine, effect: policy.Allow, rule: "mcp.servers." + name + ".allow-tools",
			reason: "mcp.servers." + name + ".allow-tools lists " + tool}
	}
	v := g.Check(ctx, policy.Request{Agent: c.id.PolicyAgent(), Action: policy.ActionTool, Tool: name + "/" + tool, Command: name,
		Time: c.b.d.Now()}, gate.Options{Wait: true, Attrs: map[string]string{"tool": ToolBridge, "mcp_server": name}})
	if v.Allowed() {
		return nil
	}
	if v.Reason != "" {
		return errors.New(v.Reason)
	}
	return fmt.Errorf("denied by policy (%s)", v.Status)
}

// defaultTo turns the engine's default decision into effect.
type defaultTo struct {
	policy.Engine
	effect       policy.Effect
	rule, reason string
}

func (e defaultTo) Decide(ctx context.Context, req policy.Request) (policy.Decision, error) {
	d, err := e.Engine.Decide(ctx, req)
	if err == nil && d.Rule == policy.DefaultRule {
		return policy.Decision{Effect: e.effect, Rule: e.rule, Reason: e.reason}, nil
	}
	return d, err
}

// forceAsk turns any allow into an ask: a tool on the ask list waits for a
// person whatever the rules allow; a deny stays a deny.
type forceAsk struct {
	policy.Engine
	rule, reason string
}

func (e forceAsk) Decide(ctx context.Context, req policy.Request) (policy.Decision, error) {
	d, err := e.Engine.Decide(ctx, req)
	if err == nil && (d.Effect == policy.Allow || d.Rule == policy.DefaultRule) {
		return policy.Decision{Effect: policy.Ask, Rule: e.rule, Reason: e.reason}, nil
	}
	return d, err
}

// Prune stops the servers of sessions active reports as over (expired
// without being revoked).
func (b *Broker) Prune(active func(session string) bool) {
	b.mu.Lock()
	seen := map[string]bool{}
	for k := range b.live {
		s, _, _ := strings.Cut(k, "/")
		seen[s] = true
	}
	b.mu.Unlock()
	for s := range seen {
		if !active(s) {
			b.SessionEnded(s)
		}
	}
}
