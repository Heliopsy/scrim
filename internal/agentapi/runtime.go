// SPDX-License-Identifier: AGPL-3.0-only

package agentapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os/user"
	"strconv"
	"sync"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/app"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/entrypage"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/identity/sessionstate"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/notify"
	"github.com/heliopsy/scrim/internal/obs"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/version"
)

// TerminalNotifier prints entry links for secret_ask_human to the operator's
// terminal (the control plane's standard error). The link is a one-time
// credential for that entry, so it goes only here and to other configured
// notifiers, never to the agent.
type TerminalNotifier struct {
	mu sync.Mutex
	W  io.Writer
}

// NotifyAsk implements agenttools.Notifier.
func (t *TerminalNotifier) NotifyAsk(_ context.Context, n agenttools.Notice) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, err := fmt.Fprintf(t.W, "\nscrim: agent %s asks a human for %s\n  %s\n  open %s\n  (expires %s)\n\n",
		n.Agent, n.Ref, n.Prompt, n.URL, n.ExpiresAt.Local().Format(time.Kitchen))
	return err
}

// askNotifiers delivers an entry link to the log stream and to every
// notifier that shows links to the human. It succeeds when at least one
// delivered, so one channel being down does not strand the ask.
type askNotifiers struct {
	terminal agenttools.Notifier
	askers   []notify.Asker
	log      *slog.Logger
}

// askNotifier combines terminal and askers; nil when both are empty.
func askNotifier(terminal agenttools.Notifier, askers []notify.Asker, log *slog.Logger) agenttools.Notifier {
	if len(askers) == 0 {
		return terminal
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &askNotifiers{terminal: terminal, askers: askers, log: log}
}

// NotifyAsk implements agenttools.Notifier.
func (m *askNotifiers) NotifyAsk(ctx context.Context, n agenttools.Notice) error {
	a := notify.Ask{ID: n.AskID, Agent: n.Agent, Ref: n.Ref, Prompt: n.Prompt, URL: n.URL, ExpiresAt: n.ExpiresAt}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	delivered := false
	for _, x := range m.askers {
		wg.Go(func() {
			err := x.Ask(ctx, a)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				// Errors never carry the link: notifiers build them from
				// their own endpoint and status.
				m.log.Warn("a notifier did not deliver an entry link", "ask", n.AskID, "notifier", notifierName(x), "err", err)
				errs = append(errs, err)
				return
			}
			delivered = true
		})
	}
	wg.Wait()
	if m.terminal != nil {
		if err := m.terminal.NotifyAsk(ctx, n); err != nil {
			errs = append(errs, err)
		} else {
			delivered = true
		}
	}
	if delivered {
		return nil
	}
	return errors.Join(errs...)
}

// sessionAsks lists a session's open asks with their entry links for
// GET /v1/sessions/self/asks.
func sessionAsks(svc *agenttools.Service) func(context.Context, string) ([]localapi.PendingAsk, error) {
	return func(_ context.Context, id string) ([]localapi.PendingAsk, error) {
		var out []localapi.PendingAsk
		for _, a := range svc.SessionAsks(id) {
			out = append(out, localapi.PendingAsk{ID: a.ID, Agent: a.Agent, Ref: a.Ref, Prompt: a.Prompt, URL: a.URL, ExpiresAt: a.ExpiresAt})
		}
		return out, nil
	}
}

// notifierName is x's configured name, for logs.
func notifierName(x notify.Asker) string {
	if n, ok := x.(notify.Notifier); ok {
		return n.Name()
	}
	return fmt.Sprintf("%T", x)
}

// Runtime is the running local API and entry page.
type Runtime struct {
	Socket   string
	EntryURL string
	Service  *agenttools.Service
	Sessions *identity.Manager
	// Resolver identifies callers by peer credentials and session tokens,
	// the same way for the local API and for data plane asks.
	Resolver *identity.Resolver

	api   *localapi.Server
	page  *entrypage.Page
	sock  net.Listener
	entry net.Listener
}

// Options tune New beyond configuration.
type Options struct {
	// Notifier receives entry links; nil prints them to Stderr and sends
	// them to Askers.
	Notifier agenttools.Notifier
	// Askers are the notifiers that show entry links to the human outside
	// any terminal (desktop, ntfy).
	Askers []notify.Asker
	Stderr io.Writer
	// Placeholders, when set, fills placeholders into results.
	Placeholders Placeholders
	// OnMint, when set, receives a copy of every session token minted (see
	// identity.ManagerOptions.OnMint).
	OnMint func(identity.Session, secret.Value)
	// CheckChain says whether a session may choose a chained upstream (see
	// identity.ManagerOptions.CheckChain).
	CheckChain func(url string) error
	// OnKubeToken, when set, receives every Kubernetes service account
	// token scrim verified (see identity.KubeResolver.OnVerified).
	OnKubeToken func(tok []byte, expires time.Time)
	// CertTrust is the trust of client certificate identity
	// ([CertTrustSource]); nil refuses client certificates.
	CertTrust *identity.CertTrustSource
}

// New builds the local API and entry page from the composition root and
// opens their listeners. Call Serve to run them.
func New(a *app.App, o Options) (*Runtime, error) {
	cfg := a.Config.Current()
	rules, err := identity.RulesFromMap(Peers.Get(cfg))
	if err != nil {
		return nil, err
	}
	peers, err := identity.NewPeerMap(rules, nil)
	if err != nil {
		return nil, err
	}
	mgr := identity.NewManager(sessionstate.New(a.State), identity.ManagerOptions{
		DefaultTTL: SessionTTL.Get(cfg), MaxTTL: SessionMaxTTL.Get(cfg), OnMint: o.OnMint, CheckChain: o.CheckChain})

	entryLn, err := entrypage.Listen(EntryListen.Get(cfg))
	if err != nil {
		return nil, err
	}
	links := entrypage.Links{Addr: entryLn.Addr().String()}

	notifier := o.Notifier
	if notifier == nil {
		w := o.Stderr
		if w == nil {
			w = io.Discard
		}
		notifier = askNotifier(&TerminalNotifier{W: w}, o.Askers, a.Log)
	}
	auditor := Audit{State: a.State}
	if a.PolicyParts == nil || a.PolicyParts.Gate == nil {
		_ = entryLn.Close()
		return nil, errors.New("agentapi: the composition root has no policy gate")
	}
	// The agent tools decide with a.Policy (what callers may replace in
	// tests), through the same grants, approvals and break-glass.
	gv := *a.PolicyParts.Gate
	gv.Engine = a.Policy
	g := &gv
	// Agents' writes ask their own store identity where per-agent identity
	// is configured (the same checker the gate asks for injection).
	var writes agenttools.WriteAccess
	if wc, ok := g.StoreAccess.(WriteChecker); ok && wc != nil {
		writes = Writes{Checker: wc}
	}
	svc, err := agenttools.New(agenttools.Deps{
		Writes:    writes,
		Policy:    Policy{Engine: a.Policy, Labels: a.SecretLabels},
		Approvals: Approvals{Gate: g, DefaultTTL: GrantDefaultTTL.Get(cfg), MaxTTL: GrantMaxTTL.Get(cfg)},
		Catalog:   Stores{Set: a.Stores, Placeholders: o.Placeholders},
		Store:     Stores{Set: a.Stores, Placeholders: o.Placeholders, Refreshers: a.Refreshers},
		Auditor:   auditor,
		Notifier:  notifier,
		Links:     links,
		Limits:    a.RateLimits,
		Logger:    a.Log,
	})
	if err != nil {
		_ = entryLn.Close()
		return nil, err
	}
	page := entrypage.New(svc, links.Addr, a.Log)

	path := Socket.Get(cfg)
	if path == "" {
		path = localapi.DefaultSocketPath()
	}
	mode, err := parseMode(SocketMode.Get(cfg))
	if err != nil {
		_ = entryLn.Close()
		return nil, err
	}
	gid, err := lookupGroup(SocketGroup.Get(cfg))
	if err != nil {
		_ = entryLn.Close()
		return nil, err
	}
	sockLn, err := localapi.Listen(path, localapi.ListenOptions{Mode: fs.FileMode(mode), Group: gid})
	if err != nil {
		_ = entryLn.Close()
		return nil, err
	}
	kr, err := KubeResolver(cfg)
	if err != nil {
		_ = entryLn.Close()
		_ = sockLn.Close()
		return nil, err
	}
	if kr != nil {
		kr.OnVerified = o.OnKubeToken
		kr.Log = obs.WithComponent(a.Log, "kubernetes-identity")
	}
	cr, err := CertResolver(cfg, o.CertTrust, obs.WithComponent(a.Log, "client-certificates"))
	if err != nil {
		_ = entryLn.Close()
		_ = sockLn.Close()
		return nil, err
	}
	resolver := &identity.Resolver{Peers: peers, Sessions: mgr, Kubernetes: kr, Certificates: cr}
	api := &localapi.Server{Resolver: *resolver, Sessions: mgr, Tools: svc,
		Auditor: auditor, Logger: a.Log, ServerVersion: version.Version, OwnPaths: ownPaths(a.Config),
		SessionAsks: sessionAsks(svc)}
	return &Runtime{Socket: path, EntryURL: links.Base(), Service: svc, Sessions: mgr, Resolver: resolver,
		api: api, page: page, sock: sockLn, entry: entryLn}, nil
}

// ownPaths lists the files and directories the current configuration makes
// this scrim read secrets or key material from, for `scrim run`'s session
// filesystem view. It follows reloads.
func ownPaths(m *config.Manager) func() []localapi.OwnPath {
	return func() []localapi.OwnPath {
		own := m.Current().OwnPaths()
		out := make([]localapi.OwnPath, 0, len(own))
		for _, p := range own {
			out = append(out, localapi.OwnPath{Path: p.Path, Origin: p.Origin, ReadOnly: p.ReadOnly})
		}
		return out
	}
}

// SetEndpoints serves fn on GET /v1/endpoints, so `scrim run` under another
// user can find the daemon's listeners. Call it before Serve.
func (r *Runtime) SetEndpoints(fn func() localapi.Endpoints) { r.api.Endpoints = fn }

// SetRedactor serves POST /v1/redact with fn, the data plane's redactor and
// guard, for agent hooks (hooks-only interception). Call it before Serve.
func (r *Runtime) SetRedactor(fn func(ctx context.Context, text []byte) (localapi.Redacted, error)) {
	r.api.Redactor = fn
}

// SetSessionValues serves PUT /v1/sessions/self/values with fn, which adds a
// session's project values to the redaction set, and calls ended for every
// session the API revokes or sweeps. Call it before Serve.
func (r *Runtime) SetSessionValues(fn func(ctx context.Context, sessionID string, values []localapi.NamedValue) ([]localapi.RegisteredValue, error), ended func(id string)) {
	r.api.SessionValues = fn
	r.api.SessionEnded = ended
}

// SetSessionApplied makes a mint wait for fn, which returns once the data
// plane serves the new session. Call it before Serve.
func (r *Runtime) SetSessionApplied(fn func(ctx context.Context, sessionID string) error) {
	r.api.SessionApplied = fn
}

// SetSessionConfigs gives `scrim run` sessions the configuration of the
// repository they start in. Call it before Serve.
func (r *Runtime) SetSessionConfigs(c localapi.SessionConfigs) { r.api.SessionConfigs = c }

// SetEgressName serves POST /v1/sessions/self/egress/name with fn. Call it
// before Start.
func (r *Runtime) SetEgressName(fn func(ctx context.Context, sessionID, name string) (localapi.EgressName, error)) {
	r.api.EgressName = fn
}

// SetApprovalNotifiers names the notifiers that show approvals outside any
// terminal, returned with every minted session. Call it before Serve.
func (r *Runtime) SetApprovalNotifiers(names []string) { r.api.ApprovalNotifiers = names }

// SetSessionApprovals serves GET /v1/sessions/self/approvals with fn. Call
// it before Serve.
func (r *Runtime) SetSessionApprovals(fn func(ctx context.Context, sessionID string) ([]localapi.PendingApproval, error)) {
	r.api.SessionApprovals = fn
}

// SetToolCalls serves POST /v1/tool-calls with fn, which redacts and decides
// an agent's tool call for its PreToolUse hook. Call it before Serve.
func (r *Runtime) SetToolCalls(fn localapi.ToolCallFunc) { r.api.ToolCalls = fn }

// SetExec serves POST /v1/exec with fn, the exec broker. Call it before
// Serve.
func (r *Runtime) SetExec(fn func(ctx context.Context, id identity.Identity, in agenttools.ExecInput) (agenttools.ExecOutput, error)) {
	r.api.Exec = fn
}

// SetDatabases serves the read-only database tool with d. Call it before
// Serve.
func (r *Runtime) SetDatabases(d localapi.Databases) { r.api.Databases = d }

// SetSSHAgent serves POST /v1/ssh/keys and /v1/ssh/sign with a, scrim's
// ssh-agent keyring. Call it before Serve.
func (r *Runtime) SetSSHAgent(a localapi.SSHAgent) { r.api.SSH = a }

// SSHAgent is the keyring SetSSHAgent installed, nil without one.
func (r *Runtime) SSHAgent() localapi.SSHAgent { return r.api.SSH }

// Handler serves the local API's routes, for another listener that
// identifies its callers itself and marks each request with
// localapi.WithCaller (the edge listener).
func (r *Runtime) Handler() http.Handler { return r.api.Handler() }

// lookupGroup resolves api.group to a group ID; empty is 0 (unchanged).
func lookupGroup(name string) (int, error) {
	if name == "" {
		return 0, nil
	}
	if id, err := strconv.Atoi(name); err == nil && id > 0 {
		return id, nil
	}
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, fmt.Errorf("api.group: %w", err)
	}
	id, err := strconv.Atoi(g.Gid)
	if err != nil {
		return 0, fmt.Errorf("api.group %q: group ID %q: %w", name, g.Gid, err)
	}
	return id, nil
}

// Serve runs both listeners until ctx ends or one fails.
func (r *Runtime) Serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 2)
	go func() { errc <- r.api.Serve(ctx, r.sock) }()
	go func() { errc <- r.page.Serve(ctx, r.entry) }()
	first := <-errc
	cancel()
	second := <-errc
	return errors.Join(first, second)
}

// LogAddresses logs where the runtime listens.
func (r *Runtime) LogAddresses(l *slog.Logger) {
	l.Info("agent API listening", "socket", r.Socket, "entry_page", r.EntryURL)
}

// Close releases both listeners without serving, for a caller that fails
// after New. Serve closes them itself when it returns.
func (r *Runtime) Close() {
	_ = r.sock.Close()
	_ = r.entry.Close()
}
