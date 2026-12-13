// SPDX-License-Identifier: AGPL-3.0-only

// Package localapi is the control plane's local API: versioned JSON over
// HTTP/1.1 on a Unix socket. The MCP server (`scrim mcp`), the agent-facing
// CLI and `scrim run` are its clients.
//
// Every request is attributed from the transport alone: the socket's peer
// credentials, plus a session token in the Authorization header when the
// caller has one. Nothing in a request body or header other than that token
// can change who the caller is.
//
// One route takes a value: PUT /v1/secrets/value, whose body is the raw
// bytes of a value read from standard input or extracted by secret_capture.
// No route returns a value. The session token minted by POST /v1/sessions is
// the only credential the API ever returns, once, to the process that will
// start the agent.
package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/sshagent"
)

// Version is the API version, the first path segment of every route.
const Version = "v1"

// HeaderAPIVersion carries Version on every response.
const HeaderAPIVersion = "Scrim-Api-Version"

// ToolAuth is the audit tool name of a refused credential.
const ToolAuth = "auth"

// Server serves the local API.
type Server struct {
	Resolver identity.Resolver
	Sessions *identity.Manager
	Tools    *agenttools.Service
	// Auditor records refused credentials and swept sessions.
	Auditor agenttools.Auditor
	Logger  *slog.Logger
	// ServerVersion is the scrim version reported by /v1/version.
	ServerVersion string
	// SweepEvery is how often sessions whose `scrim run` died are revoked.
	// Zero takes 15 seconds; negative disables the sweep.
	SweepEvery time.Duration
	Now        func() time.Time
	// Endpoints, when set, serves GET /v1/endpoints: where a daemon this
	// caller did not start offers its listeners, for `scrim run` under
	// another user than the daemon's (a system service).
	Endpoints func() Endpoints
	// Redactor, when set, serves POST /v1/redact: the data plane's redactor
	// and guard over text an agent hook hands in (a tool result, a prompt).
	// It owns text and wipes it.
	Redactor func(ctx context.Context, text []byte) (Redacted, error)
	// SessionValues, when set, serves PUT /v1/sessions/self/values: the
	// values `scrim run` found in the session's project files, added to the
	// redaction set for that session only and applied before the call
	// returns. It owns the values and wipes them. A later call replaces the
	// session's set; the set goes when the session ends. It returns, for
	// each value in order, its placeholders and the hosts it is injected
	// toward.
	SessionValues func(ctx context.Context, sessionID string, values []NamedValue) ([]RegisteredValue, error)
	// SessionApprovals, when set, serves GET /v1/sessions/self/approvals:
	// the pending approvals of a session, for its scrim run to print.
	SessionApprovals func(ctx context.Context, sessionID string) ([]PendingApproval, error)
	// SessionAsks, when set, serves GET /v1/sessions/self/asks: the open
	// secret_ask_human requests of a session with their entry links, for
	// its scrim run to print after the agent exits.
	SessionAsks func(ctx context.Context, sessionID string) ([]PendingAsk, error)
	// ApprovalNotifiers, when set, names the notifiers that deliver
	// approvals outside any terminal (desktop, ntfy, webhook, plugins),
	// returned with a minted session so its scrim run knows whether
	// anything shows the user an approval while the agent owns the terminal.
	ApprovalNotifiers []string
	// EgressName, when set, serves POST /v1/sessions/self/egress/name:
	// whether a name the session's DNS resolves carries a value the session
	// watches on egress.
	EgressName func(ctx context.Context, sessionID, name string) (EgressName, error)
	// SessionEnded, when set, is called with the ID of every session this
	// API revokes or sweeps.
	SessionEnded func(id string)
	// SessionApplied, when set, is called after a session is minted and
	// before the mint is answered, unless binding its configuration already
	// waited for the data plane: it returns once the data plane serves the
	// session, so the first connection of its agent proves it (a `scrim
	// run` session's redirected connections are refused until then). An
	// error revokes the session and fails the mint.
	SessionApplied func(ctx context.Context, sessionID string) error
	// ToolCalls, when set, serves POST /v1/tool-calls: an agent's tool
	// call from its PreToolUse hook, redacted and decided by policy, which
	// may hold it for an approval. It never decides an approval: those are
	// settled through the admin API and decision links only.
	ToolCalls ToolCallFunc
	// Exec, when set, serves POST /v1/exec: the exec broker
	// (internal/execbroker), which runs an allow-listed command with
	// the secrets its placeholders name and returns redacted output.
	Exec func(ctx context.Context, id identity.Identity, req agenttools.ExecInput) (agenttools.ExecOutput, error)
	// Databases, when set, serves GET /v1/databases and POST
	// /v1/databases/query, the read-only database tool.
	Databases Databases
	// SSH, when set, serves POST /v1/ssh/keys and POST /v1/ssh/sign, the
	// control plane's side of scrim's ssh-agent, and POST /v1/ssh/user/keys
	// and POST /v1/ssh/user/check, its decisions about the user's own keys
	// that a `scrim run` launcher signs with. None returns key material:
	// public keys, signatures and decisions only.
	SSH SSHAgent
	// OwnPaths, when set, lists the files and directories this scrim reads
	// secrets or key material from (config.OwnPaths), for GET
	// /v1/own-paths: `scrim run` hides them from its sessions. Paths only,
	// never content. Unset, the route answers with an empty list.
	OwnPaths func() []OwnPath
	// SessionConfigs, when set, gives `scrim run` sessions the
	// configuration of the repository they start in (MintInput.Config),
	// and answers GET /v1/own-paths?config=<file> with that
	// configuration's own files too. Unset, a mint naming config files is
	// refused.
	SessionConfigs SessionConfigs
	// MCP, when set, serves PUT /v1/sessions/self/mcp and POST
	// /v1/mcp/servers/{name}/connect: brokered MCP servers
	// (internal/mcpbroker), started outside the session and relayed to its
	// `scrim mcp bridge`.
	MCP MCPBroker
}

// OwnPath is a file or directory the daemon reads secrets or key material
// from. Origin names the setting, field or role that points at it.
type OwnPath struct {
	Path   string `json:"path"`
	Origin string `json:"origin"`
	// ReadOnly: sessions may read the file but not change it
	// (config.OwnPath.ReadOnly).
	ReadOnly bool `json:"read_only,omitempty"`
}

// OwnPathsOutput is the answer of GET /v1/own-paths.
type OwnPathsOutput struct {
	Paths []OwnPath `json:"paths"`
}

// SessionConfig names the project config files of a `scrim run` session,
// in layering order, as the client resolved them (.scrim.yaml and
// .scrim.local.yaml of its repository, or SCRIM_CONFIG). The daemon reads
// the files itself, over its own user/global configuration.
type SessionConfig struct {
	Files []string `json:"files"`
	// Root is the directory the files are in: the repository root, or the
	// directory holding them outside a repository (config.Session.Root).
	// Every file must resolve inside it, and it must belong to the user.
	Root string `json:"root"`
}

// MintedConfig says which configuration a minted session got.
type MintedConfig struct {
	// Profile identifies the session's configuration profile; empty when
	// the session uses the daemon's own (user/global) configuration.
	Profile string `json:"profile,omitempty"`
	// Warnings name settings of the session's files that the daemon
	// cannot apply per session. They never hold a value.
	Warnings []string `json:"warnings,omitempty"`
}

// PreparedConfig is a session configuration ready to be bound to the
// session about to be minted.
type PreparedConfig struct {
	MintedConfig
	// Bind attaches the configuration to the minted session and returns
	// once it is in force. Cancel releases it when the mint fails.
	Bind   func(ctx context.Context, sessionID string) error
	Cancel func()
}

// SessionConfigs builds per-session configuration profiles.
type SessionConfigs interface {
	// Prepare builds, or reuses, the profile of files. An error refuses
	// the mint; its message names files and settings, never values. The
	// files have passed [CheckConfigFiles] and the caller may mint.
	Prepare(ctx context.Context, files []string) (PreparedConfig, error)
	// OwnPaths lists the own files of the profile of files, checked the
	// same way.
	OwnPaths(ctx context.Context, files []string) ([]OwnPath, error)
	// KnownOwnPaths lists the own files of every profile the daemon knows,
	// which every session hides, whichever repository it starts in.
	KnownOwnPaths() []OwnPath
}

// SSHAgent lists ssh-agent keys and signs for a caller (sshkeys.Keyring).
type SSHAgent interface {
	Keys(ctx context.Context, id identity.Identity, bindings []sshagent.Binding) ([]sshagent.Key, error)
	Sign(ctx context.Context, id identity.Identity, req sshagent.SignRequest) (sshagent.Signature, error)
}

// SSHUserAgent decides about the user's own keys, which a `scrim run`
// launcher holds and signs with itself (sshkeys.Keyring). The SSH field
// serves POST /v1/ssh/user/* when it implements this too.
type SSHUserAgent interface {
	UserKeys(ctx context.Context, id identity.Identity, bindings []sshagent.Binding, keys []sshagent.Key) ([]sshagent.Key, error)
	CheckUser(ctx context.Context, id identity.Identity, name string, req sshagent.SignRequest) error
}

// SSHUserKeysInput is the body of POST /v1/ssh/user/keys: the user keys a
// `scrim run` launcher holds (public keys, each named in Comment) and the
// connection's session bindings.
type SSHUserKeysInput struct {
	Bindings []sshagent.Binding `json:"bindings,omitempty"`
	Keys     []sshagent.Key     `json:"keys"`
}

// SSHUserCheckInput is the body of POST /v1/ssh/user/check: one signature
// a launcher would make with the user key Name. The answer is a decision,
// never a signature.
type SSHUserCheckInput struct {
	Name    string               `json:"name"`
	Request sshagent.SignRequest `json:"request"`
}

// SSHUserCheckOutput is the answer of POST /v1/ssh/user/check when the
// signature is allowed; a denial is an error.
type SSHUserCheckOutput struct {
	Allowed bool `json:"allowed"`
}

// SSHKeysInput is the body of POST /v1/ssh/keys: the connection's session
// bindings, so the host it talks to is known.
type SSHKeysInput struct {
	Bindings []sshagent.Binding `json:"bindings,omitempty"`
}

// SSHKeysOutput is the answer of POST /v1/ssh/keys.
type SSHKeysOutput struct {
	Keys []sshagent.Key `json:"keys"`
}

// NamedValue is one value registered for redaction. Name says where it was
// found (`<file>#<key>`); it is not secret. Hosts are the hosts scrim run
// inferred from the project for it (a URL in the same file, a known
// provider), used when the catalog binds it to none; Via says how.
type NamedValue struct {
	Name  string
	Value secret.Value
	Hosts []string
	Via   string
}

// RegisteredValue is what the daemon did with one registered value. It holds
// no value: placeholders are public.
type RegisteredValue struct {
	Name string `json:"name"`
	// Placeholder is the generated bracket placeholder.
	Placeholder string `json:"placeholder"`
	// Shaped is the format-preserving placeholder, empty when the value
	// has no shape or its binding does not ask for one.
	Shaped string `json:"shaped,omitempty"`
	// Declared is the catalog's declared placeholder for the value, if its
	// binding has one.
	Declared string `json:"declared,omitempty"`
	// Hosts are the hosts the value is injected toward; empty means it is
	// injected nowhere.
	Hosts []string `json:"hosts,omitempty"`
	// Via says where the binding came from.
	Via string `json:"via,omitempty"`
	// Unprotected is set when the data plane holds the value but does not
	// redact it: an older data plane refuses values shorter than 4 bytes.
	Unprotected bool `json:"unprotected,omitempty"`
}

// Redacted is what the redactor returns: text with every known value
// replaced by its placeholder, and the store references found (for the
// audit log only).
type Redacted struct {
	Text         []byte
	Replacements int
	Refs         []string
}

// RedactOutput is the answer of POST /v1/redact. It holds no secret value:
// the text passed the guard.
type RedactOutput struct {
	Text         string `json:"text"`
	Replacements int    `json:"replacements"`
}

// MaxRedactSize bounds the text POST /v1/redact accepts, below the data
// plane's gRPC message limit. Larger text is refused, never passed through.
const MaxRedactSize = 3 << 20

// ToolRedact is the audit tool name of a redaction that replaced values or
// failed.
const ToolRedact = "redact"

type ctxKey int

const (
	peerKey ctxKey = iota
	peerErrKey
	callerKey
)

func (s *Server) logger() *slog.Logger {
	if s.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.Logger
}

func (s *Server) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

// ConnContext records the connection's peer credentials. It is the
// http.Server hook that attributes every request on the connection.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	p, err := identity.PeerOf(c)
	if err != nil {
		return context.WithValue(ctx, peerErrKey, err)
	}
	return context.WithValue(ctx, peerKey, p)
}

// WithCaller marks a request whose caller another transport has already
// identified: the edge listener, which verified the Kubernetes service account
// token an agent pod's forwarder presented (internal/edge). The request is
// served as id; its Authorization header and peer credentials are not
// consulted.
func WithCaller(ctx context.Context, id identity.Identity) context.Context {
	return context.WithValue(ctx, callerKey, id)
}

// PeerFrom returns the peer credentials ConnContext recorded.
func PeerFrom(ctx context.Context) (identity.Peer, bool) {
	p, ok := ctx.Value(peerKey).(identity.Peer)
	return p, ok
}

// Serve serves the API on ln until ctx ends, and sweeps dead sessions.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ConnContext:       ConnContext,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		// Asks wait up to MaxAskWait for a human.
		WriteTimeout: agenttools.MaxAskWait + time.Minute,
		IdleTimeout:  2 * time.Minute,
		ErrorLog:     slog.NewLogLogger(s.logger().Handler(), slog.LevelWarn),
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if s.Sessions != nil && s.SweepEvery >= 0 {
		go s.sweep(ctx)
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shut, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		_ = srv.Shutdown(shut)
		if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

func (s *Server) sweep(ctx context.Context) {
	every := s.SweepEvery
	if every == 0 {
		every = 15 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.SweepOnce(ctx)
		}
	}
}

// SweepOnce revokes sessions whose root process exited, and audits each.
func (s *Server) SweepOnce(ctx context.Context) {
	gone, err := s.Sessions.Sweep(ctx)
	if err != nil {
		s.logger().Warn("sweeping sessions failed", "error", err)
	}
	for _, sess := range gone {
		s.audit(ctx, agenttools.AuditEntry{Agent: sess.Agent, Principal: sess.Agent + "/" + sess.ID,
			Source: string(identity.SourceSession), SessionID: sess.ID, UID: sess.UID, Tool: "session_revoke",
			Outcome: agenttools.OutcomeOK, Detail: identity.RevokeRootExited})
		if s.SessionEnded != nil {
			s.SessionEnded(sess.ID)
		}
	}
}

func (s *Server) audit(ctx context.Context, e agenttools.AuditEntry) {
	if s.Auditor == nil {
		return
	}
	e.Time = s.now().UTC()
	if err := s.Auditor.Record(ctx, e); err != nil {
		s.logger().Error("audit write failed", "tool", e.Tool, "error", err)
	}
}

// Handler returns the API's routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	open := func(pattern string, h func(http.ResponseWriter, *http.Request)) { mux.HandleFunc(pattern, h) }
	authed := func(pattern string, h func(http.ResponseWriter, *http.Request, identity.Identity)) {
		mux.HandleFunc(pattern, s.authenticate(h))
	}
	v := "/" + Version
	open("GET "+v+"/version", s.version)
	open("GET "+v+"/endpoints", s.endpoints)
	mux.HandleFunc("GET "+v+"/whoami", s.whoami)
	authed("POST "+v+"/sessions", s.mint)
	authed("GET "+v+"/own-paths", s.ownPaths)
	authed("DELETE "+v+"/sessions/self", s.revokeSelf)
	open("POST "+v+"/sessions/self/renew", s.renewSelf)
	authed("DELETE "+v+"/sessions/{id}", s.revoke)
	authed("PUT "+v+"/sessions/self/values", s.sessionValues)
	authed("GET "+v+"/sessions/self/approvals", s.sessionApprovals)
	authed("GET "+v+"/sessions/self/asks", s.sessionAsks)
	authed("POST "+v+"/sessions/self/egress/name", s.egressName)
	authed("GET "+v+"/secrets", s.list)
	authed("POST "+v+"/secrets/request", s.request)
	authed("POST "+v+"/secrets/generate", s.generate)
	authed("POST "+v+"/secrets/check", s.check)
	authed("PUT "+v+"/secrets/value", s.put)
	authed("POST "+v+"/asks", s.ask)
	authed("GET "+v+"/status/{id}", s.status)
	authed("GET "+v+"/grants", s.grants)
	authed("POST "+v+"/redact", s.redact)
	authed("POST "+v+"/exec", s.exec)
	mux.HandleFunc("POST "+v+"/tool-calls", s.toolCall)
	authed("GET "+v+"/databases", s.databaseList)
	authed("POST "+v+"/databases/query", s.databaseQuery)
	authed("POST "+v+"/ssh/keys", s.sshKeys)
	authed("POST "+v+"/ssh/sign", s.sshSign)
	authed("PUT "+v+"/sessions/self/mcp", s.mcpSession)
	authed("POST "+v+"/mcp/servers/{name}/connect", s.mcpConnect)
	authed("POST "+v+"/ssh/user/keys", s.sshUserKeys)
	authed("POST "+v+"/ssh/user/check", s.sshUserCheck)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, agenttools.Errorf(agenttools.CodeNotFound, "no such route in API %s", Version))
	})
	return withVersion(mux)
}

func withVersion(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(HeaderAPIVersion, Version)
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

// resolve establishes the caller's identity from the transport.
func (s *Server) resolve(r *http.Request) (identity.Identity, error) {
	if id, ok := r.Context().Value(callerKey).(identity.Identity); ok {
		return id, nil
	}
	peer, ok := PeerFrom(r.Context())
	if !ok {
		return identity.Unknown(identity.Peer{}), nil
	}
	tok, err := bearer(r)
	if err != nil {
		return identity.Identity{}, err
	}
	id, err := s.Resolver.Resolve(r.Context(), peer, tok)
	secret.WipeBytes(tok)
	if re, refused := identity.IsRefused(err); refused {
		s.audit(r.Context(), agenttools.AuditEntry{Source: string(identity.SourceSession), SessionID: re.SessionID,
			UID: peer.UID, PID: peer.PID, Tool: ToolAuth, Outcome: agenttools.OutcomeRefused, Detail: string(re.Reason)})
		return identity.Identity{}, agenttools.Errorf(agenttools.CodeUnauthenticated, "the session token was refused")
	}
	if err != nil {
		s.logger().Error("resolving the caller failed", "error", err)
		return identity.Identity{}, agenttools.Errorf(agenttools.CodeUnavailable, "the caller's identity could not be checked")
	}
	return id, nil
}

// bearer returns the session token from the Authorization header, nil when
// there is none.
func bearer(r *http.Request) ([]byte, error) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return nil, nil
	}
	const p = "Bearer "
	if len(h) <= len(p) || !strings.EqualFold(h[:len(p)], p) {
		return nil, agenttools.Errorf(agenttools.CodeUnauthenticated, "the Authorization header must be a Bearer session token")
	}
	return []byte(strings.TrimSpace(h[len(p):])), nil
}

func (s *Server) authenticate(h func(http.ResponseWriter, *http.Request, identity.Identity)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := s.resolve(r)
		if err != nil {
			writeError(w, err)
			return
		}
		if !id.Known() {
			s.audit(r.Context(), agenttools.AuditEntry{Source: string(identity.SourceUnknown), UID: id.Peer.UID,
				PID: id.Peer.PID, Tool: ToolAuth, Outcome: agenttools.OutcomeRefused, Detail: "unknown caller"})
			writeError(w, agenttools.Errorf(agenttools.CodeUnauthenticated, "this local user is not mapped to an agent"))
			return
		}
		if id.Source == identity.SourceKubernetes && r.Context().Value(callerKey) == nil && identity.KubernetesTokenFrom(r.Context()) == nil {
			// Kept for the request, so a store write can log in as the
			// pod's service account (Kubernetes passthrough).
			if tok, _ := bearer(r); len(tok) > 0 {
				defer secret.WipeBytes(tok)
				r = r.WithContext(identity.WithKubernetesToken(r.Context(), tok))
			}
		}
		h(w, r, id)
	}
}

// VersionInfo is the answer of GET /v1/version.
type VersionInfo struct {
	API    string `json:"api"`
	Server string `json:"server,omitempty"`
}

func (s *Server) version(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, VersionInfo{API: Version, Server: s.ServerVersion})
}

// Endpoints is the answer of GET /v1/endpoints. None of it is secret: the
// listener addresses, the loopback upstreams to bypass and the public CA
// certificates clients must trust.
type Endpoints struct {
	Ready    bool              `json:"ready"`
	Problems map[string]string `json:"problems,omitempty"`
	// BaseURL is the LLM proxy's base URL, for example http://127.0.0.1:9790.
	BaseURL string `json:"base_url,omitempty"`
	// ForwardProxy is the forward proxy listener (host:port), or empty.
	ForwardProxy string   `json:"forward_proxy,omitempty"`
	Bypass       []string `json:"bypass,omitempty"`
	CAPEM        string   `json:"ca_pem,omitempty"`
	// UpstreamProxy is the upstream proxy scrim's own connections go
	// through (URL without credentials) or "direct"; empty from an older
	// daemon.
	UpstreamProxy string `json:"upstream_proxy,omitempty"`
	// Credentials are the kinds of provider credential the daemon holds for
	// agents (proxy.credentials.<kind>): scrim run gives the agent a
	// placeholder for each.
	Credentials []string `json:"credentials,omitempty"`
}

func (s *Server) endpoints(w http.ResponseWriter, _ *http.Request) {
	if s.Endpoints == nil {
		writeError(w, agenttools.Errorf(agenttools.CodeNotFound, "this API serves no daemon endpoints"))
		return
	}
	writeJSON(w, http.StatusOK, s.Endpoints())
}

func (s *Server) whoami(w http.ResponseWriter, r *http.Request) {
	id, err := s.resolve(r)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, id)
}

// MintInput is the body of POST /v1/sessions.
type MintInput struct {
	Name       string           `json:"name,omitempty"`
	TTLSeconds int              `json:"ttl_seconds,omitempty"`
	Scopes     []identity.Scope `json:"scopes,omitempty"`
	// Chain picks the chained upstream of the session's provider requests:
	// empty for the configured one, "none" for none, else a URL the daemon
	// allows (proxy.chain.url or proxy.chain.allowed). Fixed at mint.
	Chain string `json:"chain,omitempty"`
	// NetworkClosed says the session runs in a network of its own that
	// cannot reach the session bus (run.network scrim or proxy-only).
	NetworkClosed bool `json:"network_closed,omitempty"`
	// Config names the session's project config files; the session gets
	// them layered over the daemon's user/global configuration. Nil or
	// no files: the daemon's configuration alone.
	Config *SessionConfig `json:"config,omitempty"`
}

// SessionInfo describes a session without its token.
type SessionInfo struct {
	ID        string           `json:"id"`
	Agent     string           `json:"agent"`
	Name      string           `json:"name,omitempty"`
	Scopes    []identity.Scope `json:"scopes"`
	CreatedAt time.Time        `json:"created_at"`
	ExpiresAt time.Time        `json:"expires_at"`
	RootPID   int32            `json:"root_pid"`
	Chain     string           `json:"chain,omitempty"`
}

func sessionInfo(s identity.Session) SessionInfo {
	return SessionInfo{ID: s.ID, Agent: s.Agent, Name: s.Name, Scopes: s.Scopes, CreatedAt: s.CreatedAt,
		ExpiresAt: s.ExpiresAt, RootPID: s.Root.PID, Chain: s.Chain}
}

func (s *Server) mint(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	if s.Sessions == nil {
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "sessions are not enabled"))
		return
	}
	var in MintInput
	if !decode(w, r, &in) {
		return
	}
	if in.TTLSeconds < 0 {
		writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "ttl_seconds must not be negative"))
		return
	}
	var prepared PreparedConfig
	if in.Config != nil && len(in.Config.Files) > 0 {
		if s.SessionConfigs == nil {
			writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "this scrim serves no per-session configuration"))
			return
		}
		// The daemon reads, builds and remembers the files before the
		// mint itself decides, so who may name them is decided first:
		// only the unsandboxed `scrim run` that mints (a mapped local user
		// with sessions:mint, outside every session). A process of a
		// session must not get the daemon to read files of its choosing
		// or to keep a configuration it wrote.
		if id.Source != identity.SourcePeer || !id.Has(identity.ScopeSessionsMint) {
			writeError(w, agenttools.Errorf(agenttools.CodeForbidden, "only a mapped local user with %s can name a session's config files", identity.ScopeSessionsMint))
			return
		}
		if !s.outsideSessions(r, id, "session_mint", "") {
			writeError(w, agenttools.Errorf(agenttools.CodeForbidden, "a process of a scrim run session cannot mint a session with config files"))
			return
		}
		files, err := CheckConfigFiles(in.Config.Files, in.Config.Root)
		if err != nil {
			writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "session configuration: %s", err.Error()))
			return
		}
		p, err := s.SessionConfigs.Prepare(r.Context(), files)
		if err != nil {
			writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "session configuration: %s", err.Error()))
			return
		}
		prepared = p
	}
	m, err := s.Sessions.Mint(r.Context(), id, identity.MintRequest{Name: in.Name,
		TTL: time.Duration(in.TTLSeconds) * time.Second, Scopes: in.Scopes, Chain: in.Chain, NetworkClosed: in.NetworkClosed})
	entry := agenttools.AuditEntry{Agent: id.Agent, Principal: id.Principal(), Source: string(id.Source),
		UID: id.Peer.UID, PID: id.Peer.PID, Tool: "session_mint", Outcome: agenttools.OutcomeOK}
	if err != nil {
		if prepared.Cancel != nil {
			prepared.Cancel()
		}
		entry.Outcome = agenttools.OutcomeDenied
		if in, ok := errors.AsType[*identity.MintInSessionError](err); ok {
			entry.SessionID, entry.Detail = in.SessionID, DetailInSession
		} else if errors.Is(err, identity.ErrSessionUnchecked) {
			entry.Detail = DetailUnchecked
		}
		s.audit(r.Context(), entry)
		if errors.Is(err, identity.ErrMintRefused) {
			writeError(w, agenttools.Errorf(agenttools.CodeForbidden, "%s", strings.TrimPrefix(err.Error(), "identity: ")))
			return
		}
		s.logger().Error("minting a session failed", "error", err)
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "the session could not be stored"))
		return
	}
	defer m.Token.Wipe()
	fail := func(msg string, err error) {
		s.logger().Error(msg, "session", m.Session.ID, "error", err)
		if rerr := s.Sessions.Revoke(r.Context(), m.Session.ID, identity.RevokeEnded); rerr == nil && s.SessionEnded != nil {
			s.SessionEnded(m.Session.ID)
		}
	}
	switch {
	case prepared.Bind != nil:
		if err := prepared.Bind(r.Context(), m.Session.ID); err != nil {
			fail("applying a session's configuration failed", err)
			writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "the session's configuration could not be applied: %s", err.Error()))
			return
		}
	case s.SessionApplied != nil:
		if err := s.SessionApplied(r.Context(), m.Session.ID); err != nil {
			fail("the data plane did not take a new session", err)
			writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "the data plane did not take the session: %s", err.Error()))
			return
		}
	}
	entry.SessionID = m.Session.ID
	s.audit(r.Context(), entry)
	info, err := json.Marshal(sessionInfo(m.Session))
	if err != nil {
		writeError(w, agenttools.Errorf(agenttools.CodeInternal, "encoding the session failed"))
		return
	}
	notifiers := s.ApprovalNotifiers
	if notifiers == nil {
		notifiers = []string{}
	}
	channels, err := json.Marshal(notifiers)
	if err != nil {
		writeError(w, agenttools.Errorf(agenttools.CodeInternal, "encoding the session failed"))
		return
	}
	cfgInfo, err := json.Marshal(prepared.MintedConfig)
	if err != nil {
		writeError(w, agenttools.Errorf(agenttools.CodeInternal, "encoding the session failed"))
		return
	}
	// The token is written by hand: secret.Value refuses to marshal its bytes.
	// Its alphabet needs no JSON escaping.
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = m.Token.Expose(func(tok []byte) error {
		// Only the token is secret: it goes out in its own buffer, which is
		// wiped. The session and notifier documents follow as written.
		// 128 bytes hold the token (about 70) and its framing, so append
		// never copies the token into a buffer that is not wiped.
		if len(tok) > 96 {
			return errors.New("session token too long")
		}
		head := make([]byte, 0, 128)
		head = append(head, `{"token":"`...)
		head = append(head, tok...)
		head = append(head, `","session":`...)
		_, err := w.Write(head)
		secret.WipeBytes(head)
		if err != nil {
			return err
		}
		for _, part := range [][]byte{info, []byte(`,"approval_notifiers":`), channels, []byte(`,"config":`), cfgInfo, []byte("}\n")} {
			if _, err := w.Write(part); err != nil {
				return err
			}
		}
		return nil
	})
}

// Audit details of a request refused because it came from a scrim run
// session's process tree, or because that could not be checked.
const (
	DetailInSession = "caller belongs to a scrim run session"
	DetailUnchecked = "caller's process tree unreadable while sessions are active"
)

// outsideSessions reports whether a peer caller (no token) is outside every
// active scrim run session's process tree. The operator-only routes call it:
// a process of a session that leaves its token out is still that session,
// not the local user. A tree that cannot be checked counts as inside. A
// refusal is audited under tool. A caller inside session except is let
// through: ending one's own session needs no operator.
func (s *Server) outsideSessions(r *http.Request, id identity.Identity, tool, except string) bool {
	if s.Sessions == nil {
		return true
	}
	in, ok, err := s.Sessions.SessionOf(r.Context(), id.Peer.PID)
	if err == nil && (!ok || except != "" && in.ID == except) {
		return true
	}
	entry := agenttools.AuditEntry{Agent: id.Agent, Principal: id.Principal(), Source: string(id.Source),
		UID: id.Peer.UID, PID: id.Peer.PID, Tool: tool, Outcome: agenttools.OutcomeRefused, Detail: DetailInSession}
	if err != nil {
		entry.Detail = DetailUnchecked
		s.logger().Warn("refused an operator request: the caller's process tree could not be checked", "tool", tool,
			"uid", id.Peer.UID, "pid", id.Peer.PID, "error", err)
	} else {
		entry.SessionID = in.ID
	}
	s.audit(r.Context(), entry)
	return false
}

// ownPaths answers only a caller that may mint sessions: the `scrim run`
// that is about to start an agent. Sessions and agents never hold that
// scope, so an agent cannot ask the daemon where its secrets live.
func (s *Server) ownPaths(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	if id.Source != identity.SourcePeer || !id.Has(identity.ScopeSessionsMint) {
		writeError(w, agenttools.Errorf(agenttools.CodeForbidden, "only a mapped local user with %s can list scrim's own files", identity.ScopeSessionsMint))
		return
	}
	if !s.outsideSessions(r, id, "own_paths", "") {
		writeError(w, agenttools.Errorf(agenttools.CodeForbidden, "a process of a scrim run session cannot list scrim's own files"))
		return
	}
	out := OwnPathsOutput{Paths: []OwnPath{}}
	if s.OwnPaths != nil {
		out.Paths = append(out.Paths, s.OwnPaths()...)
	}
	if s.SessionConfigs != nil {
		out.Paths = MergeOwnPaths(out.Paths, s.SessionConfigs.KnownOwnPaths())
	}
	if files := r.URL.Query()["config"]; len(files) > 0 {
		if s.SessionConfigs == nil {
			writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "this scrim serves no per-session configuration"))
			return
		}
		checked, err := CheckConfigFiles(files, r.URL.Query().Get("root"))
		if err != nil {
			writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "session configuration: %s", err.Error()))
			return
		}
		more, err := s.SessionConfigs.OwnPaths(r.Context(), checked)
		if err != nil {
			writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "session configuration: %s", err.Error()))
			return
		}
		out.Paths = MergeOwnPaths(out.Paths, more)
	}
	writeJSON(w, http.StatusOK, out)
}

// MergeOwnPaths returns a with the paths of b it lacks, sorted by path. A
// path listed both read-only and hidden stays hidden.
func MergeOwnPaths(a, b []OwnPath) []OwnPath {
	idx := make(map[string]int, len(a)+len(b))
	out := make([]OwnPath, 0, len(a)+len(b))
	for _, list := range [][]OwnPath{a, b} {
		for _, p := range list {
			if i, ok := idx[p.Path]; ok {
				out[i].ReadOnly = out[i].ReadOnly && p.ReadOnly
				continue
			}
			idx[p.Path] = len(out)
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(x, y OwnPath) int { return strings.Compare(x.Path, y.Path) })
	return out
}

func (s *Server) revokeSelf(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	if id.Source != identity.SourceSession {
		writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "the caller has no session to end"))
		return
	}
	s.revokeID(w, r, id, id.SessionID, identity.RevokeEnded)
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	sid := r.PathValue("id")
	if s.Sessions == nil {
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "sessions are not enabled"))
		return
	}
	// A session can end itself; ending another needs a mapped local user of
	// the same uid with the mint scope. Anything else is not found, so session
	// IDs cannot be probed.
	sess, err := s.Sessions.Get(r.Context(), sid)
	allowed := err == nil && (id.SessionID == sid ||
		id.Source == identity.SourcePeer && id.Has(identity.ScopeSessionsMint) && id.Peer.UID == sess.UID &&
			s.outsideSessions(r, id, "session_revoke", sid))
	if !allowed {
		writeError(w, agenttools.Errorf(agenttools.CodeNotFound, "no session %s", sid))
		return
	}
	s.revokeID(w, r, id, sid, identity.RevokeOperator)
}

func (s *Server) revokeID(w http.ResponseWriter, r *http.Request, id identity.Identity, sid, reason string) {
	if err := s.Sessions.Revoke(r.Context(), sid, reason); err != nil {
		s.logger().Error("revoking a session failed", "session", sid, "error", err)
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "the session could not be revoked"))
		return
	}
	if s.SessionEnded != nil {
		s.SessionEnded(sid)
	}
	s.audit(r.Context(), agenttools.AuditEntry{Agent: id.Agent, Principal: id.Principal(), Source: string(id.Source),
		SessionID: sid, UID: id.Peer.UID, PID: id.Peer.PID, Tool: "session_revoke", Outcome: agenttools.OutcomeOK, Detail: reason})
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "id": sid})
}

func (s *Server) list(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	q := r.URL.Query()
	out, err := s.Tools.List(r.Context(), id, agenttools.ListInput{Store: q.Get("store"), Prefix: q.Get("prefix"), Binding: q.Get("binding")})
	reply(w, out, err)
}

func (s *Server) request(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	var in agenttools.RequestInput
	if decode(w, r, &in) {
		out, err := s.Tools.Request(r.Context(), id, in)
		reply(w, out, err)
	}
}

func (s *Server) generate(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	var in agenttools.GenInput
	if decode(w, r, &in) {
		out, err := s.Tools.Generate(r.Context(), id, in)
		reply(w, out, err)
	}
}

func (s *Server) check(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	var in agenttools.CheckInput
	if decode(w, r, &in) {
		out, err := s.Tools.Check(r.Context(), id, in)
		reply(w, out, err)
	}
}

// put stores the raw request body as a value. The reference and options
// travel in the query so the body is the value and nothing else.
func (s *Server) put(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	q := r.URL.Query()
	in := agenttools.PutInput{Ref: q.Get("ref"), Store: q.Get("store"), Origin: q.Get("origin")}
	if o := q.Get("overwrite"); o != "" {
		b, err := strconv.ParseBool(o)
		if err != nil {
			writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "overwrite must be true or false"))
			return
		}
		in.Overwrite = b
	}
	if ct := r.Header.Get("Content-Type"); ct != "" && ct != "application/octet-stream" {
		writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "the value must be sent as application/octet-stream"))
		return
	}
	body := http.MaxBytesReader(w, r.Body, agenttools.MaxValueSize+1)
	v, err := agenttools.ReadValue(body, true)
	if err != nil {
		writeError(w, err)
		return
	}
	out, err := s.Tools.Put(r.Context(), id, in, v)
	reply(w, out, err)
}

func (s *Server) ask(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	var in agenttools.AskInput
	if decode(w, r, &in) {
		out, err := s.Tools.Ask(r.Context(), id, in)
		reply(w, out, err)
	}
}

func (s *Server) status(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	out, err := s.Tools.Status(r.Context(), id, agenttools.StatusInput{ID: r.PathValue("id")})
	reply(w, out, err)
}

func (s *Server) grants(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	out, err := s.Tools.Grants(r.Context(), id)
	reply(w, out, err)
}

// redact runs the request body, raw bytes, through the data plane's redactor
// and guard. Only the redacted text goes back. A call that replaced values or
// failed is audited with the references involved, never the text.
func (s *Server) redact(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	if s.Redactor == nil {
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "redaction is not available from this scrim process"))
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" && ct != "application/octet-stream" {
		writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "the text must be sent as application/octet-stream"))
		return
	}
	text, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRedactSize+1))
	if err != nil || len(text) > MaxRedactSize {
		secret.WipeBytes(text)
		writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "the text is larger than %d bytes; it is not redacted", MaxRedactSize))
		return
	}
	entry := agenttools.AuditEntry{Agent: id.Agent, Principal: id.Principal(), Source: string(id.Source), SessionID: id.SessionID,
		UID: id.Peer.UID, PID: id.Peer.PID, Tool: ToolRedact}
	out, err := s.Redactor(r.Context(), text)
	if err != nil {
		s.logger().Warn("redaction for an agent hook failed", "agent", id.Agent, "error", err)
		entry.Outcome, entry.Detail = agenttools.OutcomeError, "redaction failed; the text was withheld"
		s.audit(r.Context(), entry)
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "scrim could not redact the text; it is withheld"))
		return
	}
	if out.Replacements > 0 {
		entry.Outcome = agenttools.OutcomeOK
		entry.Ref = strings.Join(out.Refs, ",")
		entry.Detail = strconv.Itoa(out.Replacements) + " values replaced"
		s.audit(r.Context(), entry)
	}
	writeJSON(w, http.StatusOK, RedactOutput{Text: string(out.Text), Replacements: out.Replacements})
}

// exec runs a command through the exec broker. Errors are the broker's own,
// safe to show; the result holds redacted output only.
func (s *Server) exec(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	if s.Exec == nil {
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "the exec broker is not available from this scrim process"))
		return
	}
	var in agenttools.ExecInput
	if decodeN(w, r, &in, maxExecBody) {
		// A brokered command may wait for an approval and then run up to
		// exec.timeout, longer than the server's write timeout; both are
		// bounded by the broker.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		out, err := s.Exec(r.Context(), id, in)
		reply(w, out, err)
	}
}

func (s *Server) sshKeys(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	if s.SSH == nil {
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "this scrim process has no ssh-agent"))
		return
	}
	var in SSHKeysInput
	if decode(w, r, &in) {
		keys, err := s.SSH.Keys(r.Context(), id, in.Bindings)
		reply(w, SSHKeysOutput{Keys: keys}, err)
	}
}

// sshSign may wait for a human: an ask rule holds the signature until the
// approval settles.
func (s *Server) sshSign(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	if s.SSH == nil {
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "this scrim process has no ssh-agent"))
		return
	}
	var in sshagent.SignRequest
	if decode(w, r, &in) {
		sig, err := s.SSH.Sign(r.Context(), id, in)
		reply(w, sig, err)
	}
}

func (s *Server) userSSH(w http.ResponseWriter) SSHUserAgent {
	u, ok := s.SSH.(SSHUserAgent)
	if !ok {
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "this scrim process does not serve the user's own ssh keys"))
		return nil
	}
	return u
}

func (s *Server) sshUserKeys(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	u := s.userSSH(w)
	if u == nil {
		return
	}
	var in SSHUserKeysInput
	if decode(w, r, &in) {
		keys, err := u.UserKeys(r.Context(), id, in.Bindings, in.Keys)
		reply(w, SSHKeysOutput{Keys: keys}, err)
	}
}

// sshUserCheck may wait for a human, as sshSign does.
func (s *Server) sshUserCheck(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	u := s.userSSH(w)
	if u == nil {
		return
	}
	var in SSHUserCheckInput
	if decode(w, r, &in) {
		err := u.CheckUser(r.Context(), id, in.Name, in.Request)
		reply(w, SSHUserCheckOutput{Allowed: err == nil}, err)
	}
}

// maxBody bounds a JSON request body.
const maxBody = 64 << 10

// maxExecBody bounds POST /v1/exec, whose stdin may be up to
// agenttools.MaxExecStdin.
const maxExecBody = 2*agenttools.MaxExecStdin + maxBody

func decode(w http.ResponseWriter, r *http.Request, v any) bool { return decodeN(w, r, v, maxBody) }

func decodeN(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "the request body is not valid JSON for this route"))
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "the request body has trailing data"))
		return false
	}
	return true
}

func reply(w http.ResponseWriter, out any, err error) {
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ErrorBody is the envelope of every error response.
type ErrorBody struct {
	Error agenttools.Error `json:"error"`
}

var statusOf = map[agenttools.Code]int{
	agenttools.CodeInvalid:         http.StatusBadRequest,
	agenttools.CodeUnauthenticated: http.StatusUnauthorized,
	agenttools.CodeForbidden:       http.StatusForbidden,
	agenttools.CodeDenied:          http.StatusForbidden,
	agenttools.CodeNeedsApproval:   http.StatusForbidden,
	agenttools.CodeNotFound:        http.StatusNotFound,
	agenttools.CodeConflict:        http.StatusConflict,
	agenttools.CodeUnavailable:     http.StatusServiceUnavailable,
	agenttools.CodeRateLimited:     http.StatusTooManyRequests,
	agenttools.CodeInternal:        http.StatusInternalServerError,
}

func writeError(w http.ResponseWriter, err error) {
	e := agenttools.Public(err)
	st, ok := statusOf[e.Code]
	if !ok {
		st = http.StatusInternalServerError
	}
	writeJSON(w, st, ErrorBody{Error: *e})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		status, raw = http.StatusInternalServerError, []byte(`{"error":{"code":"internal","message":"encoding the response failed"}}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(raw, '\n'))
}

// errUnexpected is returned by the client for a response it cannot read.
var errUnexpected = fmt.Errorf("localapi: unexpected response")
