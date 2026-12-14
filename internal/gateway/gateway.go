// SPDX-License-Identifier: AGPL-3.0-only

// Package gateway serves the guardrail endpoint LLM gateways call, so a
// gateway in front of the providers can have scrim redact a request before
// it forwards it (specs/interception "Gateway guardrail endpoint").
//
//	agent ─▶ gateway (LiteLLM, Portkey, agentgateway) ─▶ provider
//	              │  ▲
//	              ▼  │ texts with values replaced by placeholders
//	        scrim gateway listener ─▶ data plane redactor and guard
//
// One redaction core sends every string of the guardrail request through
// the data plane's redactor and guard, the path POST /v1/redact takes, and
// thin adapters speak each gateway's format:
//
//   - LiteLLM's Generic Guardrail API: POST /beta/litellm_basic_guardrail_api
//   - Portkey's webhook guardrail: POST /portkey
//   - agentgateway's guardrail webhook: POST /request and POST /response
//
// A gateway proves who it is with a bearer token of its own
// (gateway.callers), a Kubernetes service account token, or a client
// certificate on a TLS listener. A caller is allowed redaction and nothing
// else: no other route of scrim's is served here. Any failure after the
// caller is identified (the redactor or guard refusing, a limit, a timeout,
// a body that does not parse) is answered with the protocol's block answer,
// so the gateway blocks the request whatever its fail-open setting; a
// refused caller gets a 401.
//
// Placeholders are not restored on the way back: the gateway has no hook
// that would give them to scrim with the session they belong to.
package gateway

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/ratelimit"
	"github.com/heliopsy/scrim/internal/secret"
)

// Routes of the listener.
const (
	PathLiteLLM              = "/beta/litellm_basic_guardrail_api"
	PathPortkey              = "/portkey"
	PathAgentgatewayRequest  = "/request"
	PathAgentgatewayResponse = "/response"
)

// Audit tool names.
const (
	// ToolGateway is a refused gateway caller.
	ToolGateway = "gateway"
	// ToolRedact is a redaction that replaced values or failed, as for
	// POST /v1/redact.
	ToolRedact = "redact"
)

// Caller is a gateway identified by a bearer token of its own.
type Caller struct {
	Name  string
	Token secret.Value
}

// Server is the gateway guardrail listener.
type Server struct {
	// Redact is the data plane's redactor and guard.
	Redact Redactor
	// Callers returns the gateways with a token of their own, as the
	// configuration in force names them. The values belong to the
	// configuration: they are neither kept nor wiped here.
	Callers func() []Caller
	// Kubernetes verifies a service account token; nil refuses them.
	Kubernetes func(ctx context.Context, tok []byte) (identity.Identity, error)
	// Certificates verifies a client certificate; nil ignores them.
	Certificates *identity.CertResolver
	// Limits applies ratelimit.gateway per caller; nil allows everything.
	Limits *ratelimit.Set
	// Auditor records redactions and refusals.
	Auditor agenttools.Auditor
	// MaxBody bounds a request body; zero takes gateway.max-body-size's
	// default.
	MaxBody int
	// Timeout bounds one request's redaction; zero takes gateway.timeout's
	// default.
	Timeout time.Duration
	Log     *slog.Logger
	Now     func() time.Time
}

func (s *Server) log() *slog.Logger {
	if s.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.Log
}

func (s *Server) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

// Handler returns the listener's routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+PathLiteLLM, s.serve(liteLLM))
	mux.HandleFunc("POST "+PathPortkey, s.serve(portkey))
	mux.HandleFunc("POST "+PathAgentgatewayRequest, s.serve(agentgatewayRequest))
	mux.HandleFunc("POST "+PathAgentgatewayResponse, s.serve(agentgatewayResponse))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "no such route on the gateway listener")
	})
	return mux
}

// Serve serves ln until ctx ends; with cfg it serves TLS.
func (s *Server) Serve(ctx context.Context, ln net.Listener, cfg *tls.Config) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		WriteTimeout:      s.timeout() + time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(s.log().Handler(), slog.LevelWarn),
	}
	if cfg != nil {
		ln = tls.NewListener(ln, cfg)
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

func (s *Server) timeout() time.Duration {
	if s.Timeout <= 0 {
		return defaultTimeout
	}
	return s.Timeout
}

func (s *Server) maxBody() int {
	if s.MaxBody <= 0 {
		return defaultMaxBody
	}
	return s.MaxBody
}

// protocol is one gateway's guardrail format.
type protocol struct {
	name string
	// handle redacts the request body and returns the answer. raw is the
	// adapter's to wipe.
	handle func(ctx context.Context, c core, raw []byte) (any, result, error)
	// block is the answer that makes the gateway block the request.
	block func(reason string) any
}

// Reasons given to the gateway. They name no value.
const (
	reasonFailed  = "scrim could not redact the request; it is withheld"
	reasonLimited = "scrim's rate limit for this gateway is exceeded; the request is withheld"
	reasonLarge   = "the request is larger than scrim's gateway.max-body-size; it is withheld"
	reasonRefused = "scrim refused the gateway's credential; the request is withheld"
)

func (s *Server) serve(p protocol) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id, err := s.identify(r)
		if err != nil {
			// The block answer as well as the status: a gateway that reads
			// the body of a failed call still blocks.
			writeStatus(w, http.StatusUnauthorized, withError(p.block(reasonRefused), err.Error()))
			return
		}
		entry := agenttools.AuditEntry{Agent: id.Agent, Principal: id.Principal(), Source: string(id.Source), Tool: ToolRedact}
		if err := s.Limits.Check(r.Context(), ratelimit.ClassGateway, id.Principal()); err != nil {
			s.log().Warn("gateway request refused", "caller", id.Principal(), "protocol", p.name, "error", err)
			entry.Tool, entry.Outcome, entry.Detail = ToolGateway, agenttools.OutcomeDenied, p.name+": rate limit exceeded"
			s.audit(r.Context(), entry)
			writeJSON(w, p.block(reasonLimited))
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(s.maxBody())+1))
		if err != nil || len(raw) > s.maxBody() {
			secret.WipeBytes(raw)
			entry.Outcome, entry.Detail = agenttools.OutcomeError, p.name+": body larger than gateway.max-body-size; withheld"
			s.audit(r.Context(), entry)
			writeJSON(w, p.block(reasonLarge))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), s.timeout())
		defer cancel()
		ans, res, err := p.handle(ctx, core{redact: s.Redact}, raw)
		if err != nil {
			// The error may come from the redactor; it names no value, but
			// stays in the log only.
			s.log().Warn("gateway redaction failed; the request is blocked", "caller", id.Principal(), "protocol", p.name, "error", err)
			entry.Outcome, entry.Detail = agenttools.OutcomeError, p.name+": redaction failed; the request was withheld"
			s.audit(r.Context(), entry)
			writeJSON(w, p.block(reasonFailed))
			return
		}
		if res.Replacements > 0 {
			entry.Outcome = agenttools.OutcomeOK
			entry.Ref = strings.Join(res.Refs, ",")
			entry.Detail = p.name + ": " + strconv.Itoa(res.Replacements) + " values replaced"
			s.audit(r.Context(), entry)
		}
		writeJSON(w, ans)
	}
}

// errRefused is a caller that did not prove who it is. Its text goes to
// the caller.
type errRefused string

func (e errRefused) Error() string { return string(e) }

// identify establishes the gateway: a client certificate when the listener
// takes them and one was presented, else the bearer token (Authorization
// or x-api-key) as one of gateway.callers or a Kubernetes service account
// token.
func (s *Server) identify(r *http.Request) (identity.Identity, error) {
	if s.Certificates != nil && r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		id, err := s.Certificates.ResolveCertificates(r.TLS.PeerCertificates)
		if re, refused := identity.IsRefused(err); refused {
			s.refused(r.Context(), identity.SourceCertificate, "client certificate "+string(re.Reason))
			return identity.Identity{}, errRefused("the client certificate was refused")
		}
		if err != nil {
			s.log().Error("verifying a gateway caller failed", "error", err)
			return identity.Identity{}, errRefused("the caller's identity could not be checked")
		}
		if !id.Known() {
			s.refused(r.Context(), identity.SourceCertificate, "client certificate not mapped to an agent")
			return identity.Identity{}, errRefused("this client certificate is not mapped to an agent")
		}
		return id, nil
	}
	tok := credential(r)
	defer secret.WipeBytes(tok)
	if len(tok) == 0 {
		s.refused(r.Context(), identity.SourceUnknown, "no credential")
		return identity.Identity{}, errRefused("the gateway listener needs a caller token, a service account token or a client certificate")
	}
	if name, ok := s.matchCaller(tok); ok {
		return identity.Identity{Agent: name, Source: identity.SourceGateway}, nil
	}
	if s.Kubernetes != nil && identity.LooksLikeKubernetesToken(tok) {
		id, err := s.Kubernetes(r.Context(), tok)
		if re, refused := identity.IsRefused(err); refused {
			s.refused(r.Context(), identity.SourceKubernetes, string(re.Reason))
			return identity.Identity{}, errRefused("the service account token was refused")
		}
		if err != nil {
			s.log().Error("verifying a gateway caller failed", "error", err)
			return identity.Identity{}, errRefused("the caller's identity could not be checked")
		}
		if !id.Known() {
			s.refused(r.Context(), identity.SourceKubernetes, "service account not mapped to an agent")
			return identity.Identity{}, errRefused("this service account is not mapped to an agent")
		}
		return id, nil
	}
	s.refused(r.Context(), identity.SourceGateway, "unknown token")
	return identity.Identity{}, errRefused("the token was refused")
}

// matchCaller compares tok with every caller's token in constant time: the
// hashes are compared, so neither a token's content nor its length shows
// in the timing, and every caller is compared whatever matched first.
func (s *Server) matchCaller(tok []byte) (string, bool) {
	if s.Callers == nil {
		return "", false
	}
	got := sha256.Sum256(tok)
	defer clear(got[:])
	match := ""
	for _, c := range s.Callers() {
		var want [sha256.Size]byte
		if c.Token.Expose(func(b []byte) error { want = sha256.Sum256(b); return nil }) != nil {
			continue
		}
		if subtle.ConstantTimeCompare(got[:], want[:]) == 1 && match == "" {
			match = c.Name
		}
		clear(want[:])
	}
	return match, match != ""
}

// credential is the bearer token of Authorization, else x-api-key (what
// LiteLLM sends its api_key as).
func credential(r *http.Request) []byte {
	const p = "Bearer "
	if h := r.Header.Get("Authorization"); len(h) > len(p) && strings.EqualFold(h[:len(p)], p) {
		return []byte(strings.TrimSpace(h[len(p):]))
	}
	return []byte(strings.TrimSpace(r.Header.Get("x-api-key")))
}

func (s *Server) refused(ctx context.Context, src identity.Source, reason string) {
	s.log().Warn("gateway caller refused", "reason", reason)
	s.audit(ctx, agenttools.AuditEntry{Source: string(src), Tool: ToolGateway, Outcome: agenttools.OutcomeRefused, Detail: reason})
}

func (s *Server) audit(ctx context.Context, e agenttools.AuditEntry) {
	if s.Auditor == nil {
		return
	}
	e.Time = s.now().UTC()
	if err := s.Auditor.Record(context.WithoutCancel(ctx), e); err != nil {
		s.log().Error("audit write failed", "tool", e.Tool, "error", err)
	}
}

func writeJSON(w http.ResponseWriter, v any) { writeStatus(w, http.StatusOK, v) }

func writeStatus(w http.ResponseWriter, status int, v any) {
	b, err := encodeJSON(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the answer could not be encoded")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// withError adds an error message to a block answer, beside the fields
// each protocol reads.
func withError(block any, msg string) any {
	m, ok := block.(map[string]any)
	if !ok {
		return map[string]any{"error": msg}
	}
	m["error"] = msg
	return m
}

func writeError(w http.ResponseWriter, status int, msg string) {
	b, _ := json.Marshal(map[string]string{"error": msg})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// CallersFrom returns the gateways cfg names with a token of their own.
// The values belong to cfg. A caller with a bad name or a short token is an
// error.
func CallersFrom(cfg *config.Config) ([]Caller, error) {
	var out []Caller
	for _, inst := range Callers.Get(cfg) {
		if err := validCallerName(inst.Name); err != nil {
			return nil, err
		}
		key := inst.Key(Callers.Key(), "token")
		v, ok := cfg.SecretAt(key)
		if !ok || v.IsZero() {
			return nil, fmt.Errorf("%s did not resolve to a value", key)
		}
		if v.Len() < minTokenLen {
			return nil, fmt.Errorf("%s is shorter than %d bytes", key, minTokenLen)
		}
		out = append(out, Caller{Name: inst.Name, Token: v})
	}
	return out, nil
}
