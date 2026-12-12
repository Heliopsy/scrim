// SPDX-License-Identifier: AGPL-3.0-only

package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/identity"
)

// PendingApproval is one approval a session waits on, for the summary `scrim
// run` prints after the agent exits (specs/policy-approvals "Session
// approvals while the agent owns the terminal"). It holds no value: the
// reference, host and path are what the approval records.
type PendingApproval struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	Ref    string `json:"ref,omitempty"`
	Host   string `json:"host,omitempty"`
	Path   string `json:"path,omitempty"`
	Tool   string `json:"tool,omitempty"`
	Rule   string `json:"rule,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Always says the approval takes `scrim approve --always`: an egress.
	Always    bool      `json:"always,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

// sessionApprovals serves GET /v1/sessions/self/approvals: the pending
// approvals of the caller's session. Only the session's own scrim run asks,
// so what the agent's requests wait on is reported outside the agent's
// output; the agent learns of its approvals from its tools as before.
func (s *Server) sessionApprovals(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	if id.Source != identity.SourceSession || !id.SessionRoot {
		writeError(w, agenttools.Errorf(agenttools.CodeForbidden, "only the scrim run process that started the session lists its approvals"))
		return
	}
	if s.SessionApprovals == nil {
		writeJSON(w, http.StatusOK, []PendingApproval{})
		return
	}
	out, err := s.SessionApprovals(r.Context(), id.SessionID)
	if out == nil {
		out = []PendingApproval{}
	}
	reply(w, out, err)
}

// SessionApprovals lists the pending approvals of the caller's session.
func (c *Client) SessionApprovals(ctx context.Context) ([]PendingApproval, error) {
	var out []PendingApproval
	return out, c.do(ctx, http.MethodGet, "/sessions/self/approvals", nil, nil, "", &out)
}

// PendingAsk is one open secret_ask_human request of a session, with its
// one-time entry link, for the summary `scrim run` prints after the agent
// exits. The link is a credential for that one entry: only the session's
// own scrim run gets it, never the agent.
type PendingAsk struct {
	ID        string    `json:"id"`
	Agent     string    `json:"agent,omitempty"`
	Ref       string    `json:"ref"`
	Prompt    string    `json:"prompt"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

// sessionAsks serves GET /v1/sessions/self/asks: the open asks of the
// caller's session with their entry links. Only the session's root process,
// its scrim run, may ask; the agent and anything else it starts descend
// from it and are refused.
func (s *Server) sessionAsks(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	if id.Source != identity.SourceSession || !id.SessionRoot {
		writeError(w, agenttools.Errorf(agenttools.CodeForbidden, "only the scrim run process that started the session lists its entry links"))
		return
	}
	if s.SessionAsks == nil {
		writeJSON(w, http.StatusOK, []PendingAsk{})
		return
	}
	out, err := s.SessionAsks(r.Context(), id.SessionID)
	if out == nil {
		out = []PendingAsk{}
	}
	reply(w, out, err)
}

// SessionAsks lists the open asks of the caller's session with their entry
// links.
func (c *Client) SessionAsks(ctx context.Context) ([]PendingAsk, error) {
	var out []PendingAsk
	return out, c.do(ctx, http.MethodGet, "/sessions/self/asks", nil, nil, "", &out)
}

// EgressName is the answer to POST /v1/sessions/self/egress/name.
type EgressName struct {
	// Refused says the name carries a value the session watches on
	// egress (specs/interception "Session DNS").
	Refused bool `json:"refused"`
	// Ref is the reference of the value found.
	Ref string `json:"ref,omitempty"`
}

// egressName serves POST /v1/sessions/self/egress/name: whether a name the
// session's DNS is asked to resolve carries a watched value. Only the
// session's own scrim run asks.
func (s *Server) egressName(w http.ResponseWriter, r *http.Request, id identity.Identity) {
	if id.Source != identity.SourceSession || !id.SessionRoot {
		writeError(w, agenttools.Errorf(agenttools.CodeForbidden, "only the scrim run process that started the session checks its names"))
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil || in.Name == "" {
		writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "the body must be {\"name\": \"...\"} with a name of at most 4 KB"))
		return
	}
	if s.EgressName == nil {
		writeJSON(w, http.StatusOK, EgressName{})
		return
	}
	out, err := s.EgressName(r.Context(), id.SessionID, in.Name)
	reply(w, out, err)
}

// EgressName asks whether name carries a value the session watches.
func (c *Client) EgressName(ctx context.Context, name string) (EgressName, error) {
	var out EgressName
	body, err := json.Marshal(map[string]string{"name": name})
	if err != nil {
		return out, err
	}
	return out, c.do(ctx, http.MethodPost, "/sessions/self/egress/name", nil, bytes.NewReader(body), "application/json", &out)
}
