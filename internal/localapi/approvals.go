// SPDX-License-Identifier: AGPL-3.0-only

package localapi

import (
	"context"
	"net/http"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/identity"
)

// PendingApproval is one approval a session waits on, for the prompt `scrim
// run` prints (specs/policy-approvals "Session terminal prompt"). It holds
// no value: the reference, host and path are what the approval records.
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
// so what the agent's requests wait on is printed outside the agent's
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
