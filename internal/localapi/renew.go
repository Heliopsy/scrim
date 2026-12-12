// SPDX-License-Identifier: AGPL-3.0-only

package localapi

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/secret"
)

// ToolSessionRenew is the audit tool name of a session renewal.
const ToolSessionRenew = "session_renew"

// RenewInput is the body of POST /v1/sessions/self/renew.
type RenewInput struct {
	// TTLSeconds is how long from now the session should last, capped by
	// the server; zero takes session.ttl.
	TTLSeconds int `json:"ttl_seconds,omitempty"`
}

// renewSelf serves POST /v1/sessions/self/renew: the `scrim run` that minted
// a session moves its expiry while its agent runs. It checks the token
// itself rather than through authenticate, because the root of a session
// that expired while the machine slept may still renew it
// ([identity.Manager.Renew]).
func (s *Server) renewSelf(w http.ResponseWriter, r *http.Request) {
	if s.Sessions == nil {
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "sessions are not enabled"))
		return
	}
	peer, ok := PeerFrom(r.Context())
	if !ok {
		writeError(w, agenttools.Errorf(agenttools.CodeUnauthenticated, "renewing a session needs a local socket caller"))
		return
	}
	tok, err := bearer(r)
	if err != nil {
		writeError(w, err)
		return
	}
	defer secret.WipeBytes(tok)
	if len(tok) == 0 {
		writeError(w, agenttools.Errorf(agenttools.CodeUnauthenticated, "renewing a session needs its token"))
		return
	}
	var in RenewInput
	if r.ContentLength != 0 && !decode(w, r, &in) {
		return
	}
	if in.TTLSeconds < 0 {
		writeError(w, agenttools.Errorf(agenttools.CodeInvalid, "ttl_seconds must not be negative"))
		return
	}
	sess, err := s.Sessions.Renew(r.Context(), peer, tok, time.Duration(in.TTLSeconds)*time.Second)
	entry := agenttools.AuditEntry{Source: string(identity.SourceSession), UID: peer.UID, PID: peer.PID, Tool: ToolSessionRenew}
	if re, refused := identity.IsRefused(err); refused {
		entry.SessionID, entry.Outcome, entry.Detail = re.SessionID, agenttools.OutcomeRefused, string(re.Reason)
		s.audit(r.Context(), entry)
		writeError(w, agenttools.Errorf(agenttools.CodeUnauthenticated, "the session token was refused"))
		return
	}
	if err != nil {
		s.logger().Error("renewing a session failed", "error", err)
		writeError(w, agenttools.Errorf(agenttools.CodeUnavailable, "the session could not be renewed"))
		return
	}
	entry.Agent, entry.SessionID, entry.Outcome = sess.Agent, sess.ID, agenttools.OutcomeOK
	entry.Detail = "expires " + sess.ExpiresAt.UTC().Format(time.RFC3339)
	s.audit(r.Context(), entry)
	writeJSON(w, http.StatusOK, sessionInfo(sess))
}

// RenewSession extends the caller's own session, which the client's token
// names, by ttl from now (zero for the server's session.ttl). Only the
// `scrim run` process that minted the session can. A daemon older than the
// route answers not found: see [RenewUnsupported].
func (c *Client) RenewSession(ctx context.Context, ttl time.Duration) (SessionInfo, error) {
	var out SessionInfo
	in := RenewInput{TTLSeconds: int(ttl / time.Second)}
	return out, c.json(ctx, http.MethodPost, "/sessions/self/renew", in, &out)
}

// RenewUnsupported reports whether err from [Client.RenewSession] means the
// daemon has no renewal route (a daemon older than this client).
func RenewUnsupported(err error) bool {
	var e *agenttools.Error
	return errors.As(err, &e) && e.Code == agenttools.CodeNotFound
}
