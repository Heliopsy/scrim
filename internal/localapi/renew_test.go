// SPDX-License-Identifier: AGPL-3.0-only

package localapi

import (
	"net/http"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/identity"
)

// TestRenewSession: the `scrim run` that minted a session renews it with
// its token; the expiry moves, the renewal is audited, and a call without a
// token or with a revoked one is refused.
func TestRenewSession(t *testing.T) {
	h := start(t)
	m, err := h.peer.Mint(bg, MintInput{Name: "claude", TTLSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	sc := NewClient(h.socket, m.Token)
	defer sc.Close()
	time.Sleep(10 * time.Millisecond)
	got, err := sc.RenewSession(bg, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != m.Session.ID || !got.ExpiresAt.After(m.Session.CreatedAt.Add(59*time.Minute)) {
		t.Fatalf("renewed = %+v (minted %+v)", got, m.Session)
	}
	if last := h.audit.Last(); last.Tool != ToolSessionRenew || last.Outcome != agenttools.OutcomeOK || last.SessionID != m.Session.ID {
		t.Fatalf("audit = %+v", last)
	}
	who, err := sc.WhoAmI(bg)
	if err != nil || !who.ExpiresAt.Equal(got.ExpiresAt) {
		t.Fatalf("whoami after renew: %+v, %v", who, err)
	}
	// No token: there is no session to renew.
	if _, err := h.peer.RenewSession(bg, time.Hour); codeOf(t, err) != agenttools.CodeUnauthenticated {
		t.Fatalf("peer renew: %v", err)
	}
	if err := h.peer.RevokeSession(bg, m.Session.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.RenewSession(bg, time.Hour); codeOf(t, err) != agenttools.CodeUnauthenticated {
		t.Fatalf("revoked renew: %v", err)
	}
	if last := h.audit.Last(); last.Tool != ToolSessionRenew || last.Outcome != agenttools.OutcomeRefused ||
		last.Detail != string(identity.RefusedRevoked) || last.SessionID != m.Session.ID {
		t.Fatalf("refusal audit = %+v", last)
	}
	bad := raw(t, h.socket, http.MethodPost, "/v1/sessions/self/renew", "application/json", `{"ttl_seconds":"x"}`, "")
	if bad.StatusCode != http.StatusBadRequest && bad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad body: %d", bad.StatusCode)
	}
	_ = bad.Body.Close()
}

// TestRenewSessionFromAnOlderDaemon: a daemon without the route answers
// not found, which the client reports as ErrRenewUnsupported.
func TestRenewSessionFromAnOlderDaemon(t *testing.T) {
	h := startWith(t, func(s *Server) { s.Sessions = nil })
	if _, err := h.peer.RenewSession(bg, time.Hour); err == nil {
		t.Fatal("renewal without sessions succeeded")
	}
	err := RenewUnsupported(&agenttools.Error{Code: agenttools.CodeNotFound, Message: "no such route in API v1"})
	if !err {
		t.Fatal("a not-found answer is not reported as unsupported")
	}
	if RenewUnsupported(&agenttools.Error{Code: agenttools.CodeUnauthenticated}) {
		t.Fatal("a refusal is reported as unsupported")
	}
}
