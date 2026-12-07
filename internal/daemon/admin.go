// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/heliopsy/scrim/internal/agentapi"
	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/secret"
)

// adminListener is the operator API's socket and how it attributes
// requests to an operator.
type adminListener struct {
	ln       net.Listener
	addr     string // admin.url form: unix:/path or http://host:port
	operator func(*http.Request) (string, bool)
}

// listenAdmin opens the admin listener admin.url names. A Unix socket
// (the default) is mode 0600 and accepts only the user scrim runs as, or
// root, by peer credentials, and never a process of a scrim run session
// (see [peerOperator]). A TCP listener requires admin.token and accepts
// only requests that present it; it is refused without one.
func listenAdmin(addr string, token secret.Value, peers peerCheck) (*adminListener, error) {
	if addr == "" {
		addr = "unix:" + approval.DefaultAdminSocket()
	}
	if path, ok := strings.CutPrefix(addr, "unix:"); ok {
		ln, err := localapi.Listen(path, localapi.ListenOptions{Mode: 0o600})
		if err != nil {
			return nil, fmt.Errorf("admin.url: %w", err)
		}
		return &adminListener{ln: ln, addr: addr, operator: peerOperator(uint32(os.Getuid()), peers)}, nil //nolint:gosec // uids fit in 32 bits
	}
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return nil, fmt.Errorf("admin.url %q: the daemon serves unix:/path or http://host:port (terminate TLS in front of it)", addr)
	}
	if token.IsZero() || token.Len() < 16 {
		return nil, errors.New("admin.url is a TCP address: set admin.token to a reference to a token of at least 16 bytes")
	}
	ln, err := net.Listen("tcp", u.Host)
	if err != nil {
		return nil, fmt.Errorf("admin.url: %w", err)
	}
	return &adminListener{ln: ln, addr: "http://" + ln.Addr().String(), operator: tokenOperator(token)}, nil
}

// peerCheck tells the admin socket's operator check which peers belong to a
// scrim run session.
type peerCheck struct {
	// SessionOf reports the active session whose process tree pid belongs
	// to (identity.Manager.SessionOf). It fails closed: an error means the
	// tree could not be checked while sessions are active. Nil accepts
	// every peer of the right user (no sessions exist).
	SessionOf func(ctx context.Context, pid int32) (identity.Session, bool, error)
	// Refused, if set, records a refusal: sessionID is empty when the tree
	// could not be checked, and err says why.
	Refused func(r *http.Request, p identity.Peer, sessionID string, err error)
}

// peerOperator accepts peers running as uid or as root, named by user,
// unless the peer process belongs to a scrim run session: a session's root
// (`scrim run`) or any of its descendants, whatever its user. The agent runs
// as the operator's user in a user install, and the human approval step
// would mean nothing if it could approve its own requests here. When
// sessions are active and the peer's process tree cannot be read, the peer
// is refused: the admin API is the one place an agent must never reach, and
// an operator who is refused can retry, while an agent let through cannot be
// undone.
func peerOperator(uid uint32, peers peerCheck) func(*http.Request) (string, bool) {
	return func(r *http.Request) (string, bool) {
		p, ok := localapi.PeerFrom(r.Context())
		if !ok || (p.UID != uid && p.UID != 0) {
			return "", false
		}
		if peers.SessionOf != nil {
			s, in, err := peers.SessionOf(r.Context(), p.PID)
			if err != nil || in {
				if peers.Refused != nil {
					peers.Refused(r, p, s.ID, err)
				}
				return "", false
			}
		}
		id := strconv.FormatUint(uint64(p.UID), 10)
		if u, err := user.LookupId(id); err == nil && u.Username != "" {
			return "user:" + u.Username, true
		}
		return "uid:" + id, true
	}
}

// adminRefused audits and logs an admin request refused because the peer
// belongs to a scrim run session or its process tree could not be checked.
// It records the peer's user, process and session, nothing of the request.
func (d *Daemon) adminRefused(r *http.Request, p identity.Peer, sessionID string, err error) {
	e := agenttools.AuditEntry{Time: time.Now().UTC(), Source: string(identity.SourcePeer), UID: p.UID, PID: p.PID,
		SessionID: sessionID, Tool: "admin", Outcome: agenttools.OutcomeRefused, Detail: localapi.DetailInSession}
	if err != nil {
		e.Detail = localapi.DetailUnchecked
		d.log.Warn("refused an admin request: the caller's process tree could not be checked while scrim run sessions are active",
			"uid", p.UID, "pid", p.PID, "path", r.URL.Path, "err", err)
	} else {
		d.log.Warn("refused an admin request from a process of a scrim run session",
			"uid", p.UID, "pid", p.PID, "session", sessionID, "path", r.URL.Path)
	}
	if aerr := (agentapi.Audit{State: d.app.State}).Record(r.Context(), e); aerr != nil {
		d.log.Error("audit write failed", "tool", e.Tool, "err", aerr)
	}
}

// tokenOperator accepts requests carrying the bearer token.
func tokenOperator(token secret.Value) func(*http.Request) (string, bool) {
	return func(r *http.Request) (string, bool) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || got == "" {
			return "", false
		}
		match := false
		_ = token.Expose(func(b []byte) error {
			match = subtle.ConstantTimeCompare([]byte(got), b) == 1
			return nil
		})
		if !match {
			return "", false
		}
		return "token", true
	}
}

// adminMux serves the operator API, the decision links and the daemon's own
// info endpoint.
func adminMux(svcs adminServices, operator func(*http.Request) (string, bool), info func() Info) *http.ServeMux {
	mux := http.NewServeMux()
	if svcs.trust != nil {
		// Public certificates only; anyone who reaches the listener may
		// read what their clients must trust.
		mux.HandleFunc("GET /v1/ca", func(w http.ResponseWriter, _ *http.Request) {
			pem := svcs.trust()
			if pem == "" {
				writeJSON(w, http.StatusNotFound, approval.ErrorBody{Error: "no CA held by the control plane", Code: "not_found"})
				return
			}
			w.Header().Set("Content-Type", "application/x-pem-file")
			_, _ = w.Write([]byte(pem))
		})
	}
	if svcs.decision != nil {
		// Decision links carry their own signed token; no operator needed.
		mux.Handle("GET /v1/approvals/{id}/decide", svcs.decision)
		mux.Handle("POST /v1/approvals/{id}/decide", svcs.decision)
	}
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := operator(r); !ok {
			writeJSON(w, http.StatusUnauthorized, approval.ErrorBody{Error: "not an operator", Code: "unauthenticated"})
			return
		}
		writeJSON(w, http.StatusOK, info())
	})
	mux.Handle("/", svcs.admin)
	return mux
}

// adminServices are the handlers the admin listener mounts.
type adminServices struct {
	admin    http.Handler
	decision http.Handler
	trust    func() string
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
