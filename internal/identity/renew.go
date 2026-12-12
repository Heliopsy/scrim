// SPDX-License-Identifier: AGPL-3.0-only

package identity

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/heliopsy/scrim/internal/secret"
)

// RefusedNotRoot refuses a renewal from a process other than the session's
// live root: an agent cannot keep its own session alive.
const RefusedNotRoot RefusalReason = "not the session's root process"

// Renew extends the session of token by ttl from now (the default TTL when
// ttl is zero, never more than the maximum), and never past the maximum
// session lifetime from the session's creation. `scrim run`, the session's
// root, calls it while its agent runs, so a session lasts as long as the
// agent does instead of session.ttl.
//
// Only the root process itself renews: the same user, the root's PID and
// start time, and the session's token. Because the root proves it is still
// running, it may also renew a session that expired while the machine was
// suspended; a revoked session stays revoked, and one past its maximum
// lifetime stays expired.
func (m *Manager) Renew(ctx context.Context, peer Peer, token []byte, ttl time.Duration) (Session, error) {
	id, hash, ok := parseToken(token)
	if !ok {
		return Session{}, &RefusedError{Reason: RefusedMalformed}
	}
	s, err := m.store.GetSession(ctx, id)
	if errors.Is(err, ErrSessionNotFound) {
		return Session{}, &RefusedError{Reason: RefusedUnknown}
	}
	if err != nil {
		return Session{}, fmt.Errorf("identity: reading the session: %w", err)
	}
	if subtle.ConstantTimeCompare(hash, s.Hash) != 1 {
		return Session{}, &RefusedError{Reason: RefusedUnknown}
	}
	refuse := func(r RefusalReason) (Session, error) {
		return Session{}, &RefusedError{Reason: r, SessionID: s.ID}
	}
	if s.Revoked() {
		return refuse(RefusedRevoked)
	}
	if peer.UID != s.UID {
		return refuse(RefusedWrongUser)
	}
	if peer.PID != s.Root.PID {
		in, err := descends(m.procs, peer.PID, s.Root)
		if err != nil {
			return Session{}, fmt.Errorf("identity: checking the caller's process tree: %w", err)
		}
		if in {
			return refuse(RefusedNotRoot)
		}
		return refuse(RefusedWrongTree)
	}
	if p, err := m.procs.Lookup(peer.PID); err != nil || p.Start != s.Root.Start {
		return refuse(RefusedNotRoot)
	}
	now := m.now().UTC()
	limit := s.CreatedAt.Add(m.maxTTL)
	if !now.Before(limit) {
		return refuse(RefusedExpired)
	}
	if ttl <= 0 {
		ttl = m.defaultTTL
	}
	exp := now.Add(min(ttl, m.maxTTL))
	if exp.After(limit) {
		exp = limit
	}
	if !exp.After(s.ExpiresAt) {
		return s, nil
	}
	switch err := m.store.ExtendSession(ctx, s.ID, now, exp); {
	case errors.Is(err, ErrSessionRevoked):
		return refuse(RefusedRevoked)
	case err != nil:
		return Session{}, fmt.Errorf("identity: renewing the session: %w", err)
	}
	s.ExpiresAt = exp
	if m.onMint != nil {
		// The redaction set holds the token until the session expires; it
		// gets the token again with the new expiry.
		m.onMint(s, secret.New(token))
	}
	return s, nil
}
