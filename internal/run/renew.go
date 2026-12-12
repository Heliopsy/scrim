// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/localapi"
)

// renewer is the part of the local API client session renewal uses.
type renewer interface {
	RenewSession(ctx context.Context, ttl time.Duration) (localapi.SessionInfo, error)
}

// renewal keeps a session alive while its agent runs (specs/agent-identity
// "Sessions last as long as their agent"). session.ttl bounds how long a
// session outlives a `scrim run` that can no longer renew it, not how long
// an agent may run: once half the session's lifetime is left, `scrim run`
// asks the daemon for another lifetime, up to session.max-ttl from the
// mint.
//
// It checks the wall clock often (every tenth of the lifetime, at most a
// minute apart), so a machine that wakes from suspend after the session
// expired renews it within a minute; the daemon lets the live root do that.
type renewal struct {
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

// startRenewal renews sess through c until stop. ttl is the lifetime asked
// for at each renewal (zero for the daemon's session.ttl). log may be nil.
func startRenewal(c renewer, sess localapi.SessionInfo, ttl time.Duration, log *slog.Logger) *renewal {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	lifetime := sess.ExpiresAt.Sub(sess.CreatedAt)
	if lifetime <= 0 {
		lifetime = time.Minute
	}
	every := min(max(lifetime/10, 10*time.Millisecond), time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	r := &renewal{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		expires := sess.ExpiresAt
		failing := false
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			// Compared on the wall clock: the daemon's expiry is a wall
			// time, and a suspended machine's monotonic clock stood still.
			if time.Until(expires) < lifetime/2 {
				info, err := c.RenewSession(ctx, ttl)
				switch {
				case ctx.Err() != nil:
					return
				case localapi.RenewUnsupported(err):
					log.Warn("the scrim daemon cannot renew sessions (it is older than this scrim run); the session ends at its expiry",
						"session", sess.ID, "expires", expires.Local().Format(time.RFC3339))
					return
				case tokenRefused(err):
					log.Warn("renewing the session was refused; it ends at its expiry",
						"session", sess.ID, "expires", expires.Local().Format(time.RFC3339), "error", err)
					return
				case err != nil:
					if !failing {
						log.Warn("renewing the session failed; retrying", "session", sess.ID, "error", err)
					}
					failing = true
				case !info.ExpiresAt.After(expires):
					log.Warn("the session reached session.max-ttl and ends at its expiry",
						"session", sess.ID, "expires", info.ExpiresAt.Local().Format(time.RFC3339))
					return
				default:
					if failing {
						log.Info("renewed the session again", "session", sess.ID)
					}
					failing = false
					log.Debug("renewed the session", "session", sess.ID, "expires", info.ExpiresAt.Local().Format(time.RFC3339))
					expires = info.ExpiresAt
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return r
}

// stop ends renewal and waits for it. Safe on nil and more than once.
func (r *renewal) stop() {
	if r == nil {
		return
	}
	r.once.Do(func() {
		r.cancel()
		<-r.done
	})
}

// tokenRefused reports whether the daemon refused the session's token: it
// was revoked, or is past session.max-ttl.
func tokenRefused(err error) bool {
	var e *agenttools.Error
	return errors.As(err, &e) && e.Code == agenttools.CodeUnauthenticated
}
