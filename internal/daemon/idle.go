// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/heliopsy/scrim/internal/config"
)

// RunIdleTimeout is how long the daemon `scrim run` starts in the
// background keeps running after its last session ended.
var RunIdleTimeout = config.Register(config.Spec[time.Duration]{
	Key:     "run.daemon-idle-timeout",
	Default: 30 * time.Second,
	Description: "How long the daemon scrim run starts in the background (when no scrim daemon runs) keeps running after the last " +
		"scrim run session ended. It then exits, so the next scrim run starts the installed version.",
	Validate: func(d time.Duration) error {
		if d < time.Second || d > 24*time.Hour {
			return errors.New("must be between 1s and 24h")
		}
		return nil
	},
})

// contactGrace is how long a call to the agent API's endpoints route keeps
// an idle daemon up: `scrim run` asks it right before it mints its session,
// so a run that found the daemon is not left without one.
const contactGrace = 10 * time.Second

// lastContact is the Unix nano time of the last endpoints call.
type lastContact struct{ t atomic.Int64 }

func (c *lastContact) touch(now time.Time) { c.t.Store(now.UnixNano()) }

func (c *lastContact) since(now time.Time) time.Duration {
	v := c.t.Load()
	if v == 0 {
		return time.Duration(1<<63 - 1)
	}
	return now.Sub(time.Unix(0, v))
}

// idleTick is how often the idle check looks at the open sessions.
func idleTick(after time.Duration) time.Duration {
	return min(max(after/4, 10*time.Millisecond), time.Second)
}

// idle returns a channel closed once the data plane has been ready, no
// session has been open for after and the endpoints route was not asked for min(after, contactGrace). It
// returns nil (never ready) when after is not positive. The count comes
// from the state backend, whose sweep revokes the sessions of runs that were
// killed, so a crashed run does not keep the daemon up past its root.
func (d *Daemon) idle(ctx context.Context, after, tick time.Duration) <-chan struct{} {
	if after <= 0 {
		return nil
	}
	out := make(chan struct{})
	grace := min(after, contactGrace)
	go func() {
		t := time.NewTicker(tick)
		defer t.Stop()
		busy := time.Now()
		ready := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-d.done:
				return
			case <-t.C:
			}
			now := time.Now()
			// Until the data plane is first ready the run that started
			// this daemon is still waiting for it: not idle.
			if !ready {
				ready = d.dpReady.Load()
			}
			if !ready || d.openSessions(ctx) > 0 {
				busy = now
				continue
			}
			if now.Sub(busy) >= after && d.contact.since(now) >= grace {
				close(out)
				return
			}
		}
	}()
	return out
}
