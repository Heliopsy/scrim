// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"time"
)

// daemonWatchEvery is how often a running session checks that the scrim
// serving it still answers.
var daemonWatchEvery = 15 * time.Second

// watchDaemon checks the instance while the agent runs and says so, once,
// when it stops answering or stops being ready (two checks in a row), and
// again when it is back. Without it the agent only sees its model and tool
// requests fail, and the session's egress logs the failure at debug level.
// The lines go through scrim run's output, which holds them until the agent
// exits (nothing is written into the agent's terminal while it runs), so
// they say when it happened.
func (p *Prepared) watchDaemon(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	fails, warned := 0, false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		cctx, cancel := context.WithTimeout(ctx, every)
		err := p.instance.Ready(cctx)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			if warned {
				p.opts.say("scrim run: the scrim daemon serving this session answered again at %s", time.Now().Format(time.Kitchen))
			}
			fails, warned = 0, false
			continue
		}
		if fails++; fails >= 2 && !warned {
			p.opts.say("WARNING: the scrim daemon serving this session stopped answering at %s (%v): the agent's model and tool requests "+
				"failed until it was back; if it stopped, start scrim run again", time.Now().Format(time.Kitchen), err)
			warned = true
		}
	}
}
