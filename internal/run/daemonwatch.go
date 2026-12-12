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
				p.opts.say("scrim answers again: the agent's model and tool requests go through it")
			}
			fails, warned = 0, false
			continue
		}
		if fails++; fails >= 2 && !warned {
			p.opts.say("WARNING: the scrim daemon serving this session does not answer (%v): the agent's model and tool requests fail until it is back; "+
				"if it stopped, end the agent and start scrim run again", err)
			warned = true
		}
	}
}
