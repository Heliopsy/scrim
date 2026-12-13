package daemon

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A daemon `scrim run` starts must not count the time its data plane takes
// to start as idle: the run that started it is still waiting for it to be
// ready, and has no session to open until then.
func TestIdleCountsFromReady(t *testing.T) {
	const startDelay = 1500 * time.Millisecond
	h := newHarness(t, "tok-idle-ready", "SCRIM_FAKE_START_DELAY="+startDelay.String())
	h.opts.ExitWhenIdle = 200 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	began := time.Now()
	if err := Run(ctx, h.opts); err != nil {
		t.Fatal(err)
	}
	logs := h.logs.String()
	ready := strings.Index(logs, "data plane ready")
	exit := strings.Index(logs, "no scrim run session is open: exiting")
	if ready < 0 || exit < ready {
		t.Fatalf("the daemon exited idle before its data plane was ready (after %s):\n%s", time.Since(began), logs)
	}
}
