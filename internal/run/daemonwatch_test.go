// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A session says once when the daemon serving it stops answering, and
// again when it is back.
func TestWatchDaemonSaysWhenTheDaemonStops(t *testing.T) {
	var down atomic.Bool
	var out syncBuf
	p := &Prepared{opts: Options{Stderr: &out}, instance: &Static{ReadyFn: func(context.Context) error {
		if down.Load() {
			return errors.New("dial unix api.sock: connect: no such file or directory")
		}
		return nil
	}}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.watchDaemon(ctx, 5*time.Millisecond); close(done) }()
	defer func() { cancel(); <-done }()

	time.Sleep(50 * time.Millisecond)
	if s := out.String(); s != "" {
		t.Fatalf("a ready daemon got a warning: %s", s)
	}
	down.Store(true)
	waitFor(t, func() bool { return strings.Contains(out.String(), "does not answer") })
	time.Sleep(50 * time.Millisecond)
	if n := strings.Count(out.String(), "does not answer"); n != 1 {
		t.Fatalf("warned %d times:\n%s", n, out.String())
	}
	if !strings.Contains(out.String(), "no such file or directory") {
		t.Fatalf("the warning does not say why: %s", out.String())
	}
	down.Store(false)
	waitFor(t, func() bool { return strings.Contains(out.String(), "scrim answers again") })
}

func waitFor(t *testing.T, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !fn() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
