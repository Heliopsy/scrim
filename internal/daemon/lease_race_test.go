// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

// fakeAdmin serves /v1/daemon on the harness's admin socket as a daemon
// that is starting (answers not ready) or stopping (ready, then gone at the
// next request). It closes the listener as the given moment comes, the way
// a daemon that stops closes its listeners first.
type fakeAdmin struct {
	ln   net.Listener
	once sync.Once
}

func (f *fakeAdmin) close() { f.once.Do(func() { _ = f.ln.Close() }) }

func serveFakeAdmin(t *testing.T, h *harness, ready bool, notReadyAnswers int) *fakeAdmin {
	t.Helper()
	ln, err := net.Listen("unix", h.admin)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAdmin{ln: ln}
	var mu sync.Mutex
	answers := 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/daemon", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		answers++
		n := answers
		mu.Unlock()
		in := Info{PID: 1, Ready: ready, Addrs: Addrs{Admin: "unix:" + h.admin, ForwardProxy: "127.0.0.1:1", AgentAPI: h.admin + ".none"}}
		if !ready {
			in.Problems = map[string]string{"data-plane": "starting"}
			if n >= notReadyAnswers {
				// It never became ready and is gone now.
				go f.close()
			}
		}
		_ = json.NewEncoder(w).Encode(in)
	})
	mux.HandleFunc("GET /v1/ca", func(w http.ResponseWriter, _ *http.Request) {
		// Stopping: the listener closes, this answer never comes.
		f.close()
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
			}
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { f.close(); _ = srv.Close() })
	return f
}

// TestAcquireSkipsAStoppingDaemon: a daemon found running that stops before
// the run has its CA (CI: scrim proxy stopping the idle background daemon
// while a run connected to it) is gone, not a daemon without a CA: the run
// uses the next one.
func TestAcquireSkipsAStoppingDaemon(t *testing.T) {
	h := newHarness(t, seed(t, "tok-"))
	serveFakeAdmin(t, h, true, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	l, err := Acquire(ctx, h.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Release(context.Background()) }()
	if l.Shared() || !bytes.Contains(l.Endpoints().CACertPEM, []byte("BEGIN CERTIFICATE")) {
		t.Fatalf("lease = shared %v, endpoints %+v", l.Shared(), l.Endpoints())
	}
}

// TestAcquireWaitsForAStartingDaemon: a daemon found running that is not
// ready yet is waited for; one that goes away meanwhile is replaced.
func TestAcquireWaitsForAStartingDaemon(t *testing.T) {
	h := newHarness(t, seed(t, "tok-"))
	serveFakeAdmin(t, h, false, 3)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	l, err := Acquire(ctx, h.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Release(context.Background()) }()
	if l.Shared() {
		t.Fatal("the lease uses the daemon that never became ready")
	}
}
