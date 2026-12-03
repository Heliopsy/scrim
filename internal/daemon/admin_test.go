// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/localapi"
)

// peerRequest is a request carrying this process's peer credentials, as the
// admin socket attaches them.
func peerRequest(t *testing.T) *http.Request {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("peer credentials are implemented on Linux and macOS")
	}
	dir, err := os.MkdirTemp("", "scrim-a")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
		close(accepted)
	}()
	cc, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	sc, ok := <-accepted
	if !ok {
		t.Fatal("no connection")
	}
	t.Cleanup(func() { _ = sc.Close() })
	r, _ := http.NewRequestWithContext(localapi.ConnContext(context.Background(), sc), http.MethodPost, "/v1/approvals/x/approve", nil)
	return r
}

// The admin socket's operator check asks whether the peer belongs to a scrim
// run session, refuses it when it does or when that cannot be checked, and
// reports the refusal; a peer outside every session is the operator.
func TestPeerOperatorRefusesSessionProcesses(t *testing.T) {
	r := peerRequest(t)
	self := int32(os.Getpid()) // #nosec G115 -- pids fit in 32 bits
	uid := uint32(os.Getuid()) // #nosec G115 -- uids fit in 32 bits
	for _, tc := range []struct {
		name    string
		in      bool
		err     error
		want    bool
		refusal string
	}{
		{"outside every session", false, nil, true, ""},
		{"inside a session", true, nil, false, "s1"},
		{"tree unreadable while sessions are active", false, identity.ErrSessionUnchecked, false, "unchecked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked int32
			var refused string
			op := peerOperator(uid, peerCheck{
				SessionOf: func(_ context.Context, pid int32) (identity.Session, bool, error) {
					asked = pid
					if tc.in {
						return identity.Session{ID: "s1"}, true, nil
					}
					return identity.Session{}, false, tc.err
				},
				Refused: func(_ *http.Request, p identity.Peer, sid string, err error) {
					refused = sid
					if errors.Is(err, identity.ErrSessionUnchecked) {
						refused = "unchecked"
					}
					if p.PID != self {
						t.Errorf("refusal names pid %d, want %d", p.PID, self)
					}
				},
			})
			name, ok := op(r)
			if ok != tc.want || (ok && name == "") {
				t.Fatalf("operator = %q, %v; want ok=%v", name, ok, tc.want)
			}
			if asked != self {
				t.Errorf("asked about pid %d, want %d", asked, self)
			}
			if refused != tc.refusal {
				t.Errorf("refusal recorded %q, want %q", refused, tc.refusal)
			}
		})
	}
	// Another user is refused before any process lookup.
	op := peerOperator(uid+1, peerCheck{SessionOf: func(context.Context, int32) (identity.Session, bool, error) {
		t.Fatal("looked up the process of a peer of another user")
		return identity.Session{}, false, nil
	}})
	if uid != 0 {
		if _, ok := op(r); ok {
			t.Fatal("a peer of another user is an operator")
		}
	}
}
