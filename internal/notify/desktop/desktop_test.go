// SPDX-License-Identifier: AGPL-3.0-only

package desktop

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/heliopsy/scrim/internal/notify"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/stores"
)

// privateBus starts a dbus-daemon of its own and returns its address.
func privateBus(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("dbus-daemon is not installed")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "bus.conf")
	if err := os.WriteFile(conf, []byte(`<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>unix:path=`+filepath.Join(dir, "bus")+`</listen>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy></busconfig>`), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "--config-file="+conf, "--nofork", "--print-address")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("dbus-daemon does not start: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatalf("reading the bus address: %v", err)
	}
	return strings.TrimSpace(line)
}

func connect(t *testing.T, addr string) *dbus.Conn {
	t.Helper()
	c, err := dbus.Connect(addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// server is a fake notification server.
type server struct {
	conn    *dbus.Conn
	actions bool
	mu      sync.Mutex
	got     []call
}

type call struct {
	summary, body string
	actions       []string
}

func (s *server) GetCapabilities() ([]string, *dbus.Error) {
	if s.actions {
		return []string{"body", "actions"}, nil
	}
	return []string{"body"}, nil
}

func (s *server) Notify(_ string, _ uint32, _, summary, body string, actions []string, _ map[string]dbus.Variant, _ int32) (uint32, *dbus.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, call{summary, body, actions})
	return uint32(len(s.got)), nil
}

func (s *server) calls() []call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]call(nil), s.got...)
}

func startServer(t *testing.T, addr string, actions bool) *server {
	t.Helper()
	s := &server{conn: connect(t, addr), actions: actions}
	if err := s.conn.Export(s, busPath, busIface); err != nil {
		t.Fatal(err)
	}
	if r, err := s.conn.RequestName(busName, dbus.NameFlagDoNotQueue); err != nil || r != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("owning the name: %v %v", r, err)
	}
	return s
}

type settled struct {
	id              string
	approve, always bool
}

func newNotifier(t *testing.T, addr string) (*Notifier, chan settled) {
	t.Helper()
	ch := make(chan settled, 4)
	n, err := New(Options{Conn: connect(t, addr), Settle: func(_ context.Context, id string, approve, always bool) error {
		ch <- settled{id, approve, always}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	n.SetSessions(func(_ context.Context, s string) bool { return s == "closed-session" })
	return n, ch
}

func egressRequest(id, session string) notify.Request {
	return notify.Request{ApprovalID: id, Agent: policy.Agent{ID: "uid:1000/claude", Session: session},
		Summary: policy.Request{Action: policy.ActionEgress, Ref: stores.Ref{Scheme: "project", Path: "app/.env", Field: "DB_PASSWORD"}, Host: "paste.example"},
		Rule:    "default", ExpiresAt: time.Now().Add(time.Minute)}
}

func TestButtonsSettleTheApproval(t *testing.T) {
	addr := privateBus(t)
	srv := startServer(t, addr, true)
	n, settledCh := newNotifier(t, addr)
	if err := n.Notify(t.Context(), egressRequest("a1", "closed-session")); err != nil {
		t.Fatal(err)
	}
	c := srv.calls()
	if len(c) != 1 || strings.Join(c[0].actions, ",") != "approve,Allow once,always,Always,deny,Deny" {
		t.Fatalf("calls: %+v", c)
	}
	if strings.Contains(c[0].body, "scrim approve") || !strings.Contains(c[0].body, "paste.example") {
		t.Errorf("body: %q", c[0].body)
	}
	// Another client of the bus sends the same signal: ignored.
	spoof := connect(t, addr)
	if err := spoof.Emit(busPath, busIface+".ActionInvoked", uint32(1), keyApprove); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-settledCh:
		t.Fatalf("a signal from another client settled %+v", s)
	case <-time.After(300 * time.Millisecond):
	}
	if err := srv.conn.Emit(busPath, busIface+".ActionInvoked", uint32(1), keyAlways); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-settledCh:
		if s != (settled{"a1", true, true}) {
			t.Errorf("settled %+v", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the button press settled nothing")
	}
	// A second press of the same notification does nothing.
	_ = srv.conn.Emit(busPath, busIface+".ActionInvoked", uint32(1), keyDeny)
	select {
	case s := <-settledCh:
		t.Fatalf("settled twice: %+v", s)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestNoButtonsForOpenSessions(t *testing.T) {
	addr := privateBus(t)
	srv := startServer(t, addr, true)
	n, _ := newNotifier(t, addr)
	for _, r := range []notify.Request{egressRequest("a2", "open-session"), egressRequest("a3", "")} {
		if err := n.Notify(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}
	tool := egressRequest("a4", "closed-session")
	tool.Summary.Action = policy.ActionInject
	if err := n.Notify(t.Context(), tool); err != nil {
		t.Fatal(err)
	}
	c := srv.calls()
	if len(c) != 3 {
		t.Fatalf("calls: %+v", c)
	}
	for i, id := range []string{"a2", "a3"} {
		if len(c[i].actions) != 0 || !strings.Contains(c[i].body, "scrim approve --always "+id) || !strings.Contains(c[i].body, "scrim deny "+id) {
			t.Errorf("open session %s: %+v", id, c[i])
		}
	}
	if strings.Join(c[2].actions, ",") != "approve,Allow once,deny,Deny" {
		t.Errorf("non-egress approval: %+v", c[2].actions)
	}
}

func TestServerWithoutActions(t *testing.T) {
	addr := privateBus(t)
	srv := startServer(t, addr, false)
	n, _ := newNotifier(t, addr)
	if n.Actions() {
		t.Fatal("actions reported")
	}
	if err := n.Notify(t.Context(), egressRequest("a5", "closed-session")); err != nil {
		t.Fatal(err)
	}
	if c := srv.calls(); len(c) != 1 || len(c[0].actions) != 0 || !strings.Contains(c[0].body, "scrim approve a5") {
		t.Errorf("calls: %+v", c)
	}
}

func TestNoServer(t *testing.T) {
	addr := privateBus(t)
	_, err := New(Options{Conn: connect(t, addr), Settle: func(context.Context, string, bool, bool) error { return nil }})
	if !errors.Is(err, ErrNoServer) {
		t.Fatalf("err = %v", err)
	}
}

func TestBodyEscapesMarkup(t *testing.T) {
	r := egressRequest("a6", "")
	r.Reason = "<b>x</b> & y"
	if b := Body(r, true); !strings.Contains(b, "&lt;b&gt;x&lt;/b&gt; &amp; y") {
		t.Errorf("body: %q", b)
	}
}
