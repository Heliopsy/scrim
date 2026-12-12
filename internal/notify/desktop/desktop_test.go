// SPDX-License-Identifier: AGPL-3.0-only

package desktop

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/heliopsy/scrim/internal/approval"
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
	closed  []uint32
}

type call struct {
	summary, body string
	actions       []string
	urgency       byte
	timeout       int32
}

func (s *server) GetCapabilities() ([]string, *dbus.Error) {
	if s.actions {
		return []string{"body", "actions"}, nil
	}
	return []string{"body"}, nil
}

func (s *server) Notify(_ string, _ uint32, _, summary, body string, actions []string, hints map[string]dbus.Variant, timeout int32) (uint32, *dbus.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var urgency byte
	if v, ok := hints["urgency"]; ok {
		urgency, _ = v.Value().(byte)
	}
	s.got = append(s.got, call{summary, body, actions, urgency, timeout})
	return uint32(len(s.got)), nil
}

func (s *server) CloseNotification(id uint32) *dbus.Error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = append(s.closed, id)
	return nil
}

func (s *server) closedIDs() []uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]uint32(nil), s.closed...)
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
	return newNotifierErr(t, addr, func(settled) error { return nil })
}

// newNotifierErr is newNotifier whose settle function returns fail's error.
func newNotifierErr(t *testing.T, addr string, fail func(settled) error) (*Notifier, chan settled) {
	t.Helper()
	ch := make(chan settled, 4)
	n, err := New(Options{Conn: connect(t, addr), Settle: func(_ context.Context, id string, approve, always bool) error {
		s := settled{id, approve, always}
		ch <- s
		return fail(s)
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

func waitCalls(t *testing.T, srv *server, n int) []call {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c := srv.calls()
		if len(c) >= n {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d notifications shown, want %d: %+v", len(c), n, c)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func press(t *testing.T, srv *server, id uint32, key string) {
	t.Helper()
	if err := srv.conn.Emit(busPath, busIface+".ActionInvoked", id, key); err != nil {
		t.Fatal(err)
	}
}

// TestNotificationsAreNormalUrgency: approvals are not critical
// notifications, which desktops keep on screen forever.
func TestNotificationsAreNormalUrgency(t *testing.T) {
	addr := privateBus(t)
	srv := startServer(t, addr, true)
	n, _ := newNotifier(t, addr)
	if err := n.Notify(t.Context(), egressRequest("u1", "closed-session")); err != nil {
		t.Fatal(err)
	}
	if c := srv.calls(); len(c) != 1 || c[0].urgency != 1 {
		t.Fatalf("calls: %+v", c)
	}
}

// TestWithdrawClosesTheNotification covers "A settled approval's
// notification is closed": with or without buttons, and its buttons do
// nothing afterwards.
func TestWithdrawClosesTheNotification(t *testing.T) {
	addr := privateBus(t)
	srv := startServer(t, addr, true)
	n, settledCh := newNotifier(t, addr)
	for _, r := range []notify.Request{egressRequest("w1", "closed-session"), egressRequest("w2", "open-session")} {
		if err := n.Notify(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}
	n.Withdraw("unknown")
	n.Withdraw("w1")
	n.Withdraw("w2")
	n.Withdraw("w1")
	deadline := time.Now().Add(5 * time.Second)
	for len(srv.closedIDs()) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	got := srv.closedIDs()
	slices.Sort(got)
	if len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("closed %v, want [1 2]", got)
	}
	press(t, srv, 1, keyApprove)
	select {
	case s := <-settledCh:
		t.Fatalf("a withdrawn notification settled %+v", s)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestRefusedAlwaysOffersTheOtherButtons covers "A failed button press is
// shown": Always that cannot leave a grant shows the reason again with
// Allow once and Deny, which still settle the approval.
func TestRefusedAlwaysOffersTheOtherButtons(t *testing.T) {
	addr := privateBus(t)
	srv := startServer(t, addr, true)
	n, settledCh := newNotifierErr(t, addr, func(s settled) error {
		if s.always {
			return fmt.Errorf("%w: no reference; allow it once or deny it", approval.ErrAlwaysNoGrant)
		}
		return nil
	})
	if err := n.Notify(t.Context(), egressRequest("f1", "closed-session")); err != nil {
		t.Fatal(err)
	}
	press(t, srv, 1, keyAlways)
	<-settledCh
	c := waitCalls(t, srv, 2)
	if strings.Join(c[1].actions, ",") != "approve,Allow once,deny,Deny" || !strings.Contains(c[1].body, "Always") {
		t.Fatalf("re-shown: %+v", c[1])
	}
	press(t, srv, 2, keyApprove)
	select {
	case s := <-settledCh:
		if s != (settled{"f1", true, false}) {
			t.Fatalf("settled %+v", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the re-shown button settled nothing")
	}
}

// TestLatePressSaysWhy: a press on an approval that expired or was already
// decided shows a short notice saying so, without buttons.
func TestLatePressSaysWhy(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{{approval.ErrExpired, "expired"}, {approval.ErrSettled, "already"}} {
		addr := privateBus(t)
		srv := startServer(t, addr, true)
		n, settledCh := newNotifierErr(t, addr, func(settled) error { return tc.err })
		if err := n.Notify(t.Context(), egressRequest("l1", "closed-session")); err != nil {
			t.Fatal(err)
		}
		press(t, srv, 1, keyApprove)
		<-settledCh
		c := waitCalls(t, srv, 2)
		if len(c[1].actions) != 0 || !strings.Contains(c[1].summary+c[1].body, tc.want) || !strings.Contains(c[1].summary+c[1].body, "l1") {
			t.Fatalf("%v: notice %+v", tc.err, c[1])
		}
	}
}

// TestNoticeIsShown: a notice is a notification without buttons.
func TestNoticeIsShown(t *testing.T) {
	addr := privateBus(t)
	srv := startServer(t, addr, true)
	n, _ := newNotifier(t, addr)
	if err := n.Notice(t.Context(), notify.Notice{Title: "scrim: refused <x>", Body: "body & more"}); err != nil {
		t.Fatal(err)
	}
	c := srv.calls()
	if len(c) != 1 || len(c[0].actions) != 0 || c[0].body != "body &amp; more" {
		t.Fatalf("calls: %+v", c)
	}
}

func linkAsk() notify.Ask {
	return notify.Ask{ID: "ask_1", Agent: "uid:1000/claude", Ref: "bao://kv/agents/github", Prompt: "GitHub token <for> CI",
		URL: "http://127.0.0.1:9792/e/entry-token", ExpiresAt: time.Now().Add(time.Minute)}
}

// TestAskOpensTheEntryLink: an entry link is shown with an Open button and
// a clickable body, and pressing either opens the link once.
func TestAskOpensTheEntryLink(t *testing.T) {
	addr := privateBus(t)
	srv := startServer(t, addr, true)
	opened := make(chan string, 4)
	n, err := New(Options{Conn: connect(t, addr), Settle: func(context.Context, string, bool, bool) error { return nil },
		Open: func(u string) error { opened <- u; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	if err := n.Ask(t.Context(), linkAsk()); err != nil {
		t.Fatal(err)
	}
	c := srv.calls()
	if len(c) != 1 || strings.Join(c[0].actions, ",") != "default,Open,open,Open" {
		t.Fatalf("calls: %+v", c)
	}
	for _, want := range []string{"http://127.0.0.1:9792/e/entry-token", "GitHub token &lt;for&gt; CI"} {
		if !strings.Contains(c[0].body, want) {
			t.Errorf("body lacks %q: %q", want, c[0].body)
		}
	}
	if !strings.Contains(c[0].summary, "bao://kv/agents/github") || c[0].timeout <= 0 {
		t.Errorf("summary %q timeout %d", c[0].summary, c[0].timeout)
	}
	// Another client of the bus cannot open it.
	spoof := connect(t, addr)
	_ = spoof.Emit(busPath, busIface+".ActionInvoked", uint32(1), keyOpen)
	select {
	case u := <-opened:
		t.Fatalf("a signal from another client opened %s", u)
	case <-time.After(300 * time.Millisecond):
	}
	press(t, srv, 1, keyDefault)
	select {
	case u := <-opened:
		if u != linkAsk().URL {
			t.Errorf("opened %q", u)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("clicking the notification opened nothing")
	}
	press(t, srv, 1, keyOpen)
	select {
	case u := <-opened:
		t.Fatalf("opened twice: %s", u)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestAskWithoutActionsShowsTheLink: a server without buttons still shows
// the link as text.
func TestAskWithoutActionsShowsTheLink(t *testing.T) {
	addr := privateBus(t)
	srv := startServer(t, addr, false)
	n, _ := newNotifier(t, addr)
	if err := n.Ask(t.Context(), linkAsk()); err != nil {
		t.Fatal(err)
	}
	c := srv.calls()
	if len(c) != 1 || len(c[0].actions) != 0 || !strings.Contains(c[0].body, linkAsk().URL) {
		t.Fatalf("calls: %+v", c)
	}
}
