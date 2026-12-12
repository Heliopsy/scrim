// SPDX-License-Identifier: AGPL-3.0-only

// Package desktop is the notifier that shows approvals as freedesktop
// notifications on the daemon's session bus (specs/policy-approvals "Desktop
// notifications"). A notification carries "Allow once", "Deny" and, for an
// egress approval, "Always" buttons; pressing one settles the approval as
// operator desktop:<user>.
//
// Buttons are offered only for approvals of a `scrim run` session whose
// network is closed (run.network scrim or proxy-only): those sessions cannot
// reach the session bus, so they cannot press a button themselves. Every
// other approval gets the text and the `scrim approve` commands only.
// Button presses are accepted only from the bus name that owns
// org.freedesktop.Notifications, never from another client of the bus.
//
// Notifications have normal urgency and are closed once their approval is
// settled by any channel, expires or is abandoned ([Notifier.Withdraw]), so
// no stale buttons stay on screen. A press that cannot settle the approval
// shows why: Always that can leave no grant is offered again as Allow once
// and Deny, and a press that came too late says so.
package desktop

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/breakglass"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/notify"
)

// Values of notify.desktop.enabled.
const (
	EnabledAuto = "auto"
	EnabledOn   = "on"
	EnabledOff  = "off"
)

// Enabled turns the desktop notifier on.
var Enabled = config.Register(config.Spec[string]{
	Key:     "notify.desktop.enabled",
	Default: EnabledAuto,
	Enum:    []string{EnabledAuto, EnabledOn, EnabledOff},
	Description: "Show each approval request as a desktop notification on the daemon's session bus: auto (when the daemon " +
		"runs as a user other than root and a notification server is on its session bus), on (fail at startup without " +
		"one) or off. Allow and Deny buttons are offered only for approvals of scrim run sessions whose network is " +
		"closed, which cannot reach the bus to press them. See docs/approvals.md.",
})

// D-Bus names of the freedesktop notification specification.
const (
	busName   = "org.freedesktop.Notifications"
	busPath   = dbus.ObjectPath("/org/freedesktop/Notifications")
	busIface  = "org.freedesktop.Notifications"
	appName   = "scrim"
	actionKey = "actions"
)

// Action keys of the buttons.
const (
	keyApprove = "approve"
	keyAlways  = "always"
	keyDeny    = "deny"
	// keyDefault is the action a click on the notification itself invokes;
	// keyOpen is the Open button of an entry link.
	keyDefault = "default"
	keyOpen    = "open"
)

// Settle decides an approval: approve or deny, and for an egress approval
// approve always.
type Settle func(ctx context.Context, approvalID string, approve, always bool) error

// Closed reports whether a session's network is closed, so that nothing in
// it can reach the session bus.
type Closed func(ctx context.Context, session string) bool

// Options configure [New].
type Options struct {
	// Conn is the bus; nil connects to the session bus.
	Conn *dbus.Conn
	// Settle decides an approval when a button is pressed.
	Settle Settle
	// Open opens an entry link in the user's browser when its notification
	// is clicked; nil runs xdg-open.
	Open func(url string) error
	Log  *slog.Logger
}

// Notifier shows approvals as desktop notifications.
type Notifier struct {
	conn    *dbus.Conn
	own     bool
	settle  Settle
	open    func(url string) error
	log     *slog.Logger
	actions bool
	signals chan *dbus.Signal

	mu     sync.Mutex
	closed Closed
	// pending are the notifications with buttons, by notification id.
	pending map[uint32]shown
	// links are the entry links shown, by notification id, until one is
	// opened or its notification closes.
	links map[uint32]string
	// shownFor are every notification shown for an approval, so that they
	// can be closed when it no longer needs a decision.
	shownFor map[string][]uint32
	done     chan struct{}
	stop     sync.Once
}

// shown is a notification with buttons: the approval it decides and what it
// showed, to show it again when a press fails.
type shown struct {
	approvalID string
	req        notify.Request
}

// Urgency of every notification: normal. Critical notifications stay on
// screen until dismissed on GNOME and KDE.
const urgencyNormal = byte(1)

// noticeTimeout is how long a notice without buttons stays up.
const noticeTimeout = int32(10_000)

// ErrNoServer is returned by [New] when no notification server owns its
// name on the bus.
var ErrNoServer = errors.New("no desktop notification server on the session bus")

// SessionBusReachable reports whether the daemon has a session bus to
// connect to without starting one: DBUS_SESSION_BUS_ADDRESS is set or the
// standard socket exists.
func SessionBusReachable() bool {
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") != "" {
		return true
	}
	_, err := os.Stat("/run/user/" + strconv.Itoa(os.Getuid()) + "/bus")
	return err == nil
}

// New connects to the bus, checks a notification server is there and starts
// listening for its button presses. Close stops it.
func New(o Options) (*Notifier, error) {
	if o.Settle == nil {
		return nil, errors.New("desktop notifier: no settle function")
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	if o.Open == nil {
		o.Open = xdgOpen
	}
	n := &Notifier{conn: o.Conn, settle: o.Settle, open: o.Open, log: o.Log, pending: map[uint32]shown{}, links: map[uint32]string{},
		shownFor: map[string][]uint32{}, done: make(chan struct{})}
	if n.conn == nil {
		c, err := dbus.ConnectSessionBus()
		if err != nil {
			return nil, fmt.Errorf("connecting to the session bus: %w", err)
		}
		n.conn, n.own = c, true
	}
	var has bool
	if err := n.conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, busName).Store(&has); err != nil || !has {
		n.Close()
		return nil, ErrNoServer
	}
	var caps []string
	if err := n.conn.Object(busName, busPath).Call(busIface+".GetCapabilities", 0).Store(&caps); err != nil {
		n.Close()
		return nil, fmt.Errorf("reading the notification server's capabilities: %w", err)
	}
	for _, c := range caps {
		if c == actionKey {
			n.actions = true
		}
	}
	if n.actions {
		for _, member := range []string{"ActionInvoked", "NotificationClosed"} {
			if err := n.conn.AddMatchSignal(dbus.WithMatchSender(busName), dbus.WithMatchObjectPath(busPath),
				dbus.WithMatchInterface(busIface), dbus.WithMatchMember(member)); err != nil {
				n.Close()
				return nil, fmt.Errorf("listening for notification buttons: %w", err)
			}
		}
		n.signals = make(chan *dbus.Signal, 16)
		n.conn.Signal(n.signals)
		go n.listen()
	}
	return n, nil
}

// SetSessions sets how the notifier learns whether a session's network is
// closed. Until it is set, no notification gets buttons.
func (n *Notifier) SetSessions(f Closed) {
	n.mu.Lock()
	n.closed = f
	n.mu.Unlock()
}

// Actions reports whether the server shows buttons.
func (n *Notifier) Actions() bool { return n.actions }

// Name implements notify.Notifier.
func (*Notifier) Name() string { return "desktop" }

// buttons reports whether r may get buttons: its session's network is closed.
func (n *Notifier) buttons(ctx context.Context, r notify.Request) bool {
	n.mu.Lock()
	closed := n.closed
	n.mu.Unlock()
	return n.actions && closed != nil && r.Agent.Session != "" && closed(ctx, r.Agent.Session)
}

// Notify implements notify.Notifier.
func (n *Notifier) Notify(ctx context.Context, r notify.Request) error {
	buttons := n.buttons(ctx, r)
	var actions []string
	if buttons {
		actions = append(actions, keyApprove, "Allow once")
		if r.Summary.Action.IsEgress() {
			actions = append(actions, keyAlways, "Always")
		}
		actions = append(actions, keyDeny, "Deny")
	}
	return n.show(ctx, r, "scrim approval: "+notify.Title(r), Body(r, buttons), actions)
}

// show shows one notification for approval r with actions, until r
// expires. With actions, a press settles r.
func (n *Notifier) show(ctx context.Context, r notify.Request, summary, body string, actions []string) error {
	timeout := int32(-1)
	if !r.ExpiresAt.IsZero() {
		ms := time.Until(r.ExpiresAt).Milliseconds()
		timeout = int32(max(1, min(ms, int64(1<<31-1))))
	}
	// Hold the lock across the call so a button pressed at once finds the
	// mapping.
	n.mu.Lock()
	defer n.mu.Unlock()
	id, err := n.call(ctx, summary, body, actions, timeout)
	if err != nil {
		return err
	}
	if len(actions) > 0 {
		n.pending[id] = shown{approvalID: r.ApprovalID, req: r}
	}
	if r.ApprovalID != "" {
		n.shownFor[r.ApprovalID] = append(n.shownFor[r.ApprovalID], id)
	}
	return nil
}

func (n *Notifier) call(ctx context.Context, summary, body string, actions []string, timeout int32) (uint32, error) {
	hints := map[string]dbus.Variant{
		"urgency":       dbus.MakeVariant(urgencyNormal),
		"desktop-entry": dbus.MakeVariant(appName),
	}
	if actions == nil {
		actions = []string{}
	}
	var id uint32
	err := n.conn.Object(busName, busPath).CallWithContext(ctx, busIface+".Notify", 0,
		appName, uint32(0), "dialog-password", summary, body, actions, hints, timeout).Store(&id)
	if err != nil {
		return 0, fmt.Errorf("desktop notification: %w", err)
	}
	return id, nil
}

// Notice implements notify.Noticer: a notification without buttons.
func (n *Notifier) Notice(ctx context.Context, no notify.Notice) error {
	_, err := n.call(ctx, escape(no.Title), escape(no.Body), nil, -1)
	return err
}

// Ask implements notify.Asker: the entry link as text and, where the server
// shows buttons, an Open button and a clickable notification that open it in
// the browser. It stays up until the link expires.
func (n *Notifier) Ask(ctx context.Context, a notify.Ask) error {
	if !webLink(a.URL) {
		return fmt.Errorf("desktop notification: the entry link is not an http URL")
	}
	var actions []string
	if n.actions {
		actions = []string{keyDefault, "Open", keyOpen, "Open"}
	}
	timeout := int32(-1)
	if !a.ExpiresAt.IsZero() {
		timeout = int32(max(1, min(time.Until(a.ExpiresAt).Milliseconds(), int64(1<<31-1))))
	}
	body := fmt.Sprintf("%s\n\nEnter it at %s\n(one-time link, expires %s)", a.Prompt, a.URL, a.ExpiresAt.Local().Format(time.Kitchen))
	n.mu.Lock()
	defer n.mu.Unlock()
	id, err := n.call(ctx, escape("scrim: agent "+a.Agent+" asks you for "+a.Ref), escape(body), actions, timeout)
	if err != nil {
		return err
	}
	if len(actions) > 0 {
		n.links[id] = a.URL
	}
	return nil
}

// webLink reports whether u is an http or https URL, the only kind Ask
// opens.
func webLink(u string) bool {
	p, err := url.Parse(u)
	return err == nil && (p.Scheme == "http" || p.Scheme == "https") && p.Host != ""
}

// xdgOpen opens u with the desktop's default browser.
func xdgOpen(u string) error {
	cmd := exec.Command("xdg-open", u)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// Withdraw implements notify.Withdrawer: it closes every notification shown
// for approvalID. It does not block; the bus calls run in the background.
func (n *Notifier) Withdraw(approvalID string) {
	n.mu.Lock()
	ids := n.shownFor[approvalID]
	delete(n.shownFor, approvalID)
	for _, id := range ids {
		delete(n.pending, id)
	}
	n.mu.Unlock()
	if len(ids) == 0 {
		return
	}
	go func() {
		for _, id := range ids {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			call := n.conn.Object(busName, busPath).CallWithContext(ctx, busIface+".CloseNotification", 0, id)
			cancel()
			if call.Err != nil {
				n.log.Debug("closing a desktop notification failed", "approval", approvalID, "err", call.Err)
			}
		}
	}()
}

// Body is the notification text: the approval's fields and, without
// buttons, the commands that decide it. Notification servers read a small
// markup subset, so the text is escaped.
func Body(r notify.Request, buttons bool) string {
	var b strings.Builder
	b.WriteString(notify.Text(r))
	if !buttons {
		fmt.Fprintf(&b, "\n\nscrim approve %s", r.ApprovalID)
		if r.Summary.Action.IsEgress() {
			fmt.Fprintf(&b, "\nscrim approve --always %s", r.ApprovalID)
		}
		fmt.Fprintf(&b, "\nscrim deny %s", r.ApprovalID)
	}
	return escape(b.String())
}

func escape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// listen settles approvals on button presses from the notification server.
func (n *Notifier) listen() {
	for {
		select {
		case <-n.done:
			return
		case sig, ok := <-n.signals:
			if !ok {
				return
			}
			n.handle(sig)
		}
	}
}

func (n *Notifier) handle(sig *dbus.Signal) {
	if sig == nil || sig.Path != busPath || len(sig.Body) < 2 {
		return
	}
	id, ok := sig.Body[0].(uint32)
	if !ok {
		return
	}
	if !n.fromServer(sig.Sender) {
		n.log.Warn("ignored a desktop notification signal from a bus client that is not the notification server", "sender", sig.Sender)
		return
	}
	n.mu.Lock()
	sh, found := n.pending[id]
	delete(n.pending, id)
	link, isLink := n.links[id]
	delete(n.links, id)
	n.mu.Unlock()
	if isLink {
		n.openLink(sig, link)
		return
	}
	if !found {
		return
	}
	switch sig.Name {
	case busIface + ".NotificationClosed":
		return
	case busIface + ".ActionInvoked":
	default:
		return
	}
	key, _ := sig.Body[1].(string)
	var approve, always bool
	switch key {
	case keyApprove:
		approve = true
	case keyAlways:
		approve, always = true, true
	case keyDeny:
	default:
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := n.settle(ctx, sh.approvalID, approve, always); err != nil {
		n.log.Warn("settling an approval from a desktop notification failed", "approval", sh.approvalID, "err", err)
		n.failed(ctx, sh, err)
	}
}

// openLink opens an entry link when its notification was clicked or its
// Open button pressed; a closed notification just forgets it.
func (n *Notifier) openLink(sig *dbus.Signal, link string) {
	if sig.Name != busIface+".ActionInvoked" {
		return
	}
	if key, _ := sig.Body[1].(string); key != keyDefault && key != keyOpen {
		return
	}
	if err := n.open(link); err != nil {
		// The error names the opener, not the link: the link is a credential.
		n.log.Warn("opening an entry link from a desktop notification failed", "err", err)
	}
}

// failed shows why a press did not settle the approval. Always that can
// leave no grant leaves the approval pending: it is shown again with the
// buttons that still work. Anything else gets a short notice.
func (n *Notifier) failed(ctx context.Context, sh shown, err error) {
	r := sh.req
	var show error
	switch {
	case errors.Is(err, approval.ErrAlwaysNoGrant):
		body := escape("Always cannot leave a lasting grant for this request ("+err.Error()+"). Allow it once or deny it.\n\n") +
			Body(r, true)
		show = n.show(ctx, r, "scrim approval: "+notify.Title(r), body, []string{keyApprove, "Allow once", keyDeny, "Deny"})
	case errors.Is(err, approval.ErrExpired):
		show = n.info(ctx, r, "approval "+r.ApprovalID+" expired before your answer arrived; the request was refused")
	case errors.Is(err, approval.ErrSettled):
		show = n.info(ctx, r, "approval "+r.ApprovalID+" was already decided, or every request waiting on it went away")
	case errors.Is(err, breakglass.ErrActive):
		show = n.info(ctx, r, "approval "+r.ApprovalID+" cannot be allowed: break-glass deny-all is active")
	default:
		show = n.info(ctx, r, "approval "+r.ApprovalID+" was not settled: "+err.Error())
	}
	if show != nil {
		n.log.Warn("showing why a desktop button press failed", "approval", r.ApprovalID, "err", show)
	}
}

// info shows a short notice about approval r, without buttons.
func (n *Notifier) info(ctx context.Context, r notify.Request, text string) error {
	_, err := n.call(ctx, escape("scrim: "+notify.Title(r)), escape(text), nil, noticeTimeout)
	return err
}

// fromServer reports whether sender is the unique name that owns the
// notification server's name now.
func (n *Notifier) fromServer(sender string) bool {
	var owner string
	if err := n.conn.BusObject().Call("org.freedesktop.DBus.GetNameOwner", 0, busName).Store(&owner); err != nil {
		return false
	}
	return sender != "" && sender == owner
}

// Close stops listening and closes a bus connection New opened.
func (n *Notifier) Close() {
	n.stop.Do(func() {
		close(n.done)
		if n.signals != nil {
			n.conn.RemoveSignal(n.signals)
		}
		if n.own && n.conn != nil {
			_ = n.conn.Close()
		}
	})
}
