// SPDX-License-Identifier: AGPL-3.0-only

package notify_test

import (
	"context"
	"errors"
	"testing"

	"github.com/heliopsy/scrim/internal/notify"
)

func TestMulti(t *testing.T) {
	ok := &notify.Recorder{NotifierName: "ntfy"}
	bad := &notify.Recorder{NotifierName: "telegram", Fail: errors.New("down")}
	req := notify.Request{ApprovalID: "ap1", Reason: "push"}
	if err := (notify.Multi{ok, bad}).Notify(context.Background(), req); err != nil {
		t.Fatalf("one working notifier must be enough: %v", err)
	}
	if len(ok.Sent()) != 1 || ok.Sent()[0].ApprovalID != "ap1" {
		t.Fatal("not delivered")
	}
	if err := (notify.Multi{bad}).Notify(context.Background(), req); err == nil {
		t.Fatal("all notifiers failing must be an error")
	}
	if err := (notify.Multi{}).Notify(context.Background(), req); err == nil {
		t.Fatal("no notifier must be an error")
	}
}

// approvalOnly is a notifier that does not show notices.
type approvalOnly struct{}

func (approvalOnly) Name() string                                 { return "approval-only" }
func (approvalOnly) Notify(context.Context, notify.Request) error { return nil }

// downNoticer shows no notice: its channel is down.
type downNoticer struct{ approvalOnly }

func (downNoticer) Notice(context.Context, notify.Notice) error { return errors.New("down") }

func TestMultiNotice(t *testing.T) {
	ok := &notify.Recorder{NotifierName: "desktop"}
	bad := downNoticer{}
	n := notify.Notice{Title: "guard degraded", Body: "sent with 70 repairs"}
	if err := (notify.Multi{approvalOnly{}, ok, bad}).Notice(context.Background(), n); err != nil {
		t.Fatalf("one working noticer must be enough: %v", err)
	}
	if got := ok.Notices(); len(got) != 1 || got[0].Title != n.Title || got[0].Body != n.Body {
		t.Fatalf("notices = %+v", got)
	}
	if len(ok.Sent()) != 0 {
		t.Fatal("a notice is not an approval")
	}
	if err := (notify.Multi{bad}).Notice(context.Background(), n); err == nil {
		t.Fatal("all noticers failing must be an error")
	}
	if err := (notify.Multi{approvalOnly{}}).Notice(context.Background(), n); !errors.Is(err, notify.ErrNoNoticer) {
		t.Fatalf("no noticer: %v", err)
	}
}
