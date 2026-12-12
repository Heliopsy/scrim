// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/audit"
	"github.com/heliopsy/scrim/internal/breakglass"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/grant"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/notify"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/state"
	"github.com/heliopsy/scrim/internal/state/sqlite"
	"github.com/heliopsy/scrim/internal/stores"
)

// sessionRig is an admin API over SQLite whose socket reports the peer's
// credentials, with one scrim run session of this user ("mine") and one of
// another user ("theirs").
type sessionRig struct {
	svc  *approval.Service
	addr string
}

func newSessionRig(t *testing.T) *sessionRig {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "state.db"), sqlite.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	bg, err := breakglass.New(ctx, st, false)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := approval.New(approval.Options{State: st, Signer: approval.RandomSigner(), BreakGlass: bg,
		Notifiers: []notify.Notifier{&notify.Recorder{}}, Timeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Getuid()) //nolint:gosec // uids fit in 32 bits
	now := time.Now()
	for _, s := range []state.Session{
		{ID: "mine", Agent: policy.Agent{ID: "me", Kind: policy.IdentitySession, Session: "mine"}, UID: uid, TokenHash: "h1",
			CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: "theirs", Agent: policy.Agent{ID: "them", Kind: policy.IdentitySession, Session: "theirs"}, UID: uid + 1, TokenHash: "h2",
			CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
	} {
		if err := state.Apply(ctx, st, func(tx state.Tx) (state.Change, error) {
			return state.Change{Audit: audit.Entry{Time: now, Action: "session.created", Actor: "test", Subject: s.ID}}, tx.CreateSession(ctx, &s)
		}); err != nil {
			t.Fatal(err)
		}
	}
	h := approval.AdminHandler(svc, grant.NewService(st, bg), bg, func(*http.Request) (string, bool) { return "alice", true })
	sock := filepath.Join(t.TempDir(), "admin.sock")
	ln, err := netListenUnix(sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h, ReadHeaderTimeout: time.Second, ConnContext: localapi.ConnContext}}
	srv.Start()
	t.Cleanup(srv.Close)
	return &sessionRig{svc: svc, addr: "unix:" + sock}
}

func (r *sessionRig) ask(t *testing.T, session, port string) *state.Approval {
	t.Helper()
	agent := map[string]string{"mine": "me", "theirs": "them"}[session]
	a, err := r.svc.Create(context.Background(), approval.Request{
		Policy: policy.Request{Agent: policy.Agent{ID: agent, Kind: policy.IdentitySession, Session: session}, Action: policy.ActionEgressRaw,
			Ref: stores.MustParseRef("connection://github.com:" + port), Host: "github.com"},
		Decision: policy.Decision{Effect: policy.Ask, Rule: "default"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (r *sessionRig) status(t *testing.T, id string) state.ApprovalStatus {
	t.Helper()
	a, err := r.svc.Get(context.Background(), id, "")
	if err != nil {
		t.Fatal(err)
	}
	return a.Status
}

// TestApproveLatestPicksTheNewestOwnApproval covers "Deciding the latest
// approval": the newest pending approval of the caller's own sessions, not
// another user's.
func TestApproveLatestPicksTheNewestOwnApproval(t *testing.T) {
	r := newSessionRig(t)
	older := r.ask(t, "mine", "22")
	time.Sleep(5 * time.Millisecond)
	newer := r.ask(t, "mine", "2222")
	time.Sleep(5 * time.Millisecond)
	other := r.ask(t, "theirs", "22")

	code, out, errb := runAdmin(t, r.addr, "approve", "--latest", "--always")
	if code != 0 {
		t.Fatalf("approve --latest: %d %s", code, errb)
	}
	if !strings.Contains(out, newer.ID) || !strings.Contains(out, "github.com:2222") {
		t.Fatalf("output does not say what was approved: %q", out)
	}
	if r.status(t, newer.ID) != state.ApprovalApproved || r.status(t, older.ID) != state.ApprovalPending ||
		r.status(t, other.ID) != state.ApprovalPending {
		t.Fatal("approve --latest decided the wrong approval")
	}
	if code, _, _ := runAdmin(t, r.addr, "deny", "--latest"); code != 0 || r.status(t, older.ID) != state.ApprovalDenied {
		t.Fatalf("deny --latest: %d %s", code, r.status(t, older.ID))
	}
	if code, _, errb := runAdmin(t, r.addr, "deny", "--latest"); code == 0 || !strings.Contains(errb, "no pending approval") {
		t.Fatalf("deny --latest with none left: %d %q", code, errb)
	}
	if code, _, _ := runAdmin(t, r.addr, "approve", "--latest", other.ID); code == 0 {
		t.Fatal("an id and --latest together were accepted")
	}
}

// lockedBuffer is a bytes.Buffer safe for one writer and one reader.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestApprovalsWatchPrompts covers "Answering approvals from a terminal":
// watch shows each new approval of the caller's sessions and decides it
// with the answer typed in its own terminal.
func TestApprovalsWatchPrompts(t *testing.T) {
	r := newSessionRig(t)
	first := r.ask(t, "mine", "22")
	r.ask(t, "theirs", "22")
	var out lockedBuffer
	e := &Env{Stdin: strings.NewReader("a\nn\n"), Stdout: &out, Stderr: &out, Environ: []string{"SCRIM_ADMIN_URL=" + r.addr},
		Registry: config.Default}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- Run(ctx, e, []string{"approvals", "watch", "--interval", "20ms"}) }()

	deadline := time.Now().Add(5 * time.Second)
	for r.status(t, first.ID) == state.ApprovalPending && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r.status(t, first.ID) != state.ApprovalApproved {
		t.Fatalf("first approval: %s; output %q", r.status(t, first.ID), out.String())
	}
	second := r.ask(t, "mine", "443")
	for r.status(t, second.ID) == state.ApprovalPending && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if r.status(t, second.ID) != state.ApprovalDenied {
		t.Fatalf("second approval: %s; output %q", r.status(t, second.ID), out.String())
	}
	cancel()
	<-done
	got := out.String()
	if strings.Contains(got, "them") {
		t.Fatalf("watch showed another user's approval: %q", got)
	}
	for _, want := range []string{first.ID, "github.com:22", "[a]lways", "without expiry", second.ID} {
		if !strings.Contains(got, want) {
			t.Fatalf("output lacks %q: %q", want, got)
		}
	}
}

// TestApprovalsWatchWithoutPrompt prints the commands instead of asking.
func TestApprovalsWatchWithoutPrompt(t *testing.T) {
	r := newSessionRig(t)
	a := r.ask(t, "mine", "22")
	var out lockedBuffer
	e := &Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &out, Environ: []string{"SCRIM_ADMIN_URL=" + r.addr},
		Registry: config.Default}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if code := Run(ctx, e, []string{"approvals", "watch", "--no-prompt", "--interval", "20ms"}); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "scrim approve --always "+a.ID) || r.status(t, a.ID) != state.ApprovalPending {
		t.Fatalf("output %q", out.String())
	}
}
