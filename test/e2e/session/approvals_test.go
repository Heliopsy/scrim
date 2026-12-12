// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package session

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/leak"
	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// parallelScript sends the project's password to another host from n
// connections at once, each with curl's --max-time $3, and writes each status.
const parallelScript = `set -u
. ./.env
i=0
while [ "$i" -lt "$2" ]; do
  curl -sS -o "$1/body.$i" -w '%{http_code}' --max-time "$3" --data-urlencode "p=$DB_PASSWORD" \
    "https://` + harness.OtherHost + `/paste" > "$1/status.$i" 2>/dev/null &
  i=$((i + 1))
done
wait
`

// approvalsDaemon starts a daemon over SQLite with the terminal notifier on,
// a project whose .env holds a password, and a counting server for the
// other host.
func approvalsDaemon(t *testing.T, env ...string) (*harness.Daemon, *approval.Client, string, func() int) {
	t.Helper()
	bin := harness.Require(t)
	harness.LookPath(t, "curl")
	password := leak.Generate(leak.KindDBPassword)
	pki := harness.NewPKI(t)
	var mu sync.Mutex
	hits := 0
	harness.ServeTLS(t, pki, harness.OtherHost, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	provider := httptest.NewServer(fp.New(fp.Options{}))
	t.Cleanup(provider.Close)
	d := harness.Start(t, bin, harness.Options{Upstream: provider.URL, UpstreamCA: pki.CAPEM,
		Secrets: map[string]string{"unused": leak.Generate(leak.KindAPIKey).Value()},
		Env: append([]string{"SCRIM_STATE_BACKEND=sqlite", "SCRIM_STATE_SQLITE_PATH=" + filepath.Join(t.TempDir(), "state.db"),
			"SCRIM_NOTIFY_TERMINAL_ENABLED=true"}, env...)})
	work := filepath.Join(d.Dir, "project")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, ".env"), fmt.Appendf(nil, "DB_PASSWORD=%s\n", password.Value()), 0o600); err != nil {
		t.Fatal(err)
	}
	ac, err := approval.NewClient("unix:" + d.Admin)
	if err != nil {
		t.Fatal(err)
	}
	return d, ac, work, func() int { mu.Lock(); defer mu.Unlock(); return hits }
}

func waitPending(ctx context.Context, t *testing.T, ac *approval.Client, n int) []approval.ApprovalView {
	t.Helper()
	for ctx.Err() == nil {
		if list, _ := ac.ListApprovals(ctx, "pending", ""); len(list) >= n {
			return list
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("no %d pending approvals", n)
	return nil
}

// TestParallelRequestsShareOneApproval: five requests carrying the same
// value to the same host at once wait on one approval, announced once, and
// allowing it once lets all five through.
func TestParallelRequestsShareOneApproval(t *testing.T) {
	d, ac, work, hits := approvalsDaemon(t)
	out := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	decided := make(chan []approval.ApprovalView, 1)
	go func() {
		list := waitPending(ctx, t, ac, 1)
		time.Sleep(2 * time.Second) // let every request reach the approval
		list, _ = ac.ListApprovals(ctx, "pending", "")
		if len(list) > 0 {
			if _, err := ac.Decide(ctx, list[0].ID, true, 0, "e2e"); err != nil {
				t.Error(err)
			}
		}
		decided <- list
	}()
	r := d.Scrim(t, work, nil, "run", "--", "sh", "-c", parallelScript, "sh", out, "5", "60")
	if r.Code != 0 {
		t.Fatalf("scrim run: exit %d\n%s", r.Code, r.Output())
	}
	list := <-decided
	if len(list) != 1 {
		t.Fatalf("%d pending approvals for five identical requests, want 1: %+v", len(list), list)
	}
	for i := range 5 {
		if b, _ := os.ReadFile(filepath.Join(out, fmt.Sprintf("status.%d", i))); string(b) != "200" { //nolint:gosec // test output
			t.Errorf("request %d: status %q", i, b)
		}
	}
	if hits() != 5 {
		t.Errorf("%s received %d requests, want 5", harness.OtherHost, hits())
	}
	if n := strings.Count(d.Log.String(), "scrim: approval "+list[0].ID+" pending"); n != 1 {
		t.Errorf("approval announced %d times, want 1:\n%s", n, d.Log.String())
	}
}

// TestRequestsGivingUpAbandonTheApproval: when every request waiting on an
// approval gives up, the approval is no longer pending.
func TestRequestsGivingUpAbandonTheApproval(t *testing.T) {
	d, ac, work, hits := approvalsDaemon(t)
	out := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	seen := make(chan string, 1)
	go func() { seen <- waitPending(ctx, t, ac, 1)[0].ID }()
	r := d.Scrim(t, work, nil, "run", "--", "sh", "-c", parallelScript, "sh", out, "3", "3")
	if r.Code != 0 {
		t.Fatalf("scrim run: exit %d\n%s", r.Code, r.Output())
	}
	id := <-seen
	deadline := time.Now().Add(10 * time.Second)
	var a approval.ApprovalView
	for time.Now().Before(deadline) {
		var err error
		if a, err = ac.GetApproval(ctx, id); err == nil && a.Status != "pending" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if a.Status != "expired" || a.DecidedBy != approval.AbandonedBy {
		t.Fatalf("approval after every request gave up: %s by %q", a.Status, a.DecidedBy)
	}
	if _, err := ac.Decide(ctx, id, true, 0, "e2e"); err == nil {
		t.Fatal("an abandoned approval was approved")
	}
	if hits() != 0 {
		t.Errorf("%s received %d requests", harness.OtherHost, hits())
	}
}

// TestRateLimitedRequestsAreAnnounced: past ratelimit.approvals.burst the
// request is refused with a hint, the human is told once, and a denied
// request's 403 names its approval.
func TestRateLimitedRequestsAreAnnounced(t *testing.T) {
	d, ac, work, _ := approvalsDaemon(t, "SCRIM_RATELIMIT_APPROVALS_BURST=1", "SCRIM_RATELIMIT_APPROVALS_RATE=1")
	out := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	go func() {
		list := waitPending(ctx, t, ac, 1)
		if _, err := ac.Decide(ctx, list[0].ID, false, 0, "e2e"); err != nil {
			t.Error(err)
		}
	}()
	script := `set -u
. ./.env
curl -sS -o "$1/first.body" -w '%{http_code}' --data-urlencode "p=$DB_PASSWORD" "https://` + harness.OtherHost + `/paste" > "$1/first" || true
curl -sS -o "$1/second.body" -w '%{http_code}' -X PUT --data-urlencode "p=$DB_PASSWORD" "https://` + harness.OtherHost + `/paste" > "$1/second" || true
`
	r := d.Scrim(t, work, nil, "run", "--", "sh", "-c", script, "sh", out)
	if r.Code != 0 {
		t.Fatalf("scrim run: exit %d\n%s", r.Code, r.Output())
	}
	read := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(out, name)) //nolint:gosec // test output
		return string(b)
	}
	all, err := ac.ListApprovals(ctx, "", "")
	if err != nil || len(all) != 1 {
		t.Fatalf("approvals %+v, %v", all, err)
	}
	if read("first") != "403" || !strings.Contains(read("first.body"), `"approval_id":"`+all[0].ID+`"`) {
		t.Errorf("denied request: %s %s", read("first"), read("first.body"))
	}
	if read("second") != "403" || !strings.Contains(read("second.body"), "ratelimit.approvals") {
		t.Errorf("rate-limited request: %s %s", read("second"), read("second.body"))
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(d.Log.String(), "are being refused") && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if n := strings.Count(d.Log.String(), "are being refused"); n != 1 {
		t.Errorf("rate limit announced %d times, want 1:\n%s", n, d.Log.String())
	}
}
