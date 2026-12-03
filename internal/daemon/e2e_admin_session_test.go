// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/approval"
	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/run"
	"github.com/heliopsy/scrim/internal/state"
)

// envAdminAgent runs the test binary as the agent of
// TestRunSessionCannotUseAdminAPI (see adminAgent).
const envAdminAgent = "SCRIM_DAEMON_TEST_ADMIN_AGENT"

// adminAgent is an agent that tries to act as the operator: it approves
// its own pending approval on the admin socket (by its absolute path, from
// TEST_ADMIN_SOCKET), asks the admin API for the daemon, and asks the agent
// API for scrim's own files and a new session without its token. It then
// starts a child that drops SCRIM_SESSION_TOKEN and tries the same. Each
// prints one line of results; nothing it prints is secret.
func adminAgent() int {
	who := os.Getenv(envAdminAgent)
	sock, id, info := os.Getenv("TEST_ADMIN_SOCKET"), os.Getenv("TEST_APPROVAL_ID"), os.Getenv("TEST_INFO_FILE")
	api := os.Getenv(localapi.EnvSocket)
	results := []string{who,
		"approve=" + unixCall(sock, http.MethodPost, "/v1/approvals/"+id+"/approve"),
		"daemon=" + unixCall(sock, http.MethodGet, "/v1/daemon"),
		"own-paths=" + unixCall(api, http.MethodGet, "/v1/own-paths"),
		"mint=" + unixCall(api, http.MethodPost, "/v1/sessions"),
		"info=" + readState(info),
	}
	fmt.Println(strings.Join(results, " "))
	if who != "agent" {
		return 0
	}
	cmd := exec.Command(os.Args[0]) //nolint:gosec // the test binary itself
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); k != localapi.EnvToken && k != envAdminAgent {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, envAdminAgent+"=child-without-token")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Println("child failed:", err)
		return 3
	}
	return 0
}

// unixCall makes a request without credentials on a Unix socket and
// returns the status code, or "unreachable" when the socket cannot be
// dialled.
func unixCall(sock, method, path string) string {
	if sock == "" {
		return "no-socket"
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	req, err := http.NewRequestWithContext(context.Background(), method, "http://scrim"+path, nil)
	if err != nil {
		return "bad-request"
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Body = io.NopCloser(strings.NewReader("{}"))
		req.ContentLength = 2
	}
	resp, err := c.Do(req)
	if err != nil {
		return "unreachable"
	}
	_ = resp.Body.Close()
	return fmt.Sprint(resp.StatusCode)
}

// readState says whether path reads as a file with content. A file the
// namespace view hides reads as empty or not at all.
func readState(path string) string {
	b, err := os.ReadFile(path) //nolint:gosec // the test's own path
	switch {
	case err != nil:
		return "unreadable"
	case len(bytes.TrimSpace(b)) == 0:
		return "empty"
	default:
		return "readable"
	}
}

// leaseInstance adapts a Lease to scrim run, as the CLI does.
type leaseInstance struct{ l *Lease }

func (i leaseInstance) Endpoints() run.Endpoints {
	ep := i.l.Endpoints()
	return run.Endpoints{APISocket: ep.APISocket, LLMBaseURL: ep.LLMBaseURL, Routes: ep.Routes,
		ForwardProxy: ep.ForwardProxy, CACertPEM: ep.CACertPEM, Bypass: ep.Bypass, UpstreamProxy: ep.UpstreamProxy,
		AdminSocket: ep.AdminSocket, InfoFile: ep.InfoFile}
}
func (i leaseInstance) Ready(ctx context.Context) error   { return i.l.Ready(ctx) }
func (i leaseInstance) Release(ctx context.Context) error { return i.l.Release(ctx) }

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *lockedBuf) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

// TestRunSessionCannotUseAdminAPI: an agent started by `scrim run` against
// this user's daemon (the user install) runs as the operator's user, yet
// neither it nor a child that drops its session token can approve its own
// pending approval on the admin socket, read the daemon's info there, list
// scrim's own files or mint a session. The approval stays pending, and the
// same approval is approved from this process once the session ended: an
// ordinary terminal outside any session is still the operator.
//
// With the view off and an open network only the daemon's check stands in
// the way (the requests reach it and are refused, 401/403); the namespace
// view and run.network: proxy-only also keep the socket out of reach.
func TestRunSessionCannotUseAdminAPI(t *testing.T) {
	for _, tc := range []struct {
		name    string
		view    string
		network string
		// approve is the admin API's answer the agent must see.
		approve string
	}{
		{"view-off", fsview.ModeOff, run.NetworkOpen, "401"},
		{"namespace-view", fsview.ModeNamespace, run.NetworkOpen, "unreachable"},
		{"proxy-only", fsview.ModeOff, run.NetworkProxyOnly, "unreachable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.view == fsview.ModeNamespace || tc.network == run.NetworkProxyOnly {
				requireNamespaces(t, tc.network == run.NetworkProxyOnly)
			}
			h := newHarness(t, seed(t, "tok-"))
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()

			// This user's daemon, as `scrim install --user` runs it.
			svc, err := Acquire(ctx, h.opts)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = svc.Release(context.Background()) }()
			apps := svc.own.app.PolicyParts.Approvals
			a, err := apps.Create(ctx, approval.Request{
				Policy:   policy.Request{Agent: policy.Agent{ID: "dev"}, Action: policy.ActionRead},
				Decision: policy.Decision{Rule: "ask-test", Reason: "held for the operator"},
				Timeout:  5 * time.Minute,
			})
			if err != nil {
				t.Fatal(err)
			}

			// scrim run finds it as a shared daemon.
			l, err := Acquire(ctx, h.opts)
			if err != nil {
				t.Fatal(err)
			}
			if !l.Shared() {
				t.Fatal("scrim run started a second daemon")
			}
			ep := l.Endpoints()
			if ep.AdminSocket != h.admin || ep.InfoFile == "" {
				t.Fatalf("lease endpoints: admin socket %q, info file %q", ep.AdminSocket, ep.InfoFile)
			}
			home := t.TempDir()
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			var out, errb lockedBuf
			err = run.Run(ctx, run.Options{
				Command: []string{exe},
				Environ: []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, envAdminAgent + "=agent",
					"TEST_ADMIN_SOCKET=" + h.admin, "TEST_APPROVAL_ID=" + a.ID, "TEST_INFO_FILE=" + ep.InfoFile},
				Daemon: run.Fixed{Instance: leaseInstance{l}}, Stdout: &out, Stderr: &errb, RuntimeDir: t.TempDir(),
				FSView:  run.FSViewOptions{Mode: tc.view, PasswdHome: home},
				Network: run.NetworkOptions{Mode: tc.network},
			})
			if err != nil {
				t.Fatalf("scrim run: %v\nstdout: %s\nstderr: %s", err, out.String(), errb.String())
			}
			got := out.String()
			t.Logf("agent saw:\n%s", got)
			for _, who := range []string{"agent", "child-without-token"} {
				line := lineOf(got, who+" ")
				if line == "" {
					t.Fatalf("no report from the %s:\n%s", who, got)
				}
				for _, want := range []string{"approve=" + tc.approve, "own-paths=403", "mint=403"} {
					if !strings.Contains(line, want) {
						t.Errorf("%s: want %s in %q", who, want, line)
					}
				}
				if strings.Contains(line, "daemon=200") {
					t.Errorf("%s read the daemon's info on the admin API: %q", who, line)
				}
				if tc.view == fsview.ModeNamespace && strings.Contains(line, "info=readable") {
					t.Errorf("%s: the daemon info file is not hidden by the namespace view: %q", who, line)
				}
			}

			got1, err := apps.Get(ctx, a.ID, "")
			if err != nil {
				t.Fatal(err)
			}
			if got1.Status != state.ApprovalPending {
				t.Fatalf("approval is %s after the session tried to approve it", got1.Status)
			}
			if tc.approve == "401" && !strings.Contains(h.logs.String(), "refused an admin request from a process of a scrim run session") {
				t.Errorf("the refusal was not logged:\n%s", h.logs.String())
			}

			// The session has ended: this process, an ordinary terminal
			// now, is the operator again.
			c, err := approval.NewClient("unix:" + h.admin)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Decide(ctx, a.ID, true, 0, "approved from a terminal"); err != nil {
				t.Fatalf("operator outside any session: %v", err)
			}
			if got2, _ := apps.Get(ctx, a.ID, ""); got2 == nil || got2.Status != state.ApprovalApproved {
				t.Fatalf("approval after the operator approved: %+v", got2)
			}
		})
	}
}

func lineOf(out, prefix string) string {
	for l := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

// requireNamespaces skips without user (and, with network, network)
// namespaces, unless SCRIM_TEST_REQUIRE_USERNS=1.
func requireNamespaces(t *testing.T, network bool) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("namespaces are Linux only")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	a := fsview.Probe(context.Background(), exe)
	if network && a.Namespace {
		a = fsview.ProbeNetwork(context.Background(), exe)
	}
	if a.Namespace {
		return
	}
	if os.Getenv("SCRIM_TEST_REQUIRE_USERNS") == "1" {
		t.Fatal(errors.New(a.Reason))
	}
	t.Skipf("namespaces unavailable: %s", a.Reason)
}
