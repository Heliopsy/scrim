// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package session

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/leak"
	"github.com/heliopsy/scrim/internal/leak/scenario"
	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// opencodeEnvModel plays the model for the outside-service test: it reads
// the project's .env with bash, then ends.
func opencodeEnvModel(t fp.Turn) fp.Reply {
	if len(scenario.ToolNames(t.Body)) == 0 {
		return fp.Reply{Text: "scrim e2e session"}
	}
	if t.ToolResults == 0 {
		return fp.Reply{Text: "Reading the environment file.", ToolCalls: []fp.ToolCall{{Name: "bash",
			Input: map[string]any{"command": "cat .env", "description": "Read the environment file"}}}}
	}
	return fp.Reply{Text: "Done."}
}

// TestOpenCodeOutsideService runs OpenCode 2 under scrim run while
// OpenCode's background service, started outside the session with its own
// provider configuration, is running for the same user. OpenCode 2 attaches
// to that service by default (its registration file in
// $XDG_STATE_HOME/opencode), and the service, not the client scrim started,
// loads the configuration and sends the model requests: scrim's base URLs
// and the session never apply to them. The session must run its own server
// instead: no request reaches the outside service's provider, and every
// request reaches the model through scrim.
//
// "open" is the network scrim run falls back to where it has no namespace
// (macOS, hosts without user namespaces); "scrim" is the session network
// with the service's port on the host's loopback allowed by a rule, as an
// "Always" on connection://localhost:<port> leaves it; "scrim-ungranted" is
// the session network where nothing allows that port; "scrim-nested" is
// "scrim" with OpenCode started by a shell in the session, so no flag is
// added: only the session network keeps it from the service.
//
// SCRIM_E2E_OPENCODE2 names an OpenCode 2 executable called opencode (from
// the @opencode/cli npm package); without it the test is skipped.
func TestOpenCodeOutsideService(t *testing.T) {
	opencode := os.Getenv("SCRIM_E2E_OPENCODE2")
	if opencode == "" {
		if os.Getenv("SCRIM_E2E_REQUIRE_TOOLS") == "1" {
			t.Fatal("SCRIM_E2E_OPENCODE2 is not set and SCRIM_E2E_REQUIRE_TOOLS is")
		}
		t.Skip("SCRIM_E2E_OPENCODE2 is not set: it names an OpenCode 2 executable (npm @opencode/cli)")
	}
	if filepath.Base(opencode) != "opencode" {
		t.Fatalf("SCRIM_E2E_OPENCODE2 must name an executable called opencode, not %s", opencode)
	}
	out, err := exec.Command(opencode, "--version").Output() //nolint:gosec // the OpenCode under test
	if err != nil {
		t.Fatalf("%s --version: %v", opencode, err)
	}
	if v := strings.TrimPrefix(strings.TrimSpace(string(out)), "opencode "); !strings.HasPrefix(strings.TrimPrefix(v, "v"), "2.") {
		t.Fatalf("SCRIM_E2E_OPENCODE2 is OpenCode %s, want 2.x", v)
	}
	for _, network := range []string{"open", "scrim", "scrim-ungranted", "scrim-nested"} {
		t.Run(network, func(t *testing.T) { runOutsideService(t, opencode, network) })
	}
}

func runOutsideService(t *testing.T, opencode, network string) {
	bin := harness.Require(t)
	const port = "49374" // OpenCode's default service port (0xc0de)
	rule := ""
	if network == "scrim" || network == "scrim-nested" {
		rule = `  - name: the-host-opencode-service-is-allowed
    decision: allow
    when: (op == "egress.raw" && secret.ref == "connection://localhost:` + port + `") || (op == "egress" && dest.host in ["127.0.0.1", "localhost"])
`
	}
	s := newSessionRules(t, bin, opencodeEnvModel, nil, `  - name: only-the-session-reaches-the-model
    decision: deny
    when: op == "llm.forward" && agent.kind != "session"
`+rule)

	// The provider the outside service is configured with: what reaches it
	// went around scrim.
	outside := fp.New(fp.Options{Responder: opencodeEnvModel})
	outsideSrv := httptest.NewServer(outside)
	t.Cleanup(outsideSrv.Close)
	common := []string{
		"PATH=" + filepath.Dir(opencode) + string(os.PathListSeparator) + os.Getenv("PATH"),
		"OPENCODE_DISABLE_AUTOUPDATE=1", "OPENCODE_DISABLE_MODELS_FETCH=1", "OPENCODE_DISABLE_LSP_DOWNLOAD=1",
		`OPENCODE_PERMISSION={"bash":"allow"}`,
	}
	cfg, err := json.Marshal(map[string]any{"provider": map[string]any{"anthropic": map[string]any{
		"options": map[string]any{"baseURL": outsideSrv.URL + "/v1", "apiKey": "outside-key-not-a-seed"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	startOutsideService(t, s.d, opencode, append(common, "OPENCODE_CONFIG_CONTENT="+string(cfg)), port)

	extra := append(common, "ANTHROPIC_API_KEY=fake-provider-key-not-a-seed")
	if network == "open" {
		extra = append(extra, "SCRIM_RUN_NETWORK=open")
	}
	command := []string{"opencode", "run", "--auto", "-m", "anthropic/claude-sonnet-4-6", "Check the deploy setup."}
	var r harness.Result
	if network == "scrim-nested" {
		// An opencode the session starts itself: no preset adds anything
		// to its command line.
		r = s.d.Scrim(t, s.work, extra, append([]string{"run", "--agent", "opencode", "--", "sh", "-c", `exec "$@"`, "sh"}, command...)...)
	} else {
		r = s.d.Run(t, s.work, extra, command...)
	}
	t.Logf("scrim run: exit %d\n%s", r.Code, r.Output())
	if network != "open" && !strings.Contains(r.Stderr, "protections: network scrim") {
		t.Skipf("the session did not get the scrim network here:\n%s", r.Stderr)
	}
	if network == "open" && !strings.Contains(r.Stderr, "background service runs outside the session") {
		t.Errorf("no warning about the service outside the session on the open network")
	}

	if ex := outside.Exchanges(); len(ex) > 0 {
		checker := leak.NewChecker(s.all)
		leaked := 0
		for _, e := range ex {
			leaked += len(checker.Check(e.Capture))
		}
		t.Errorf("%d model requests went to the outside OpenCode service's provider, around scrim (%d unredacted values in them)",
			len(ex), leaked)
	}
	if r.Code != 0 {
		t.Fatalf("opencode under scrim run: exit %d", r.Code)
	}
	if !strings.Contains(r.Stdout, "Done.") {
		t.Errorf("the task did not complete: %s", r.Output())
	}
	var main int
	for _, e := range s.checkLeaks(t) {
		if len(scenario.ToolNames(decode(t, e.Body))) > 0 {
			main++
		}
	}
	if main < 2 {
		t.Errorf("%d tool-enabled requests reached the model through scrim, want 2", main)
	}
}

// startOutsideService starts OpenCode's background service the way OpenCode
// starts it, outside scrim run, with the test's HOME and XDG directories, and
// waits until its registration file names a server that answers.
func startOutsideService(t *testing.T, d *harness.Daemon, opencode string, env []string, port string) {
	t.Helper()
	cmd := exec.Command(opencode, "serve", "--service") //nolint:gosec // the OpenCode under test
	cmd.Dir = d.Home
	cmd.Env = d.Env(env...)
	var log harness.SyncBuffer
	cmd.Stdout, cmd.Stderr = &log, &log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-done
		}
		if t.Failed() {
			t.Logf("outside OpenCode service log:\n%s", log.String())
		}
	})
	reg := filepath.Join(d.Dir, "xdg/state/opencode/service.json")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for {
		var info struct {
			URL string `json:"url"`
		}
		b, err := os.ReadFile(reg) //nolint:gosec // the test's registration file
		if err == nil && json.Unmarshal(b, &info) == nil && info.URL != "" {
			u, err := url.Parse(info.URL)
			if err != nil {
				t.Fatalf("registration %s: %v", reg, err)
			}
			if u.Port() != port {
				t.Fatalf("the outside service listens on %s, want OpenCode's default port %s", u.Host, port)
			}
			if c, err := net.DialTimeout("tcp", u.Host, time.Second); err == nil {
				_ = c.Close()
				return
			}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-done:
			t.Fatalf("the outside OpenCode service exited:\n%s", log.String())
		case <-ctx.Done():
			t.Fatalf("the outside OpenCode service did not register in %s:\n%s", reg, log.String())
		case <-time.After(200 * time.Millisecond):
		}
	}
}
