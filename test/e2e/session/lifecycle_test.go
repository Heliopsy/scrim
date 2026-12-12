// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package session

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/leak"
	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// envLifecycleAgent makes the test binary play an agent of
// TestRunDaemonOutlivesFirstRun (TestMain): its value is the agent's name,
// SCRIM_E2E_LIFECYCLE_DIR the directory it signals through.
const (
	envLifecycleAgent = "SCRIM_E2E_LIFECYCLE_AGENT"
	envLifecycleDir   = "SCRIM_E2E_LIFECYCLE_DIR"
)

// lifecycleReport is what a lifecycle agent prints: the status of each
// model request and each tool request, or the error.
type lifecycleReport struct {
	LLM    []string `json:"llm"`
	Egress []string `json:"egress"`
}

// lifecycleAgent sends one model request and one tool request through
// scrim, writes <name>.ready, waits for <name>.go, sends both again and
// prints its report.
func lifecycleAgent() int {
	name, dir := os.Getenv(envLifecycleAgent), os.Getenv(envLifecycleDir)
	var rep lifecycleReport
	pool := x509.NewCertPool()
	if pem, err := os.ReadFile(os.Getenv("NODE_EXTRA_CA_CERTS")); err == nil {
		pool.AppendCertsFromPEM(pem)
	}
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	do := func(req *http.Request) string {
		resp, err := hc.Do(req)
		if err != nil {
			return "error: " + err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, resp.Body)
		return fmt.Sprint(resp.StatusCode)
	}
	round := func() {
		body := `{"model":"claude-sonnet-4-5","max_tokens":64,"messages":[{"role":"user","content":"hello from ` + name + `"}]}`
		req, _ := http.NewRequest(http.MethodPost, strings.TrimRight(os.Getenv("ANTHROPIC_BASE_URL"), "/")+"/v1/messages", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("anthropic-version", "2023-06-01")
		req.Header.Set("x-api-key", os.Getenv("ANTHROPIC_API_KEY"))
		for line := range strings.SplitSeq(os.Getenv("ANTHROPIC_CUSTOM_HEADERS"), "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}
		rep.LLM = append(rep.LLM, do(req))
		tool, _ := http.NewRequest(http.MethodGet, "https://"+harness.APIHost+"/v1/whoami", nil)
		tool.Header.Set("Authorization", "Bearer SCRIM_API_TOKEN")
		rep.Egress = append(rep.Egress, do(tool))
	}
	round()
	_ = os.WriteFile(filepath.Join(dir, name+".ready"), nil, 0o600)
	for deadline := time.Now().Add(3 * time.Minute); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, name+".go")); err == nil {
			break
		}
	}
	round()
	_ = json.NewEncoder(os.Stdout).Encode(rep)
	return 0
}

// TestRunDaemonOutlivesFirstRun is two `scrim run` sessions with no scrim
// daemon running: the first run starts one, the second shares it. The first
// agent exits and its scrim run returns at once; the second session's next
// model request and tool request still go through scrim. Once the last
// session ends, the daemon exits (run.daemon-idle-timeout).
func TestRunDaemonOutlivesFirstRun(t *testing.T) {
	bin := harness.Require(t)
	token := leak.Generate(leak.KindAPIKey)
	pki := harness.NewPKI(t)
	harness.ServeTLS(t, pki, harness.APIHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token.Value() {
			http.Error(w, `{"error":"bad token"}`, http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"user":"deploy-bot"}`)
	}))
	fake := fp.New(fp.Options{Responder: func(fp.Turn) fp.Reply { return fp.Reply{Text: "ok"} }})
	provider := httptest.NewServer(fake)
	t.Cleanup(provider.Close)
	d := harness.Start(t, bin, harness.Options{
		NoStart:    true,
		Secrets:    map[string]string{"api-token": token.Value()},
		Upstream:   provider.URL,
		UpstreamCA: pki.CAPEM,
		Catalog: `    api-token:
      ref: e2e://tools/api-token
      hosts: [` + harness.APIHost + `]
      placeholder: SCRIM_API_TOKEN
`,
	})
	t.Cleanup(func() {
		// Whatever happened, no daemon outlives the test.
		var info struct {
			PID int `json:"pid"`
		}
		if b, err := os.ReadFile(filepath.Join(d.Dir, "daemon.json")); err == nil && json.Unmarshal(b, &info) == nil && info.PID > 0 {
			_ = syscall.Kill(info.PID, syscall.SIGTERM)
			time.Sleep(time.Second)
		}
		if t.Failed() {
			if b, err := os.ReadFile(filepath.Join(d.Dir, "xdg/state/scrim/run-daemon.log")); err == nil {
				t.Logf("run-daemon.log:\n%s", b)
			}
		}
	})

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	agentDir := filepath.Join(d.Dir, "bin")
	sync := filepath.Join(d.Dir, "sync")
	for _, dir := range []string{agentDir, sync} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script := fmt.Sprintf("#!/bin/sh\nexec %q -test.run='^$'\n", self)
	if err := os.WriteFile(filepath.Join(agentDir, "claude"), []byte(script), 0o700); err != nil { //nolint:gosec // an executable script
		t.Fatal(err)
	}

	type run struct {
		cmd      *exec.Cmd
		out, err harness.SyncBuffer
		done     chan error
	}
	start := func(name string) *run {
		r := &run{done: make(chan error, 1)}
		r.cmd = exec.Command(bin.Scrim, "--config", d.Config, "run", "--", "claude") //nolint:gosec // the binary under test
		r.cmd.Dir = d.Home
		r.cmd.Env = d.Env("PATH="+agentDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			envLifecycleAgent+"="+name, envLifecycleDir+"="+sync,
			"ANTHROPIC_API_KEY=fake-provider-key-not-a-seed", "SCRIM_RUN_SSH_AGENT=false",
			"SCRIM_RUN_DAEMON_IDLE_TIMEOUT=2s", "SCRIM_NOTIFY_TERMINAL_ENABLED=false")
		r.cmd.Stdin = strings.NewReader("")
		r.cmd.Stdout, r.cmd.Stderr = &r.out, &r.err
		if err := r.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { r.done <- r.cmd.Wait() }()
		t.Cleanup(func() {
			_ = r.cmd.Process.Kill()
			if t.Failed() {
				t.Logf("scrim run (%s) stderr:\n%s", name, r.err.String())
			}
		})
		waitFile(t, filepath.Join(sync, name+".ready"), r.done)
		return r
	}
	report := func(r *run) lifecycleReport {
		var rep lifecycleReport
		if err := json.Unmarshal([]byte(lastLine(r.out.String())), &rep); err != nil {
			t.Fatalf("no report from the agent: %q (%s)", r.out.String(), r.err.String())
		}
		return rep
	}

	first := start("first")
	second := start("second")
	if strings.Contains(first.err.String(), "WARNING") || strings.Contains(second.err.String(), "does not answer") {
		t.Fatalf("unexpected warnings:\n%s\n%s", first.err.String(), second.err.String())
	}

	// The first agent ends. Its scrim run returns at once: it does not
	// wait for the second session.
	touch(t, filepath.Join(sync, "first.go"))
	select {
	case err := <-first.done:
		if err != nil {
			t.Fatalf("first scrim run: %v\n%s", err, first.err.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the first scrim run did not return after its agent exited")
	}
	if rep := report(first); strings.Join(rep.LLM, ",") != "200,200" || strings.Join(rep.Egress, ",") != "200,200" {
		t.Fatalf("first session: %+v", rep)
	}
	time.Sleep(3 * time.Second) // longer than the idle timeout

	// The second session keeps its model, proxy and egress.
	touch(t, filepath.Join(sync, "second.go"))
	select {
	case err := <-second.done:
		if err != nil {
			t.Fatalf("second scrim run: %v\n%s", err, second.err.String())
		}
	case <-time.After(2 * time.Minute):
		t.Fatal("the second scrim run did not finish")
	}
	rep := report(second)
	if strings.Join(rep.LLM, ",") != "200,200" || strings.Join(rep.Egress, ",") != "200,200" {
		t.Fatalf("the second session lost scrim when the first run ended: model %v, tool %v", rep.LLM, rep.Egress)
	}
	if n := len(fake.Exchanges()); n != 4 {
		t.Errorf("the provider got %d requests, want 4", n)
	}

	// No session is left: the daemon exits after the idle timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for {
		if _, err := d.Info(ctx); err != nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("the background daemon is still running after its last session ended")
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func touch(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// waitFile waits until path exists, failing when the run ends first.
func waitFile(t *testing.T, path string, done chan error) {
	t.Helper()
	deadline := time.After(2 * time.Minute)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		select {
		case err := <-done:
			done <- err
			t.Fatalf("scrim run ended before its agent was ready: %v", err)
		case <-deadline:
			t.Fatalf("timed out waiting for %s", path)
		case <-time.After(50 * time.Millisecond):
		}
	}
}
