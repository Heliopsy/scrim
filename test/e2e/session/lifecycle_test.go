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
	"slices"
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
// SCRIM_E2E_LIFECYCLE_TOKEN is the placeholder its tool request carries
// (default SCRIM_API_TOKEN).
const (
	envLifecycleAgent = "SCRIM_E2E_LIFECYCLE_AGENT"
	envLifecycleDir   = "SCRIM_E2E_LIFECYCLE_DIR"
	envLifecycleToken = "SCRIM_E2E_LIFECYCLE_TOKEN"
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
		placeholder := os.Getenv(envLifecycleToken)
		if placeholder == "" {
			placeholder = "SCRIM_API_TOKEN"
		}
		tool.Header.Set("Authorization", "Bearer "+placeholder)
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

// TestRunDaemonUsesUserConfigInARepository: `scrim run` in a repository
// with a .scrim.yaml and no daemon running starts the background daemon on
// the user's configuration only: no --config and no SCRIM_CONFIG reach it.
// The session still gets the repository's configuration, at mint: the
// repository's catalog entry injects the repository's store value.
func TestRunDaemonUsesUserConfigInARepository(t *testing.T) {
	bin := harness.Require(t)
	token := leak.Generate(leak.KindAPIKey)
	pki := harness.NewPKI(t)
	harness.ServeTLS(t, pki, harness.APIHost, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token.Value() {
			http.Error(w, `{"error":"bad token"}`, http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"user":"repo-bot"}`)
	}))
	fake := fp.New(fp.Options{Responder: func(fp.Turn) fp.Reply { return fp.Reply{Text: "ok"} }})
	provider := httptest.NewServer(fake)
	t.Cleanup(provider.Close)
	// The user's store holds a value of its own: the daemon reading the
	// user configuration starts on it.
	d := harness.Start(t, bin, harness.Options{NoStart: true, Upstream: provider.URL, UpstreamCA: pki.CAPEM,
		Secrets: map[string]string{"user-token": leak.Generate(leak.KindAPIKey).Value()}})
	// The harness configuration is the user's here, found on the search
	// path, not named on the command line.
	userCfg := filepath.Join(d.Dir, "xdg/config/scrim/config.yaml")
	if err := os.MkdirAll(filepath.Dir(userCfg), 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(d.Config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userCfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(d.Home, "repo")
	for _, dir := range []string{filepath.Join(repo, ".git"), filepath.Join(repo, "secrets")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(repo, "secrets", "token"), []byte(token.Value()), 0o600); err != nil {
		t.Fatal(err)
	}
	repoCfg := `apiVersion: scrim.dev/v1
kind: Config
stores:
  repo:
    kind: file
    root: ` + filepath.Join(repo, "secrets") + `
    format: raw
    trim-newline: false
    redact: ["repo://token"]
catalog:
  entries:
    repo-token:
      ref: repo://token
      hosts: [` + harness.APIHost + `]
      placeholder: SCRIM_REPO_TOKEN
`
	if err := os.WriteFile(filepath.Join(repo, ".scrim.yaml"), []byte(repoCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	daemonPID := func() int {
		var info struct {
			PID int `json:"pid"`
		}
		if b, err := os.ReadFile(filepath.Join(d.Dir, "daemon.json")); err == nil && json.Unmarshal(b, &info) == nil {
			return info.PID
		}
		return 0
	}
	t.Cleanup(func() {
		if pid := daemonPID(); pid > 0 {
			_ = syscall.Kill(pid, syscall.SIGTERM)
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
	agentDir, sync := filepath.Join(d.Dir, "bin"), filepath.Join(d.Dir, "sync")
	for _, dir := range []string{agentDir, sync} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script := fmt.Sprintf("#!/bin/sh\nexec %q -test.run='^$'\n", self)
	if err := os.WriteFile(filepath.Join(agentDir, "claude"), []byte(script), 0o700); err != nil { //nolint:gosec // an executable script
		t.Fatal(err)
	}
	runIn := func(t *testing.T, name string, env []string) {
		var out, errb harness.SyncBuffer
		cmd := exec.Command(bin.Scrim, "run", "--", "claude") //nolint:gosec // the binary under test
		cmd.Dir = repo
		cmd.Env = d.Env("PATH="+agentDir+string(os.PathListSeparator)+os.Getenv("PATH"),
			envLifecycleAgent+"="+name, envLifecycleDir+"="+sync, envLifecycleToken+"=SCRIM_REPO_TOKEN",
			"ANTHROPIC_API_KEY=fake-provider-key-not-a-seed", "SCRIM_RUN_SSH_AGENT=false",
			"SCRIM_RUN_DAEMON_IDLE_TIMEOUT=2s", "SCRIM_NOTIFY_TERMINAL_ENABLED=false")
		cmd.Env = append(cmd.Env, env...)
		cmd.Stdin = strings.NewReader("")
		cmd.Stdout, cmd.Stderr = &out, &errb
		done := make(chan error, 1)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { done <- cmd.Wait() }()
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			if t.Failed() {
				t.Logf("scrim run stderr:\n%s", errb.String())
			}
		})
		waitFile(t, filepath.Join(sync, name+".ready"), done)

		// The daemon the run started reads the user's configuration only.
		pid := daemonPID()
		if pid <= 0 {
			t.Fatal("no daemon.json from the background daemon")
		}
		cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err != nil {
			t.Fatal(err)
		}
		if args := strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00"); slices.ContainsFunc(args, func(a string) bool {
			return strings.HasPrefix(a, "--config")
		}) || !slices.Contains(args, "proxy") {
			t.Errorf("background daemon command: %q", args)
		}
		environ, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains("\x00"+string(environ), "\x00SCRIM_CONFIG=") {
			t.Error("the background daemon got SCRIM_CONFIG")
		}

		touch(t, filepath.Join(sync, name+".go"))
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("scrim run: %v\n%s", err, errb.String())
			}
		case <-time.After(2 * time.Minute):
			t.Fatal("scrim run did not finish")
		}
		var rep lifecycleReport
		if err := json.Unmarshal([]byte(lastLine(out.String())), &rep); err != nil {
			t.Fatalf("no report from the agent: %q (%s)", out.String(), errb.String())
		}
		if strings.Join(rep.LLM, ",") != "200,200" || strings.Join(rep.Egress, ",") != "200,200" {
			t.Fatalf("the session did not get the repository's configuration: model %v, tool %v", rep.LLM, rep.Egress)
		}

	}
	// Found in the repository, or named by SCRIM_CONFIG, which for scrim run
	// names the session's repository files: neither reaches the daemon.
	for _, c := range []struct {
		name string
		env  []string
	}{
		{"found", nil},
		{"named", []string{"SCRIM_CONFIG=" + filepath.Join(repo, ".scrim.yaml")}},
	} {
		t.Run(c.name, func(t *testing.T) { runIn(t, c.name, c.env) })
		// The next case starts its own daemon.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		for {
			if _, err := d.Info(ctx); err != nil {
				break
			}
			select {
			case <-ctx.Done():
				cancel()
				t.Fatal("the background daemon did not exit after its last session")
			case <-time.After(200 * time.Millisecond):
			}
		}
		cancel()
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
