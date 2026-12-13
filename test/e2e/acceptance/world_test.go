// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

// Package acceptance runs scrim the way its owner uses it, to catch the bugs
// that only show up there before a release does:
//
//   - `scrim run` finds or starts its own daemon, as on a workstation: no
//     `scrim proxy` fixture, no memory state. State is SQLite, the
//     production default, in the user's XDG state directory, and it is kept
//     across daemon restarts and upgrades;
//   - the configuration is a user file plus a project `.scrim.yaml` (a
//     committed symbolic link to a tracked file) that treats every key of
//     `.env` as a secret;
//   - fixture repositories track the files a real project tracks (a sops
//     file, `.gitignore`, the config) and push to a remote;
//   - ssh reads the real system configuration (no `-F /dev/null`);
//   - an agent runs under a terminal where the run calls for one;
//   - values are many and shaped like real ones (multi-word names, emails,
//     URLs), not a handful of random tokens;
//   - a withheld request is a failure: every check asserts availability as
//     well as the absence of leaks.
//
// Run it with `just acceptance` (test/e2e/acceptance/run.sh): it builds
// scrim and the data plane, downloads the previous release for the upgrade
// test, and runs the package inside test/e2e/sandbox.sh. Outside the sandbox
// every test is skipped. Scenarios that fail on main because of a known open
// bug name the branch that fixes it ([knownBug]); ACCEPTANCE_KNOWN_BUGS=1
// skips them instead of failing.
package acceptance

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// Ports of this suite (39890-39899), on the sandbox's loopback.
const (
	llmAddr      = "127.0.0.1:39890"
	forwardAddr  = "127.0.0.1:39891"
	providerAddr = "127.0.0.1:39892"
)

// SSH test host: an address scrim treats as public (TEST-NET-3), added to
// the sandbox's loopback by run.sh through SCRIM_SANDBOX_ADDRS, and a name
// for it in the sandbox's /etc/hosts (SCRIM_SANDBOX_HOSTS).
const (
	sshHost = "git.acceptance.example"
	sshAddr = "203.0.113.10"
)

// knownBug marks a check that fails on main until branch lands. By default
// the check runs and fails, so CI shows it; with ACCEPTANCE_KNOWN_BUGS=1 the
// test is skipped with the branch and the reason. Remove the call when the
// branch is merged. No scenario has an open known bug at the moment.
//
//nolint:unused // kept for the next known bug (leak-assurance spec, scenario "Known bug")
func knownBug(t *testing.T, branch, why string) {
	t.Helper()
	if os.Getenv("ACCEPTANCE_KNOWN_BUGS") == "1" {
		t.Skipf("known bug, fixed by %s: %s", branch, why)
	}
	t.Logf("expected to fail until %s lands: %s", branch, why)
}

// world is one user's machine: a home, XDG directories (state, config and
// runtime of their own, so nothing reaches the developer's own scrim), a
// user configuration and a fake model provider behind it.
type world struct {
	t       *testing.T
	bin     harness.Binaries
	dir     string
	home    string
	runtime string
	state   string
	userCfg string
	pki     *harness.PKI
	fake    *fp.Server

	// daemon is a `scrim proxy` the test started, nil when sessions start
	// their own.
	daemon *proc
}

// newWorld creates the machine. Every test gets its own.
func newWorld(t *testing.T) *world {
	t.Helper()
	bin := harness.Require(t)
	t.Logf("fixture values: %s=%d repeats them", seedEnv, fixtureSeed(t))
	// Unix socket paths are short: keep the directory out of t.TempDir().
	dir, err := os.MkdirTemp("", "scrim-acc-")
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, bin: bin, dir: dir, home: filepath.Join(dir, "home"), runtime: filepath.Join(dir, "run"),
		state: filepath.Join(dir, "home/.local/state")}
	t.Cleanup(func() {
		// Files a session hid (mode 0000) or made read-only must not stop
		// the removal.
		_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o700) //nolint:gosec // test directory
			}
			return nil
		})
		_ = os.RemoveAll(dir)
	})
	for _, sub := range []string{"home/.config/scrim", "home/.local/state", "home/.local/share", "home/.cache", "home/.ssh", "run"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	w.write(filepath.Join(w.home, ".gitconfig"), "[user]\n\tname = Acceptance Tester\n\temail = tester@acceptance.example\n[init]\n\tdefaultBranch = main\n[pull]\n\trebase = true\n")

	w.pki = harness.NewPKI(t)
	w.fake = fp.New(fp.Options{})
	ln, err := net.Listen("tcp", providerAddr)
	if err != nil {
		t.Fatalf("fake provider on %s: %v", providerAddr, err)
	}
	srv := &http.Server{Handler: w.fake, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	ca := filepath.Join(dir, "upstream-ca.pem")
	w.write(ca, string(w.pki.CAPEM))
	w.userCfg = filepath.Join(w.home, ".config/scrim/config.yaml")
	w.write(w.userCfg, fmt.Sprintf(`apiVersion: scrim.dev/v1
kind: Config
# A workstation: SQLite state in ~/.local/state/scrim (the default), the
# terminal notifier on (the default), no desktop notifications in a test.
proxy:
  listen: %[1]s
  forward-listen: %[2]s
  upstream: {anthropic: "http://%[3]s", openai: "http://%[3]s", gemini: "http://%[3]s"}
dataplane: {upstream-ca-file: %[4]s}
notify: {desktop: {enabled: "off"}}
`, llmAddr, forwardAddr, providerAddr, ca))
	// Cleanups run last-in first-out: the logs are read, then any daemon
	// a session left running (a detached one is in no process group of the
	// test's) is stopped, then the directory goes.
	t.Cleanup(w.stopUserDaemon)
	t.Cleanup(w.dumpLogs)
	return w
}

// write writes a file, creating its directory.
func (w *world) write(p, body string) {
	w.t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

// basePath is a login PATH: the system's ssh, git and curl, never a
// developer's wrappers (a ~/.local/bin/ssh that adds -F would hide the bug
// the ssh scenario looks for).
const basePath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// env is the environment of a login shell on the machine.
func (w *world) env(extra ...string) []string {
	env := []string{
		"PATH=" + basePath,
		"HOME=" + w.home,
		"USER=" + os.Getenv("USER"),
		"LOGNAME=" + os.Getenv("USER"),
		"SHELL=/bin/sh",
		"TERM=xterm-256color",
		"LANG=C.UTF-8",
		"XDG_CONFIG_HOME=" + filepath.Join(w.home, ".config"),
		"XDG_STATE_HOME=" + w.state,
		"XDG_DATA_HOME=" + filepath.Join(w.home, ".local/share"),
		"XDG_CACHE_HOME=" + filepath.Join(w.home, ".cache"),
		"XDG_RUNTIME_DIR=" + w.runtime,
		"SCRIM_DATAPLANE_PATH=" + w.bin.DataPlane,
	}
	if v := os.Getenv("SCRIM_E2E_RUN_NETWORK"); v != "" {
		env = append(env, "SCRIM_RUN_NETWORK="+v)
	}
	// "-NAME" in extra unsets NAME.
	for _, e := range extra {
		if name, ok := strings.CutPrefix(e, "-"); ok {
			kept := env[:0]
			for _, v := range env {
				if !strings.HasPrefix(v, name+"=") {
					kept = append(kept, v)
				}
			}
			env = kept
		}
	}
	for _, e := range extra {
		if !strings.HasPrefix(e, "-") {
			env = append(env, e)
		}
	}
	return env
}

// result is a finished command.
type result struct {
	Stdout, Stderr string
	Code           int
}

func (r result) Output() string { return r.Stdout + r.Stderr }

// scrim runs the CLI as the user, in dir, and waits.
func (w *world) scrim(dir string, extra []string, args ...string) result {
	w.t.Helper()
	return w.command(w.bin.Scrim, dir, extra, args...)
}

// command runs a program as the user, in dir, with stdin empty.
func (w *world) command(prog, dir string, extra []string, args ...string) result {
	w.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, args...) //nolint:gosec // the binary under test
	cmd.Dir, cmd.Env, cmd.Stdin = dir, w.env(extra...), strings.NewReader("")
	var out, errb harness.SyncBuffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	r := result{Stdout: out.String(), Stderr: errb.String()}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		r.Code = ee.ExitCode()
	case err != nil:
		w.t.Fatalf("%s %s: %v", prog, strings.Join(args, " "), err)
	}
	return r
}

// proc is a background process.
type proc struct {
	cmd   *exec.Cmd
	out   *harness.SyncBuffer
	stdin io.WriteCloser
	done  chan struct{}
	err   error
}

// start starts a program as the user in the background. It is killed when
// the test ends.
func (w *world) start(prog, dir string, extra []string, args ...string) *proc {
	w.t.Helper()
	cmd := exec.Command(prog, args...) //nolint:gosec // the binary under test
	cmd.Dir, cmd.Env = dir, w.env(extra...)
	p := &proc{cmd: cmd, out: &harness.SyncBuffer{}, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = p.out, p.out
	stdin, err := cmd.StdinPipe()
	if err != nil {
		w.t.Fatal(err)
	}
	p.stdin = stdin
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	go func() { p.err = cmd.Wait(); close(p.done) }()
	w.t.Cleanup(func() { p.stop(10 * time.Second) })
	return p
}

// exited reports whether the process has ended.
func (p *proc) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// wait waits for the process to end and returns its exit code, or fails
// the test after d.
func (p *proc) wait(t *testing.T, d time.Duration) int {
	t.Helper()
	select {
	case <-p.done:
	case <-time.After(d):
		t.Fatalf("%s did not exit within %s:\n%s", filepath.Base(p.cmd.Path), d, p.out.String())
	}
	var ee *exec.ExitError
	if errors.As(p.err, &ee) {
		return ee.ExitCode()
	}
	if p.err != nil {
		t.Fatalf("%s: %v", filepath.Base(p.cmd.Path), p.err)
	}
	return 0
}

// stop sends SIGTERM to the process group, then SIGKILL after d.
func (p *proc) stop(d time.Duration) {
	if p.exited() {
		return
	}
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(d):
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		<-p.done
	}
}

// startDaemon starts `scrim proxy` as a user service would, with prog (the
// binary under test unless an older release is given), and waits until it
// is ready.
func (w *world) startDaemon(prog string, extra ...string) *proc {
	w.t.Helper()
	p := w.start(prog, w.home, extra, "proxy")
	w.daemon = p
	w.waitReady(p, prog, extra...)
	return p
}

// waitReady waits until the daemon's admin API reports it ready.
func (w *world) waitReady(p *proc, _ string, _ ...string) {
	w.t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for {
		info, err := w.daemonInfo()
		// Ready from another daemon is not ready: a background daemon an
		// earlier scrim run started answers until scrim proxy has stopped it.
		if err == nil && info.Ready && (p == nil || info.PID == p.cmd.Process.Pid) {
			return
		}
		if p != nil && p.exited() {
			w.t.Fatalf("scrim proxy exited:\n%s", p.out.String())
		}
		if time.Now().After(deadline) {
			w.t.Fatalf("scrim proxy not ready (%v %+v):\n%s", err, info, p.out.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// daemonInfo is the part of the admin API's GET /v1/daemon the tests read.
type daemonInfo struct {
	PID     int    `json:"pid"`
	Version string `json:"version"`
	Ready   bool   `json:"ready"`
}

// daemonInfo asks the user's daemon, through its admin socket in the
// runtime directory, for its status.
func (w *world) daemonInfo() (daemonInfo, error) {
	var info daemonInfo
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(w.runtime, "scrim/admin.sock"))
		}}}
	resp, err := c.Get("http://scrim/v1/daemon")
	if err != nil {
		return info, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return info, err
	}
	if resp.StatusCode != http.StatusOK {
		return info, fmt.Errorf("GET /v1/daemon: %s", resp.Status)
	}
	return info, json.Unmarshal(b, &info)
}

// approval is the part of `scrim approvals list --json` the tests read.
type approval struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Agent  string `json:"agent"`
	Action string `json:"action"`
	Ref    string `json:"ref"`
	Host   string `json:"host"`
}

// approvals lists approvals with the given status (pending, all, ...).
func (w *world) approvals(status string) ([]approval, error) {
	w.t.Helper()
	r := w.scrim(w.home, nil, "approvals", "list", "--json", "--status", status)
	if r.Code != 0 {
		return nil, fmt.Errorf("scrim approvals list: exit %d: %s", r.Code, r.Output())
	}
	return decodeApprovals(r.Stdout)
}

// decodeApprovals reads a JSON array of approvals, or an object holding one.
func decodeApprovals(s string) ([]approval, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "null" {
		return nil, nil
	}
	var list []approval
	if err := json.Unmarshal([]byte(s), &list); err == nil {
		return list, nil
	}
	var wrapped struct {
		Approvals []approval `json:"approvals"`
	}
	if err := json.Unmarshal([]byte(s), &wrapped); err != nil {
		return nil, fmt.Errorf("approvals list: %w: %.300s", err, s)
	}
	return wrapped.Approvals, nil
}

// waitApproval waits for a pending approval that match accepts.
func (w *world) waitApproval(d time.Duration, match func(approval) bool, alive ...*proc) approval {
	w.t.Helper()
	deadline := time.Now().Add(d)
	var last string
	for {
		list, err := w.approvals("pending")
		if err == nil {
			for _, a := range list {
				if match(a) {
					return a
				}
			}
			raw, _ := json.Marshal(list)
			last = string(raw)
		} else {
			last = err.Error()
		}
		for _, p := range alive {
			if p.exited() {
				w.t.Fatalf("the session ended before asking (last approvals: %s):\n%s", last, p.out.String())
			}
		}
		if time.Now().After(deadline) {
			w.t.Fatalf("no matching approval within %s (last: %s)", d, last)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// waitFile waits until p exists, or fails after d.
func waitFile(t *testing.T, p string, d time.Duration, alive ...*proc) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		if _, err := os.Stat(p); err == nil {
			return
		}
		for _, pr := range alive {
			if pr.exited() {
				t.Fatalf("process ended before %s appeared:\n%s", filepath.Base(p), pr.out.String())
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not appear within %s", p, d)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// daemonLog is the log of daemons `scrim run` started.
func (w *world) daemonLog() string {
	b, _ := os.ReadFile(filepath.Join(w.state, "scrim/run-daemon.log")) //nolint:gosec // test directory
	return string(b)
}

// dumpLogs prints the daemon logs when the test failed.
func (w *world) dumpLogs() {
	if !w.t.Failed() {
		return
	}
	if l := w.daemonLog(); l != "" {
		w.t.Logf("run-daemon.log (last 80 lines):\n%s", tail(l, 80))
	}
	if w.daemon != nil {
		w.t.Logf("scrim proxy log (last 80 lines):\n%s", tail(w.daemon.out.String(), 80))
	}
}

// tail returns the last n lines of s.
func tail(s string, n int) string {
	var lines []string
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// withheld counts provider requests scrim refused instead of forwarding:
// the guard's and the redactor's refusals, as the daemon logs them.
func withheld(log string) []string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		ll := strings.ToLower(l)
		if strings.Contains(ll, "withheld") || strings.Contains(ll, "redaction failed") || strings.Contains(ll, "guard refused") ||
			strings.Contains(ll, "request refused") {
			out = append(out, l)
		}
	}
	return out
}

// runNoAsk runs prog in the background and denies every approval that
// shows up while it runs: the caller expects none. It returns the exit
// code, the output and the approvals it denied.
func (w *world) runNoAsk(prog, dir string, extra []string, d time.Duration, args ...string) (int, string, []approval) {
	w.t.Helper()
	p := w.start(prog, dir, extra, args...)
	var asked []approval
	deadline := time.Now().Add(d)
	for !p.exited() {
		if list, err := w.approvals("pending"); err == nil {
			for _, a := range list {
				asked = append(asked, a)
				_ = w.scrim(w.home, nil, "deny", a.ID)
			}
		}
		if time.Now().After(deadline) {
			p.stop(5 * time.Second)
			w.t.Fatalf("%s did not finish within %s:\n%s", filepath.Base(prog), d, p.out.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	return p.wait(w.t, time.Second), p.out.String(), asked
}

// stopUserDaemon stops whatever daemon answers on the user's admin socket
// (one `scrim run` started, possibly detached from it) and waits until it
// is gone. It does nothing when none answers.
func (w *world) stopUserDaemon() {
	w.t.Helper()
	info, err := w.daemonInfo()
	if err != nil || info.PID <= 0 {
		return
	}
	_ = syscall.Kill(info.PID, syscall.SIGTERM)
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := w.daemonInfo(); err != nil {
			return
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(info.PID, syscall.SIGKILL)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}
