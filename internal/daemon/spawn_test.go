// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/localapi"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/version"
)

// The test binary doubles as `scrim proxy --detach` (envSpawnChild=detach)
// and as the detached daemon it starts (envSpawnChild=daemon).
const (
	envSpawnChild  = "SCRIM_TEST_SPAWN_CHILD"
	envSpawnConfig = "SCRIM_TEST_SPAWN_CONFIG"
	envSpawnSystem = "SCRIM_TEST_SPAWN_SYSTEM"
	envSpawnDPEnv  = "SCRIM_TEST_SPAWN_DPENV"
	envSpawnIdle   = "SCRIM_TEST_SPAWN_IDLE"
)

func spawnChild() int {
	self, err := os.Executable()
	if err != nil {
		return 2
	}
	switch os.Getenv(envSpawnChild) {
	case "detach":
		env := append(os.Environ(), envSpawnChild+"=daemon")
		dir, _ := os.Getwd()
		pid, err := StartDetached(self, nil, env, dir, os.Stderr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println(pid)
		return 0
	case "minter":
		return minter()
	case "daemon":
		idle, _ := time.ParseDuration(os.Getenv(envSpawnIdle))
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		err := Run(ctx, Options{
			Config: config.Options{Registry: config.Default, ConfigPaths: []string{os.Getenv(envSpawnConfig)},
				SystemDir: os.Getenv(envSpawnSystem), Environ: os.Environ()},
			DataPlaneEnv: strings.Split(os.Getenv(envSpawnDPEnv), "\x1f"),
			ExitWhenIdle: idle,
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	return 2
}

// spawnOptions makes h's daemon start as a detached process of the test
// binary, exiting idle after its last session.
func spawnOptions(t *testing.T, h *harness, idle time.Duration) Options {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	o := h.opts
	env := append(append([]string{}, o.Config.Environ...),
		envSpawnChild+"=detach",
		envSpawnConfig+"="+o.Config.ConfigPaths[0],
		envSpawnSystem+"="+o.Config.SystemDir,
		envSpawnDPEnv+"="+strings.Join(o.DataPlaneEnv, "\x1f"),
		envSpawnIdle+"="+idle.String(),
		"SCRIMTEST_TOKEN="+os.Getenv("SCRIMTEST_TOKEN"))
	o.LogOutput = nil
	o.Spawn = &SpawnOptions{Command: []string{self}, Env: env, Dir: h.dir,
		LogPath: filepath.Join(h.dir, "run-daemon.log"), LockPath: filepath.Join(h.dir, "run-daemon.lock")}
	t.Cleanup(func() {
		// Never leave a daemon behind, whatever the test did.
		var in Info
		if b, err := os.ReadFile(InfoPath("unix:" + h.admin)); err == nil && json.Unmarshal(b, &in) == nil && in.PID > 0 {
			if p, err := os.FindProcess(in.PID); err == nil {
				_ = p.Signal(syscall.SIGTERM)
			}
			for i := 0; i < 200 && processAlive(in.PID); i++ {
				time.Sleep(50 * time.Millisecond)
			}
		}
		if t.Failed() {
			if b, err := os.ReadFile(filepath.Join(h.dir, "run-daemon.log")); err == nil {
				t.Logf("run-daemon.log:\n%s", b)
			}
		}
	})
	return o
}

// minter plays one scrim run: it mints a session on the agent API socket
// named by SCRIM_API_SOCKET, then answers "whoami" and "end" lines from its
// standard input with one line each.
func minter() int {
	ctx := context.Background()
	sock := os.Getenv(localapi.EnvSocket)
	c := localapi.NewClient(sock, secret.Value{})
	m, err := c.Mint(ctx, localapi.MintInput{Name: "minter"})
	c.Close()
	if err != nil {
		fmt.Println("mint failed:", err)
		return 1
	}
	s := localapi.NewClient(sock, m.Token)
	defer s.Close()
	fmt.Println("minted")
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		switch sc.Text() {
		case "whoami":
			if _, err := s.WhoAmI(ctx); err != nil {
				fmt.Println("whoami failed:", err)
			} else {
				fmt.Println("whoami ok")
			}
		case "end":
			if err := s.EndSession(ctx); err != nil {
				fmt.Println("end failed:", err)
				return 1
			}
			fmt.Println("ended")
			return 0
		}
	}
	return 0
}

// session is a minter process: one scrim run's session.
type session struct {
	in  io.WriteCloser
	out *bufio.Scanner
	cmd *exec.Cmd
}

func startSession(t *testing.T, sock string) *session {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self) //nolint:gosec // the test binary itself
	cmd.Env = append(os.Environ(), envSpawnChild+"=minter", localapi.EnvSocket+"="+sock)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	s := &session{in: in, out: bufio.NewScanner(out), cmd: cmd}
	if got := s.line(t); got != "minted" {
		t.Fatalf("minting a session: %s", got)
	}
	return s
}

func (s *session) line(t *testing.T) string {
	t.Helper()
	if !s.out.Scan() {
		t.Fatalf("the session process ended: %v", s.out.Err())
	}
	return s.out.Text()
}

func (s *session) ask(t *testing.T, cmd string) string {
	t.Helper()
	if _, err := io.WriteString(s.in, cmd+"\n"); err != nil {
		t.Fatal(err)
	}
	return s.line(t)
}

func ppid(t *testing.T, pid int) int {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	fields := strings.Fields(s[strings.LastIndexByte(s, ')')+2:])
	n, _ := strconv.Atoi(fields[1])
	return n
}

// TestSpawnedDaemonOutlivesTheRunThatStartedIt is two scrim runs on one
// daemon: the run that found no daemon starts one in the background, and
// when it ends, the other run's session keeps its LLM proxy and agent API.
// The daemon exits once the last session has ended.
func TestSpawnedDaemonOutlivesTheRunThatStartedIt(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc for the daemon's parent")
	}
	h := newHarness(t, seed(t, "tok-"))
	o := spawnOptions(t, h, time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	first, err := Acquire(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Shared() {
		t.Fatal("the first run hosts the daemon in its own process")
	}
	cfg, err := config.Build(h.opts.Config)
	if err != nil {
		t.Fatal(err)
	}
	info, err := Connect(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if info.PID == os.Getpid() || !info.ExitWhenIdle {
		t.Fatalf("daemon info = pid %d (test %d), exit when idle %v", info.PID, os.Getpid(), info.ExitWhenIdle)
	}
	if p := ppid(t, info.PID); p == os.Getpid() {
		t.Fatalf("the daemon (pid %d) is a child of the run that started it: a session of that run would claim it", info.PID)
	}
	// Both runs find the daemon before either mints its session: a
	// session's processes may not use the admin API, and this test is
	// both runs.
	second, err := Acquire(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := Connect(ctx, cfg); again.PID != info.PID {
		t.Fatalf("the second run started another daemon (pid %d, first %d)", again.PID, info.PID)
	}
	a := startSession(t, first.Endpoints().APISocket)
	b := startSession(t, second.Endpoints().APISocket)

	// The first run ends: its session and its lease.
	if got := a.ask(t, "end"); got != "ended" {
		t.Fatal(got)
	}
	if err := first.Release(ctx); err != nil {
		t.Fatal(err)
	}
	// Longer than the idle timeout: the second session keeps it up.
	time.Sleep(2500 * time.Millisecond)
	if err := second.Ready(ctx); err != nil {
		t.Fatalf("the second session lost its daemon when the first run ended: %v", err)
	}
	// (The fake data plane binds no listener; test/e2e/session's
	// TestRunDaemonOutlivesFirstRun sends the second session's model and
	// tool requests through the real one.)
	if now, err := Connect(ctx, cfg); err != nil || now.PID != info.PID || now.Runtime.Sessions != 1 {
		t.Fatalf("after the first run ended: pid %d (want %d), %d sessions, %v", now.PID, info.PID, now.Runtime.Sessions, err)
	}
	if got := b.ask(t, "whoami"); got != "whoami ok" {
		t.Fatalf("the second session's identity: %s", got)
	}

	// The last session ends: the daemon exits after the idle timeout.
	if got := b.ask(t, "end"); got != "ended" {
		t.Fatal(got)
	}
	if err := second.Release(ctx); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the background daemon to exit after its last session", func() bool {
		_, err := Connect(ctx, cfg)
		return errors.Is(err, ErrNotRunning) && !processAlive(info.PID)
	})
}

// Two runs started together start one daemon between them.
func TestSpawnConcurrentRunsShareOneDaemon(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("signals the daemon by pid")
	}
	h := newHarness(t, seed(t, "tok-"))
	o := spawnOptions(t, h, time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	type res struct {
		l   *Lease
		err error
	}
	out := make(chan res, 3)
	for range 3 {
		go func() { l, err := Acquire(ctx, o); out <- res{l, err} }()
	}
	for range 3 {
		r := <-out
		if r.err != nil {
			t.Fatal(r.err)
		}
		_ = r.l.Release(ctx)
	}
	b, _ := os.ReadFile(filepath.Join(h.dir, "run-daemon.log"))
	if n := strings.Count(string(b), "msg=\"scrim daemon started\""); n != 1 {
		t.Fatalf("%d daemons started for three runs:\n%s", n, b)
	}
}

func TestVersionNotice(t *testing.T) {
	old := version.Version
	t.Cleanup(func() { version.Version = old })
	version.Version = "3.1.0"
	if n := versionNotice(Info{PID: 7, Version: "3.1.0"}); n != "" {
		t.Fatalf("same version: %q", n)
	}
	n := versionNotice(Info{PID: 7, Version: "3.0.4", ExitWhenIdle: true})
	for _, want := range []string{"pid 7", "3.0.4", "3.1.0", "takes over once every scrim run session"} {
		if !strings.Contains(n, want) {
			t.Errorf("background daemon notice lacks %q: %s", want, n)
		}
	}
	n = versionNotice(Info{PID: 7, Version: "3.0.4"})
	if !strings.Contains(n, "restart it") || !strings.Contains(n, "3.0.4") {
		t.Errorf("service daemon notice: %s", n)
	}
}

// `scrim proxy` started by hand stops a background daemon with no session
// left, and refuses while one still serves a session.
func TestStopIdleBackground(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc")
	}
	h := newHarness(t, seed(t, "tok-"))
	o := spawnOptions(t, h, time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	l, err := Acquire(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Build(h.opts.Config)
	if err != nil {
		t.Fatal(err)
	}
	info, err := Connect(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := startSession(t, l.Endpoints().APISocket)
	if _, _, err := StopIdleBackground(ctx, cfg, ""); err == nil || !strings.Contains(err.Error(), "still serves 1 session") {
		t.Fatalf("with a session open: %v", err)
	}
	if got := s.ask(t, "end"); got != "ended" {
		t.Fatal(got)
	}
	_ = l.Release(ctx)
	pid, release, err := StopIdleBackground(ctx, cfg, "")
	release()
	if err != nil || pid != info.PID {
		t.Fatalf("stopped pid %d (want %d): %v", pid, info.PID, err)
	}
	if _, err := Connect(ctx, cfg); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("the daemon still answers: %v", err)
	}
	if !cannotBind(map[string]string{"dataplane listeners": "llm: cannot bind 127.0.0.1:9790: Address already in use"}) || cannotBind(map[string]string{"x": "not ready"}) {
		t.Fatal("cannotBind")
	}
}

// A run that found the idle background daemon sees it gone once `scrim
// proxy` has stopped it to take its place, before the run minted a session
// (CI: "minting a session failed: unavailable: cannot reach scrim"), and
// moves on to the next daemon instead of failing.
func TestLeaseGoneAfterReplacement(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc")
	}
	h := newHarness(t, seed(t, "tok-"))
	o := spawnOptions(t, h, time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	l, err := Acquire(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Release(ctx) }()
	if l.Gone(ctx) {
		t.Fatal("a daemon that serves is gone")
	}
	cfg, err := config.Build(h.opts.Config)
	if err != nil {
		t.Fatal(err)
	}
	_, release, err := StopIdleBackground(ctx, cfg, "")
	release()
	if err != nil {
		t.Fatal(err)
	}
	if !l.Gone(ctx) {
		t.Fatal("the stopped daemon is not gone")
	}
}

// TestStopIdleBackgroundHoldsTheSpawnLock: between stopping the idle
// background daemon and starting its own, `scrim proxy` holds the spawn
// lock, so a `scrim run` started in that gap does not start another
// background daemon that would take the state file and the listeners first
// (CI: "SQLite file ... is in use by process N" right after "stopped the
// idle daemon"). Once released, the run starts one as usual.
func TestStopIdleBackgroundHoldsTheSpawnLock(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc")
	}
	h := newHarness(t, seed(t, "tok-"))
	o := spawnOptions(t, h, time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	l, err := Acquire(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Release(ctx)
	cfg, err := config.Build(h.opts.Config)
	if err != nil {
		t.Fatal(err)
	}
	first, err := Connect(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	pid, release, err := StopIdleBackground(ctx, cfg, o.Spawn.LockPath)
	if err != nil || pid != first.PID {
		t.Fatalf("stopped pid %d (want %d): %v", pid, first.PID, err)
	}
	// A run starts in the gap.
	type acquired struct {
		l   *Lease
		err error
	}
	run := make(chan acquired, 1)
	go func() {
		l, err := Acquire(ctx, o)
		run <- acquired{l, err}
	}()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if in, err := Connect(ctx, cfg); err == nil {
			release()
			t.Fatalf("a run started daemon %d while scrim proxy was starting its own", in.PID)
		}
	}
	release()
	a := <-run
	if a.err != nil {
		t.Fatalf("the run after the release: %v", a.err)
	}
	_ = a.l.Release(ctx)
}

// TestStopIdleBackgroundWaitsForAnExitingDaemon: a background daemon that
// has stopped answering on its admin socket but has not exited yet still
// holds the state file (CI: `scrim proxy --capture` right after a run's
// daemon reached its idle timeout, "SQLite file ... is in use by process
// N"). Its info file names it: scrim proxy waits for it to exit.
func TestStopIdleBackgroundWaitsForAnExitingDaemon(t *testing.T) {
	h := newHarness(t, seed(t, "tok-"))
	cfg, err := config.Build(h.opts.Config)
	if err != nil {
		t.Fatal(err)
	}
	exiting := exec.Command("sleep", "1")
	if err := exiting.Start(); err != nil {
		t.Fatal(err)
	}
	reaped := make(chan struct{})
	go func() { _ = exiting.Wait(); close(reaped) }()
	b, _ := json.Marshal(Info{PID: exiting.Process.Pid, ExitWhenIdle: true})
	if err := os.WriteFile(InfoPath("unix:"+h.admin), b, 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	pid, release, err := StopIdleBackground(context.Background(), cfg, filepath.Join(h.dir, "run-daemon.lock"))
	release()
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-reaped:
	default:
		t.Fatalf("returned after %v while the exiting daemon (pid %d) still ran", time.Since(start), exiting.Process.Pid)
	}
	if pid != exiting.Process.Pid {
		t.Errorf("reported pid %d, want %d", pid, exiting.Process.Pid)
	}
}

// TestStopIdleBackgroundNeedsNoRuntimeDir: with no background daemon,
// scrim proxy starts whether or not the spawn lock can be created (CI: the
// leak suite's XDG_RUNTIME_DIR holds a file named scrim).
func TestStopIdleBackgroundNeedsNoRuntimeDir(t *testing.T) {
	h := newHarness(t, seed(t, "tok-"))
	cfg, err := config.Build(h.opts.Config)
	if err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(h.dir, "scrim")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	pid, release, err := StopIdleBackground(context.Background(), cfg, filepath.Join(blocker, "run-daemon.lock"))
	release()
	if err != nil || pid != 0 {
		t.Fatalf("pid %d, err %v", pid, err)
	}
}
