// SPDX-License-Identifier: AGPL-3.0-only

package ca

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// lockHelperEnv makes the test binary, started by
// TestLockDirExcludesAnotherProcess, hold the CA directory's exclusive lock
// until its stdin closes.
const lockHelperEnv = "SCRIM_CA_TEST_LOCK_HELPER"

func TestLockDirHelperProcess(t *testing.T) {
	dir := os.Getenv(lockHelperEnv)
	if dir == "" {
		t.Skip("helper process for TestLockDirExcludesAnotherProcess")
	}
	unlock, err := lockDir(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = os.Stdout.WriteString("locked\n")
	_, _ = io.Copy(io.Discard, os.Stdin)
	unlock()
}

// acquired reports whether lockDir(dir, exclusive) returns within wait, and
// releases the lock it got.
func acquired(t *testing.T, dir string, exclusive bool, wait time.Duration) bool {
	t.Helper()
	got := make(chan func(), 1)
	go func() {
		unlock, err := lockDir(dir, exclusive)
		if err != nil {
			unlock = func() {}
		}
		got <- unlock
	}()
	select {
	case unlock := <-got:
		unlock()
		return true
	case <-time.After(wait):
		// Release it as soon as it is granted, so it never blocks the next
		// lock the test takes.
		go func() { (<-got)() }()
		return false
	}
}

// The lock is what keeps a writer from replacing state.json while a reader
// has it open; on Windows such a rename fails (PR #330's Windows run of
// TestRunPicksUpRotationFromAnotherProcess).
func TestLockDirExcludes(t *testing.T) {
	dir := t.TempDir()
	unlock, err := lockDir(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if !acquired(t, dir, false, 5*time.Second) {
		t.Fatal("a second shared lock waited for the first")
	}
	writer := make(chan struct{})
	go func() {
		u, err := lockDir(dir, true)
		if err != nil {
			t.Error(err)
		} else {
			u()
		}
		close(writer)
	}()
	select {
	case <-writer:
		t.Fatal("the exclusive lock was granted while a shared lock was held")
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	select {
	case <-writer:
	case <-time.After(5 * time.Second):
		t.Fatal("the exclusive lock was not granted after the shared lock was released")
	}

	unlock, err = lockDir(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if acquired(t, dir, false, 300*time.Millisecond) {
		t.Fatal("a shared lock was granted while the exclusive lock was held")
	}
	unlock()
}

func TestLockDirExcludesAnotherProcess(t *testing.T) {
	if os.Getenv(lockHelperEnv) != "" {
		t.Skip("in the helper process")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cmd := exec.Command(exe, "-test.run=^TestLockDirHelperProcess$", "-test.count=1") // #nosec G204 -- the test binary itself
	cmd.Env = append(os.Environ(), lockHelperEnv+"="+dir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close(); _ = cmd.Wait() }()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "locked\n" {
		t.Fatalf("helper: %q, %v", line, err)
	}
	go func() { _, _ = io.Copy(io.Discard, stdout) }()
	if acquired(t, dir, false, 300*time.Millisecond) {
		t.Fatal("a shared lock was granted while another process held the exclusive lock")
	}
	_ = stdin.Close()
	if !acquired(t, dir, true, 10*time.Second) {
		t.Fatal("the lock was not granted after the other process released it")
	}
}

// A runtime reading a CA bundle file, a virus scanner or the indexer may
// have the destination open when it is replaced. On Windows the rename
// fails while that handle is open, so it is retried until the handle is
// closed.
func TestWriteFileAtomicWhileTargetIsOpen(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bundle.pem")
	if err := os.WriteFile(p, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := os.Open(p) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- writeFileAtomic(p, []byte("new\n"), 0o600) }()
	time.Sleep(200 * time.Millisecond)
	_ = r.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(renameRetryLimit()):
		t.Fatal("writeFileAtomic did not return after the reader closed the file")
	}
	b, err := os.ReadFile(p) // #nosec G304 -- test file
	if err != nil || string(b) != "new\n" {
		t.Fatalf("content %q, %v", b, err)
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".bundle.pem.tmp-*"))
	if len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

// renameRetryLimit is how long a test waits for writeFileAtomic.
func renameRetryLimit() time.Duration { return 10 * time.Second }

// Two managers on one directory, both rotating while the daemon's Run
// reloads after every change: no rotation fails and both end on the same
// generations. Without the lock on Windows a rotation failed renaming
// state.json while the reload had it open.
func TestConcurrentRotateAndReload(t *testing.T) {
	c := newClock()
	dir := privateDir(t)
	daemon, _ := openTest(t, dir, c)
	cli, _ := openTest(t, dir, c)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		daemon.Run(ctx, func() {})
		close(done)
	}()
	defer func() { cancel(); <-done }()

	const rounds = 15
	var wg sync.WaitGroup
	errs := make(chan error, 2*rounds)
	for _, m := range []*Manager{daemon, cli} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range rounds {
				if err := m.Rotate(context.Background()); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	var all []error
	for err := range errs {
		all = append(all, err)
	}
	if err := errors.Join(all...); err != nil {
		t.Fatal(err)
	}
	if err := cli.reload(); err != nil {
		t.Fatal(err)
	}
	if err := daemon.reload(); err != nil {
		t.Fatal(err)
	}
	if daemon.TrustBundlePEM() != cli.TrustBundlePEM() {
		t.Fatal("daemon and CLI disagree after concurrent rotations")
	}
}
