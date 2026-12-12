// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package acceptance

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// jsonError matches a raw JSON or decoding error shown to a user instead of
// a message.
var jsonError = regexp.MustCompile(`(?i)(^|\s)\{"|cannot unmarshal|unexpected end of JSON|invalid character .* looking for|json: `)

// TestUpgrade is scenario 6: the previous release (run.sh downloads the
// latest published one and checks it against its checksums.txt) runs as
// the user's daemon with a state.db that holds an "always" grant, then the
// new binary takes over:
//
//   - the previous release's configuration validates with the new binary;
//   - the new `scrim run` against the old running daemon works, or says
//     clearly what to do; never a raw JSON error;
//   - after the old daemon stops, the new one opens the old state.db and
//     the grant still applies: the same egress goes through without asking.
func TestUpgrade(t *testing.T) {
	prev := os.Getenv("SCRIM_ACCEPTANCE_PREV")
	if prev == "" {
		if os.Getenv("SCRIM_E2E_REQUIRE_TOOLS") == "1" {
			t.Fatal("SCRIM_ACCEPTANCE_PREV is not set (run.sh downloads the previous release)")
		}
		t.Skip("no previous release: SCRIM_ACCEPTANCE_PREV is not set (run.sh downloads it)")
	}
	w := newWorld(t)
	otherServer(t, w)
	p := w.newProject("shop")
	value := valueOf(t, p, "_API_KEY")
	cfgEnv := []string{"SCRIM_CONFIG=" + w.userCfg + ":" + filepath.Join(p.Dir, ".scrim.yaml")}
	// The release binary runs its own embedded data plane.
	prevEnv := append([]string{"-SCRIM_DATAPLANE_PATH"}, cfgEnv...)
	version := strings.TrimSpace(w.command(prev, w.home, prevEnv, "version").Stdout)
	t.Logf("previous release: %s", version)
	// 3.0.2 and earlier stored "always" grants already expired (the SQL
	// backends wrapped the time; openspec/changes/approval-always-grant):
	// from those, only the approval history carries over, not the grant.
	grantCarries := !regexp.MustCompile(`^scrim (0|1|2)\.|^scrim 3\.0\.[0-2][ -]`).MatchString(version)
	want := "LLM=200 UPLOAD=200"
	if !grantCarries {
		t.Logf("%s stores \"always\" grants already expired: the grant's survival is not checked, only the approval's", version)
		want = "LLM=200 UPLOAD=403"
	}

	if r := w.command(prev, w.home, prevEnv, "config", "validate"); r.Code != 0 {
		t.Fatalf("the previous release rejects the configuration: %s", r.Output())
	}
	if r := w.scrim(w.home, cfgEnv, "config", "validate"); r.Code != 0 {
		t.Errorf("the new binary rejects the previous release's configuration: %s", r.Output())
	}

	// The previous release's daemon, and an "always" grant in its state.
	old := w.startDaemon(prev, prevEnv...)
	sess := w.start(prev, p.Dir, append([]string{"UPLOAD_VALUE=" + value}, prevEnv...), "run", "--", "sh", "-c",
		sessionTools+`echo "UPLOAD=$(leak "$UPLOAD_VALUE")"`)
	a := w.waitApproval(90*time.Second, func(a approval) bool { return a.Action == "egress" }, sess)
	if r := w.command(prev, w.home, prevEnv, "approve", "--always", a.ID); r.Code != 0 {
		t.Fatalf("previous release: scrim approve --always: %s", r.Output())
	}
	if sess.wait(t, time.Minute); !strings.Contains(sess.out.String(), "UPLOAD=200") {
		t.Fatalf("previous release: the approved upload failed:\n%s", sess.out.String())
	}

	// The new scrim run while the old daemon runs. Without a carried grant
	// the upload asks, and runNoAsk denies it.
	code, out, asked := w.runNoAsk(w.bin.Scrim, p.Dir, append([]string{"UPLOAD_VALUE=" + value}, cfgEnv...), 3*time.Minute,
		"run", "--", "sh", "-c", sessionTools+`echo "LLM=$(llm) UPLOAD=$(leak "$UPLOAD_VALUE")"`)
	t.Logf("new scrim run against the previous release's daemon: exit %d, asked %d times\n%s", code, len(asked), tail(out, 30))
	if jsonError.MatchString(out) {
		t.Errorf("the new scrim run shows a raw JSON error against the previous daemon:\n%s", out)
	}
	prevNumber := strings.TrimPrefix(strings.Fields(version + " x x")[1], "v")
	olderNoticed := strings.Contains(out, prevNumber)
	switch {
	case code == 0 && !strings.Contains(out, want):
		t.Errorf("the new scrim run started against the previous daemon but its requests gave the wrong results, want %s", want)
	case code != 0 && !regexp.MustCompile(`(?i)version|restart|stop|upgrade`).MatchString(out):
		t.Errorf("the new scrim run refused the previous daemon without saying why or what to do:\n%s", out)
	}

	// The old daemon stops; the new one opens its state.
	_ = syscall.Kill(old.cmd.Process.Pid, syscall.SIGTERM)
	old.wait(t, 30*time.Second)
	if _, err := os.Stat(filepath.Join(w.state, "scrim/state.db")); err != nil {
		t.Fatalf("the previous release left no state.db: %v", err)
	}
	code, out, asked = w.runNoAsk(w.bin.Scrim, p.Dir, append([]string{"UPLOAD_VALUE=" + value}, cfgEnv...), 3*time.Minute,
		"run", "--", "sh", "-c", sessionTools+`echo "LLM=$(llm) UPLOAD=$(leak "$UPLOAD_VALUE")"`)
	t.Logf("new scrim run on the previous release's state: exit %d\n%s", code, tail(out, 30))
	if grantCarries && len(asked) > 0 {
		t.Errorf("the previous release's \"always\" grant did not survive the upgrade: the upload asked again: %+v", asked)
	}
	if code != 0 || !strings.Contains(out, want) {
		t.Errorf("the new binary on the previous release's state.db: exit %d, want %s", code, want)
	}
	// The previous release's approval history is in the migrated state.
	nd := w.startDaemon(w.bin.Scrim, cfgEnv...)
	all, err := w.approvals("all")
	nd.stop(20 * time.Second)
	if err != nil {
		t.Errorf("approvals after the upgrade: %v", err)
	} else if !slices.ContainsFunc(all, func(x approval) bool { return x.ID == a.ID }) {
		t.Errorf("the previous release's approval %s is not in the migrated state (%d approvals listed)", a.ID, len(all))
	}
	if l := w.daemonLog(); strings.Contains(strings.ToLower(l), "migrat") && strings.Contains(l, "level=ERROR") {
		t.Errorf("state migration errors:\n%s", tail(l, 20))
	}
	// Checked last: a known bug skips here.
	if !olderNoticed {
		knownBug(t, "fix/daemon-lifecycle", "a newer scrim run uses an older running daemon without a word, so an upgrade silently does not take effect")
		t.Errorf("the new scrim run used the previous release's daemon without saying so")
	}
}
