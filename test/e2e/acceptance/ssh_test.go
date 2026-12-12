// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package acceptance

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSSHGit is scenario 2: ssh with the real system configuration (no -F)
// and git over ssh to a host on a public address, through scrim's
// ssh-agent with the user's own key. The first connection asks; `scrim
// approve --always` answers it; the session ends and its daemon with it; a
// new session, on a new daemon reading the same SQLite state, connects
// without asking.
func TestSSHGit(t *testing.T) {
	w := newWorld(t)
	key := userKey(t, w)

	// The repository on the git host.
	srv := filepath.Join(w.dir, "srv")
	seed := filepath.Join(w.dir, "seed")
	w.git(w.dir, "init", "-q", "--bare", "-b", "main", filepath.Join(srv, "repo.git"))
	w.write(filepath.Join(seed, "README.md"), "# repo\n")
	w.git(w.dir, "init", "-q", "-b", "main", seed)
	w.git(seed, "add", "README.md")
	w.git(seed, "commit", "-q", "-m", "initial")
	w.git(seed, "push", "-q", filepath.Join(srv, "repo.git"), "main")
	server := newGitSSHServer(t, w, sshHost, sshAddr, srv, key)
	// OpenSSH reads ~/.ssh from the passwd entry, not $HOME: the test's
	// known_hosts is named here. The system configuration (and the user's
	// own ~/.ssh/config) is still read: there is no -F.
	w.git(w.dir, "config", "--global", "core.sshCommand", "ssh -o UserKnownHostsFile="+filepath.Join(w.home, ".ssh/known_hosts"))

	work := filepath.Join(w.dir, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	url := "ssh://git@" + sshHost + "/repo.git"

	// Session 1: ssh -G with the system configuration, then a clone that
	// asks.
	first := w.start(w.bin.Scrim, work, nil, "run", "--", "sh", "-c",
		`/usr/bin/ssh -G somehost >/dev/null || { echo "ACCEPTANCE-FAIL: ssh -G exited $?"; exit 1; }
echo SSH-G-OK
git clone -q `+url+` clone1 || { echo "ACCEPTANCE-FAIL: git clone over ssh"; exit 1; }
echo CLONE-OK`)
	a := w.waitApproval(90*time.Second, func(a approval) bool {
		// The sandbox resolves the name from /etc/hosts, outside scrim's
		// resolver, so the approval may name the address.
		return strings.Contains(a.Ref, sshHost) || strings.Contains(a.Ref, sshAddr+":22")
	}, first)
	t.Logf("first connection asked: %+v", a)
	if r := w.scrim(w.home, nil, "approve", "--always", a.ID); r.Code != 0 {
		t.Fatalf("scrim approve --always: exit %d: %s", r.Code, r.Output())
	}
	code := first.wait(t, 2*time.Minute)
	out := first.out.String()
	t.Logf("session 1:\n%s", out)
	if !strings.Contains(out, "SSH-G-OK") {
		t.Fatalf("ssh -G with the system configuration failed in the session:\n%s", out)
	}
	if code != 0 || !strings.Contains(out, "CLONE-OK") {
		t.Fatalf("git clone over ssh failed in the session (exit %d)", code)
	}

	// A new daemon for the next session: stop the one the first session
	// used if it is still running (a detached daemon outlives its session).
	w.stopUserDaemon()

	// Session 2, on a new daemon: no question, clone, commit and push.
	code, out, asked := w.runNoAsk(w.bin.Scrim, work, nil, 2*time.Minute, "run", "--", "sh", "-c",
		`set -e
git clone -q `+url+` clone2
cd clone2
echo change >> README.md
git commit -q -am "pushed over ssh from a session"
git push -q origin main
echo PUSH-OK`)
	t.Logf("session 2:\n%s", out)
	if len(asked) > 0 {
		t.Errorf("the second session asked again after `approve --always` and a daemon restart: %+v", asked)
	}
	if code != 0 || !strings.Contains(out, "PUSH-OK") {
		t.Fatalf("clone, commit and push over ssh failed in the second session (exit %d)", code)
	}
	if got := w.git(srv, "--git-dir", filepath.Join(srv, "repo.git"), "log", "-1", "--format=%s", "main"); got != "pushed over ssh from a session" {
		t.Errorf("the push did not reach the git host: last commit %q", got)
	}
	t.Logf("%d authenticated ssh connections", server.connections())
}
