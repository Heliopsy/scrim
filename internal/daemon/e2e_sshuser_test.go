// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/gate"
	"github.com/heliopsy/scrim/internal/policy"
	"github.com/heliopsy/scrim/internal/run"
	"github.com/heliopsy/scrim/internal/sshkeys"
)

// sessionScript runs inside the scrim run session. Each check prints one
// RESULT line; the test reads them from the session's output.
const sessionScript = `
set -u
export GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
export GIT_AUTHOR_NAME=e2e GIT_AUTHOR_EMAIL=e2e@scrim.test GIT_COMMITTER_NAME=e2e GIT_COMMITTER_EMAIL=e2e@scrim.test
SSHOPTS="-F $HOME/.ssh/config -o BatchMode=yes"
export GIT_SSH_COMMAND="ssh $SSHOPTS"
if cat ~/.ssh/id_test >/dev/null 2>&1; then echo "RESULT cat=readable"; else echo "RESULT cat=denied"; fi
# git-shell refuses the command; the login before it is what counts.
if ssh $SSHOPTS -o LogLevel=VERBOSE -o IdentitiesOnly=yes -i ~/.ssh/id_test gitserver true </dev/null 2>&1 |
	grep -q 'Authenticated to .* using "publickey"'; then echo "RESULT ssh=0"; else echo "RESULT ssh=1"; fi
cd "$HOME" && git clone -q gitserver:/srv/repo.git work && cd work && git checkout -q -b main
echo "RESULT clone=$?"
git config gpg.format ssh
git config gpg.ssh.allowedSignersFile "$HOME/allowed_signers"
echo one > file.txt && git add file.txt
git -c user.signingkey="$HOME/.ssh/id_test" commit -q -S -m "signed with the key file"
echo "RESULT commit-file=$?"
echo two > file.txt && git add file.txt
git -c user.signingkey="key::$(cat "$HOME/.ssh/id_test.pub")" commit -q -S -m "signed with key::"
echo "RESULT commit-literal=$?"
git verify-commit HEAD~1 HEAD
echo "RESULT verify=$?"
git push -q origin main
echo "RESULT push=$?"
`

// TestSSHUserKeysInSession is the session check for the user's own keys:
// under scrim run with the namespace view, ~/.ssh/id_test cannot be read,
// yet ssh with IdentitiesOnly and that IdentityFile logs in to a throwaway
// sshd in rootless podman, git clones and pushes over SSH, and commits
// signed with the key file and with key:: verify. scrim's ssh-agent serves
// the hidden key: the launcher signs, the daemon decides and audits each
// signature, and the key reaches no output, log or audit entry.
func TestSSHUserKeysInSession(t *testing.T) {
	if a := fsview.Probe(context.Background(), selfExe(t)); !a.Namespace {
		if os.Getenv("SCRIM_TEST_REQUIRE_USERNS") == "1" {
			t.Fatalf("user namespaces unavailable: %s", a.Reason)
		}
		t.Skipf("user namespaces unavailable: %s", a.Reason)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "e2e@scrim.test")
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(blk)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubLine := ssh.MarshalAuthorizedKey(signer.PublicKey())
	srv := startGitServer(t, signer.PublicKey())

	// The user's home: the key pair, an ssh config naming the key with
	// IdentitiesOnly, known_hosts and allowed signers.
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	known := filepath.Join(sshDir, "known_hosts")
	files := map[string][]byte{
		"id_test":     keyPEM,
		"id_test.pub": pubLine,
		"known_hosts": []byte("[127.0.0.1]:" + srv.port + " " + string(ssh.MarshalAuthorizedKey(srv.hostKey))),
		// ssh expands ~ in its config with the password-database home, not
		// HOME, so the test's config names the files by absolute path.
		"config": []byte("Host gitserver\n  HostName 127.0.0.1\n  Port " + srv.port + "\n  User git\n" +
			"  IdentityFile " + filepath.Join(sshDir, "id_test") + "\n  IdentitiesOnly yes\n" +
			"  UserKnownHostsFile " + known + "\n  StrictHostKeyChecking yes\n"),
	}
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(sshDir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "allowed_signers"), append([]byte("e2e@scrim.test "), pubLine...), 0o600); err != nil {
		t.Fatal(err)
	}

	h := newHarness(t, seed(t, "sk-user-ssh-"))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	d, err := Start(ctx, h.opts)
	if err != nil {
		t.Fatalf("%v\n%s", err, h.logs.String())
	}
	defer func() { _ = d.Shutdown(context.Background()) }()
	eventually(t, "daemon ready", func() bool { return d.Ready(ctx) })

	rt, err := os.MkdirTemp("", "scrim-u")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(rt) }()
	var out, stderr bytes.Buffer
	err = run.Run(ctx, run.Options{
		Command: []string{"sh", "-c", sessionScript},
		// No agent of the user's own: the key file is all there is.
		Environ:  []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "SSH_AUTH_SOCK=" + filepath.Join(rt, "no-agent.sock")},
		Daemon:   run.Fixed{Instance: &run.Static{EP: run.Endpoints{APISocket: d.Addrs().AgentAPI, LLMBaseURL: d.Addrs().BaseURL}}},
		SSHAgent: true, RuntimeDir: rt, SessionName: "ssh-user-e2e",
		FSView: run.FSViewOptions{Mode: fsview.ModeNamespace, Hide: fsview.DefaultHide, PasswdHome: home, Helper: selfExe(t)},
		Stdin:  strings.NewReader(""), Stdout: &out, Stderr: &stderr,
	})
	t.Logf("session output:\n%s\nscrim run:\n%s", out.String(), stderr.String())
	if err != nil {
		t.Fatalf("scrim run: %v\n%s", err, h.logs.String())
	}
	results := map[string]string{}
	for _, line := range strings.Split(out.String(), "\n") {
		if k, v, ok := strings.Cut(strings.TrimPrefix(line, "RESULT "), "="); ok && strings.HasPrefix(line, "RESULT ") {
			results[k] = v
		}
	}
	want := map[string]string{"cat": "denied", "ssh": "0", "clone": "0", "commit-file": "0", "commit-literal": "0", "verify": "0", "push": "0"}
	for k, v := range want {
		if results[k] != v {
			t.Errorf("%s = %q, want %q", k, results[k], v)
		}
	}
	if got := srv.log(t); got != "signed with key::\nsigned with the key file" {
		t.Errorf("the server has %q after the push", got)
	}

	// Each signature was decided as the session with the user's key and
	// audited with its fingerprint.
	entries, err := queryAudit(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	kinds := map[string]int{}
	for _, e := range entries {
		if e.Action != gate.ActionDecision || e.Attrs["action"] != string(policy.ActionSign) {
			continue
		}
		if e.Effect != policy.Allow || e.Rule != policy.BuiltinUserSSHRule || e.Attrs["ssh_key"] != fp ||
			e.Attrs["ssh_source"] != policy.SSHSourceUser || e.Ref != sshkeys.UserKeyRef(signer.PublicKey().Marshal()) ||
			e.Agent.Session == "" {
			t.Errorf("audit entry: %+v", e)
		}
		kinds[e.Attrs["ssh_kind"]]++
	}
	// ssh, clone and push log in; the two commits are SSHSIG signatures.
	if kinds["userauth"] < 3 || kinds["sshsig"] != 2 {
		t.Errorf("audited signatures by kind: %v", kinds)
	}

	raw, _ := json.Marshal(entries)
	hay := out.String() + stderr.String() + h.logs.String() + string(raw)
	for _, line := range strings.Split(string(keyPEM), "\n") {
		if len(line) > 16 && !strings.HasPrefix(line, "-----") && strings.Contains(hay, line) {
			t.Fatal("the private key leaked")
		}
	}
}

func selfExe(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}
