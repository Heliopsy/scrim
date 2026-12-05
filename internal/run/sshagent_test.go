// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

// scrim run serves no ssh-agent on Windows (docs/limitations.md, Platforms).

package run

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/sshagent"
	"github.com/heliopsy/scrim/internal/sshuser"
)

func TestBuildSSHAgent(t *testing.T) {
	in := input("claude")
	in.Environ = append(in.Environ, "SSH_AUTH_SOCK=/tmp/ssh-x/agent.1", "SSH_AGENT_PID=42")
	if _, ok := vars(mustBuild(t, in))["SSH_AUTH_SOCK"]; ok {
		t.Fatal("SSH_AUTH_SOCK set although run.ssh-agent is off")
	}
	in.SSHAgent = true
	p := mustBuild(t, in)
	if v := vars(p)["SSH_AUTH_SOCK"]; v.Value != "/run/user/1000/scrim/run/s1/"+FileSSHAgent {
		t.Fatalf("SSH_AUTH_SOCK = %q", v.Value)
	}
	if !slices.Contains(p.Unset, "SSH_AGENT_PID") {
		t.Errorf("SSH_AGENT_PID is kept: %v", p.Unset)
	}
	if !slices.ContainsFunc(p.Warnings, func(w string) bool { return strings.Contains(w, "SSH_AUTH_SOCK") }) {
		t.Errorf("replacing the user's agent is not said: %v", p.Warnings)
	}
	// Without a session there is nobody for scrim's agent to sign as.
	in.Token = false
	if _, ok := vars(mustBuild(t, in))["SSH_AUTH_SOCK"]; ok {
		t.Error("SSH_AUTH_SOCK set without a session")
	}
}

// sessionKeys is a stand-in for the control plane's keyring: it records who
// asked.
type sessionKeys struct {
	mu  sync.Mutex
	ids []identity.Identity
}

func (s *sessionKeys) Keys(_ context.Context, id identity.Identity, _ []sshagent.Binding) ([]sshagent.Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ids = append(s.ids, id)
	return []sshagent.Key{}, nil
}

func (s *sessionKeys) Sign(context.Context, identity.Identity, sshagent.SignRequest) (sshagent.Signature, error) {
	return sshagent.Signature{}, nil
}

func TestPrepareServesSSHAgentAsTheSession(t *testing.T) {
	h := newHarness(t, false)
	keys := &sessionKeys{}
	h.api.API.SSH = keys
	p, err := Prepare(context.Background(), Options{Command: []string{"true"}, Environ: baseEnv(t),
		Daemon: h.daemon(), SSHAgent: true, RuntimeDir: shortDir(t)})
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(p.Dir, FileSSHAgent)
	st, err := os.Stat(sock)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("socket: %v %v", st, err)
	}
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agent.NewClient(c).List(); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	keys.mu.Lock()
	ids := keys.ids
	keys.mu.Unlock()
	if len(ids) != 1 || ids[0].Source != identity.SourceSession || ids[0].SessionID != p.Session.ID {
		t.Fatalf("the agent asked as %+v", ids)
	}
	p.Close(context.Background())
	if _, err := net.Dial("unix", sock); err == nil {
		t.Fatal("the agent socket outlives the session")
	}
}

// shortDir is a session root short enough for a Unix socket path.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "scrim-r")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// sshKeyHome writes, under a new temporary home, an unencrypted ed25519
// key without a .pub (id_plain) and a file that looks like a key but does
// not parse (id_broken). It returns the home and id_plain's public key.
func sshKeyHome(t *testing.T) (string, ssh.PublicKey, []byte) {
	t.Helper()
	home := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	privPEM := pem.EncodeToMemory(blk)
	for rel, data := range map[string][]byte{
		".ssh/id_plain":  privPEM,
		".ssh/id_broken": []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nbm9wZQ==\n-----END OPENSSH PRIVATE KEY-----\n"),
	} {
		p := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home, pub, privPEM
}

// checkStandIn fails unless data is pub's authorized_keys line and holds
// nothing of the private key.
func checkStandIn(t *testing.T, data []byte, pub ssh.PublicKey, privPEM []byte) {
	t.Helper()
	if bytes.Contains(data, []byte("PRIVATE")) {
		t.Fatalf("the stand-in holds a private key: %q", data)
	}
	for _, line := range strings.Split(string(privPEM), "\n") {
		if len(line) > 16 && !strings.HasPrefix(line, "-----") && bytes.Contains(data, []byte(line)) {
			t.Fatal("the stand-in holds private key material")
		}
	}
	got, comment, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil || !bytes.Equal(got.Marshal(), pub.Marshal()) || comment != "~/.ssh/id_plain" {
		t.Fatalf("stand-in %q: key %v, comment %q, err %v", data, got, comment, err)
	}
}

// TestStandInSSHKeys: the hidden entry of a key file scrim's agent serves
// becomes a read-only replacement holding its public half; a file it does
// not serve and scrim's own files stay hidden.
func TestStandInSSHKeys(t *testing.T) {
	home, pub, privPEM := sshKeyHome(t)
	entry := func(rel string, own bool) fsview.Entry {
		return fsview.Entry{Home: rel, Target: filepath.Join(home, rel), Origin: fsview.HideOrigin, Own: own}
	}
	v := &fsview.Plan{Mode: fsview.ModeNamespace, Entries: []fsview.Entry{
		entry(".ssh/id_plain", false), entry(".ssh/id_broken", false),
	}}
	files, notes := sshuser.Discover(v)
	if len(files) != 1 || len(notes) != 1 {
		t.Fatalf("files %+v, notes %q", files, notes)
	}
	// The same file as one of scrim's own: never shown.
	v.Entries = append(v.Entries, entry(".ssh/id_plain", true))
	v.Entries[2].Target += "-own"
	files = append(files, sshuser.File{Path: v.Entries[2].Target, Name: "~/.ssh/id_plain-own", Pub: files[0].Pub})
	dir := filepath.Join(t.TempDir(), "fsview", "ssh-public")
	n, err := standInSSHKeys(v, dir, files)
	if err != nil || n != 1 {
		t.Fatalf("standInSSHKeys = %d, %v", n, err)
	}
	e := v.Entries[0]
	if e.Hidden() || !e.ReadOnly || e.Origin != fsview.SSHPublicOrigin || !strings.HasPrefix(e.Source, dir+string(filepath.Separator)) {
		t.Fatalf("id_plain entry = %+v", e)
	}
	data, err := os.ReadFile(e.Source)
	if err != nil {
		t.Fatal(err)
	}
	checkStandIn(t, data, pub, privPEM)
	if !v.Entries[1].Hidden() || !v.Entries[2].Hidden() {
		t.Errorf("an unserved or own file is shown: %+v", v.Entries[1:])
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".ssh/id_plain")); !bytes.Equal(b, privPEM) {
		t.Error("the real key file changed")
	}

	// The Seatbelt view cannot replace a file: the key stays denied.
	sb := &fsview.Plan{Mode: fsview.ModeSeatbelt, Entries: []fsview.Entry{entry(".ssh/id_plain", false)}}
	if n, err := standInSSHKeys(sb, filepath.Join(t.TempDir(), "sb"), files[:1]); err != nil || n != 0 || !sb.Entries[0].Hidden() {
		t.Errorf("seatbelt: standInSSHKeys = %d, %v, entry %+v", n, err, sb.Entries[0])
	}
}

// TestPrepareSSHKeyStandInHomeMirror: in the home mirror the hidden key's
// place links to its public half, as a tool profile's replacement does.
func TestPrepareSSHKeyStandInHomeMirror(t *testing.T) {
	home, pub, privPEM := sshKeyHome(t)
	h := newHarness(t, false)
	h.api.API.SSH = &sessionKeys{}
	env := setEnv(baseEnv(t), "HOME", home)
	p, err := Prepare(context.Background(), Options{Command: []string{"true"}, Environ: env, Daemon: h.daemon(),
		SSHAgent: true, RuntimeDir: shortDir(t),
		FSView: FSViewOptions{Mode: fsview.ModeHome, Hide: fsview.DefaultHide, PasswdHome: home}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close(context.Background())
	sh := p.Plan.FSView.SessionHome
	data, err := os.ReadFile(filepath.Join(sh, ".ssh/id_plain"))
	if err != nil {
		t.Fatalf("the mirror has no stand-in: %v", err)
	}
	checkStandIn(t, data, pub, privPEM)
	if _, err := os.Lstat(filepath.Join(sh, ".ssh/id_broken")); err == nil {
		t.Error("the mirror shows a key scrim's agent does not serve")
	}
	if !slices.ContainsFunc(p.Plan.Warnings, func(w string) bool { return strings.Contains(w, "~/.ssh/id_broken") }) {
		t.Errorf("the unusable key is not named: %q", p.Plan.Warnings)
	}
}
