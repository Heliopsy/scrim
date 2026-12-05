// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package sshuser

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/sshagent"
)

type testKey struct {
	priv ed25519.PrivateKey
	pub  ssh.PublicKey
	pem  []byte
}

func newKey(t *testing.T, passphrase string) testKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var blk *pem.Block
	if passphrase == "" {
		blk, err = ssh.MarshalPrivateKey(priv, "test")
	} else {
		blk, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{priv: priv, pub: s.PublicKey(), pem: pem.EncodeToMemory(blk)}
}

// home writes files under a temporary home and returns the view entries
// the namespace view would have for them.
func home(t *testing.T, files map[string][]byte, hidden ...string) *fsview.Plan {
	t.Helper()
	dir := t.TempDir()
	for rel, data := range files {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	v := &fsview.Plan{Mode: fsview.ModeNamespace}
	for _, rel := range hidden {
		v.Entries = append(v.Entries, fsview.Entry{Home: rel, Target: filepath.Join(dir, rel), Origin: fsview.HideOrigin})
	}
	return v
}

func TestDiscover(t *testing.T) {
	plain, enc, legacy := newKey(t, ""), newKey(t, "correct horse"), newKey(t, "")
	v := home(t, map[string][]byte{
		".ssh/id_plain":      plain.pem,
		".ssh/id_plain.pub":  ssh.MarshalAuthorizedKey(plain.pub),
		".ssh/id_enc":        enc.pem,
		".ssh/id_known":      []byte("example.org ssh-ed25519 AAAA\n"),
		".ssh/id_broken":     []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nbm9wZQ==\n-----END OPENSSH PRIVATE KEY-----\n"),
		".aws/id_elsewhere":  legacy.pem,
		".ssh/id_plain.copy": plain.pem,
	}, ".ssh/id_plain", ".ssh/id_enc", ".ssh/id_known", ".ssh/id_broken", ".aws/id_elsewhere", ".ssh/id_plain.copy")
	files, notes := Discover(v)
	if len(files) != 3 {
		t.Fatalf("files = %+v", files)
	}
	got := map[string]File{}
	for _, f := range files {
		got[f.Name] = f
	}
	// A copy of a key is its own file: the view shows each its public half.
	if f := got["~/.ssh/id_plain.copy"]; !bytes.Equal(f.Pub.Marshal(), plain.pub.Marshal()) {
		t.Errorf("copy of the plain key: %+v", f)
	}
	if f := got["~/.ssh/id_plain"]; f.Encrypted || !bytes.Equal(f.Pub.Marshal(), plain.pub.Marshal()) {
		t.Errorf("plain key: %+v", f)
	}
	if f := got["~/.ssh/id_enc"]; !f.Encrypted || !bytes.Equal(f.Pub.Marshal(), enc.pub.Marshal()) {
		t.Errorf("encrypted key: %+v", f)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "~/.ssh/id_broken") {
		t.Errorf("notes = %q", notes)
	}
	noLeak(t, strings.Join(notes, "\n"), plain, enc)
}

// TestStandIn: the stand-in is the key's authorized_keys line named after
// the file, holds nothing of the private key, and parses as the public key
// (what ssh -i reads). A name that cannot be a comment is left out.
func TestStandIn(t *testing.T) {
	plain, enc := newKey(t, ""), newKey(t, "correct horse")
	v := home(t, map[string][]byte{".ssh/id_plain": plain.pem, ".ssh/id_enc": enc.pem}, ".ssh/id_plain", ".ssh/id_enc")
	files, _ := Discover(v)
	if len(files) != 2 {
		t.Fatalf("files = %+v", files)
	}
	for _, f := range files {
		k := plain
		if f.Encrypted {
			k = enc
		}
		got := StandIn(f)
		noLeak(t, string(got), plain, enc)
		if bytes.Contains(got, []byte("PRIVATE")) {
			t.Fatalf("%s stand-in holds a private key: %q", f.Name, got)
		}
		pub, comment, _, rest, err := ssh.ParseAuthorizedKey(got)
		if err != nil || len(rest) != 0 || !bytes.Equal(pub.Marshal(), k.pub.Marshal()) || comment != f.Name {
			t.Errorf("%s stand-in %q: key %v, comment %q, rest %q, err %v", f.Name, got, pub, comment, rest, err)
		}
	}
	bad := files[0]
	bad.Name = "~/.ssh/id_\nevil"
	if got := StandIn(bad); bytes.Count(got, []byte("\n")) != 1 || strings.Contains(string(got), "evil") {
		t.Errorf("a name with a newline went into the line: %q", got)
	}
}

// fakeDaemon stands in for the control plane: it offers one catalog key,
// allows or denies user-key signatures as told and records what it saw.
type fakeDaemon struct {
	mu      sync.Mutex
	catalog []sshagent.Key
	deny    bool
	checked []string
	signed  int
	offered []sshagent.Key
}

func (d *fakeDaemon) SSHKeys(context.Context, []sshagent.Binding) ([]sshagent.Key, error) {
	return d.catalog, nil
}

func (d *fakeDaemon) SSHSign(context.Context, sshagent.SignRequest) (sshagent.Signature, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.signed++
	return sshagent.Signature{Format: "catalog"}, nil
}

func (d *fakeDaemon) SSHUserKeys(_ context.Context, _ []sshagent.Binding, keys []sshagent.Key) ([]sshagent.Key, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.offered = keys
	return keys, nil
}

func (d *fakeDaemon) SSHUserCheck(_ context.Context, name string, _ sshagent.SignRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.checked = append(d.checked, name)
	if d.deny {
		return agenttools.Errorf(agenttools.CodeDenied, "ssh signature refused: denied by policy")
	}
	return nil
}

// userAgent serves an x/crypto keyring as the user's own ssh-agent.
func userAgent(t *testing.T, keys ...testKey) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "scrim-ua")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ring := agent.NewKeyring()
	for _, k := range keys {
		if err := ring.Add(agent.AddedKey{PrivateKey: k.priv, Comment: "own@laptop"}); err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer func() { _ = c.Close() }(); _ = agent.ServeAgent(ring, c) }()
		}
	}()
	return sock
}

func verify(t *testing.T, pub ssh.PublicKey, data []byte, sig sshagent.Signature) {
	t.Helper()
	if err := pub.Verify(data, &ssh.Signature{Format: sig.Format, Blob: sig.Blob, Rest: sig.Rest}); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}

// TestBackend: the session agent lists the catalog's keys, the hidden key
// files that can be used (plain ones, and encrypted ones the user's agent
// holds) and the user's agent's other keys; it signs a plain file key
// itself and has the user's agent sign the others, each only after the
// control plane allowed it; a denial signs nothing; a catalog key goes to
// the control plane; no key material reaches an error or log line.
func TestBackend(t *testing.T) {
	plain, enc, agentOnly, lost, cat := newKey(t, ""), newKey(t, "pw"), newKey(t, ""), newKey(t, "pw2"), newKey(t, "")
	v := home(t, map[string][]byte{".ssh/id_plain": plain.pem, ".ssh/id_enc": enc.pem, ".ssh/id_lost": lost.pem},
		".ssh/id_plain", ".ssh/id_enc", ".ssh/id_lost")
	files, _ := Discover(v)
	d := &fakeDaemon{catalog: []sshagent.Key{{Blob: cat.pub.Marshal(), Comment: "scrim:deploy"}}}
	var logs bytes.Buffer
	b := &Backend{Daemon: d, UserAgent: userAgent(t, enc, agentOnly), Log: slog.New(slog.NewTextHandler(&logs, nil))}
	b.SetFiles(files)
	if notes := b.Notes(); len(notes) != 1 || !strings.Contains(notes[0], "~/.ssh/id_lost") || !strings.Contains(notes[0], "ssh-add") {
		t.Fatalf("notes = %q", notes)
	}
	ctx := context.Background()

	keys, err := b.SSHKeys(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, k := range keys {
		names = append(names, k.Comment)
	}
	if strings.Join(names, ",") != "scrim:deploy,~/.ssh/id_plain,~/.ssh/id_enc,agent:own@laptop" {
		t.Fatalf("listed %v", names)
	}

	data := []byte("data to sign")
	for _, k := range []testKey{plain, enc, agentOnly} {
		sig, err := b.SSHSign(ctx, sshagent.SignRequest{Key: k.pub.Marshal(), Data: data})
		if err != nil {
			t.Fatal(err)
		}
		verify(t, k.pub, data, sig)
	}
	if strings.Join(d.checked, ",") != "~/.ssh/id_plain,~/.ssh/id_enc,agent:own@laptop" {
		t.Fatalf("decided %v", d.checked)
	}
	if sig, err := b.SSHSign(ctx, sshagent.SignRequest{Key: cat.pub.Marshal(), Data: data}); err != nil || sig.Format != "catalog" || d.signed != 1 {
		t.Fatalf("catalog key: %+v %v", sig, err)
	}
	// The encrypted key the user's agent does not hold is never offered,
	// so a request for it goes to the control plane, which holds no such
	// key either.
	if _, err := b.SSHSign(ctx, sshagent.SignRequest{Key: lost.pub.Marshal(), Data: data}); err != nil || d.signed != 2 {
		t.Fatalf("lost key: %v", err)
	}

	d.deny = true
	var errs []string
	for _, k := range []testKey{plain, enc} {
		if _, err := b.SSHSign(ctx, sshagent.SignRequest{Key: k.pub.Marshal(), Data: data}); err == nil {
			t.Fatal("signed although the control plane denied it")
		} else {
			errs = append(errs, err.Error())
		}
	}
	noLeak(t, strings.Join(errs, "\n")+logs.String(), plain, enc, agentOnly, lost)
}

// TestBackendWithoutUserAgent: without an agent of the user's own (or one
// that does not answer) the plain key files still work, and an older
// control plane that cannot decide about user keys leaves the catalog's.
func TestBackendWithoutUserAgent(t *testing.T) {
	plain := newKey(t, "")
	files, _ := Discover(home(t, map[string][]byte{".ssh/id_plain": plain.pem}, ".ssh/id_plain"))
	b := &Backend{Daemon: &fakeDaemon{}, UserAgent: filepath.Join(t.TempDir(), "gone.sock")}
	b.SetFiles(files)
	keys, err := b.SSHKeys(context.Background(), nil)
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys %+v, %v", keys, err)
	}
	sig, err := b.SSHSign(context.Background(), sshagent.SignRequest{Key: plain.pub.Marshal(), Data: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	verify(t, plain.pub, []byte("x"), sig)

	old := &Backend{Daemon: oldDaemon{&fakeDaemon{}}}
	old.SetFiles(files)
	if keys, err := old.SSHKeys(context.Background(), nil); err != nil || len(keys) != 0 {
		t.Fatalf("old daemon: %+v, %v", keys, err)
	}
}

type oldDaemon struct{ *fakeDaemon }

func (oldDaemon) SSHUserKeys(context.Context, []sshagent.Binding, []sshagent.Key) ([]sshagent.Key, error) {
	return nil, errors.New("no such route in API v1")
}

func noLeak(t *testing.T, hay string, keys ...testKey) {
	t.Helper()
	for _, k := range keys {
		for _, line := range strings.Split(string(k.pem), "\n") {
			if len(line) > 16 && !strings.HasPrefix(line, "-----") && strings.Contains(hay, line) {
				t.Fatal("key material leaked")
			}
		}
		if bytes.Contains([]byte(hay), k.priv.Seed()) {
			t.Fatal("key bytes leaked")
		}
	}
}
