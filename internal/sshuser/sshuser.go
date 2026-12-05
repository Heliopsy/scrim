// SPDX-License-Identifier: AGPL-3.0-only

// Package sshuser serves the user's own ssh keys to a `scrim run` session
// (specs/credential-injection, "Session ssh-agent serves the user's own
// keys") without letting their bytes into it.
//
//	ssh, git ──▶ SSH_AUTH_SOCK ──▶ scrim run (launcher, outside the session)
//	             session socket    Backend: catalog keys ──▶ control plane
//	                               user keys: decide ──────▶ control plane
//	                                          sign: hidden key file, or the
//	                                          user's own ssh-agent
//
// The session filesystem view hides private key files under ~/.ssh (the
// run.fs-view-hide default). The launcher runs outside the view: it reads
// the hidden files and talks to the ssh-agent the user's SSH_AUTH_SOCK named
// when the session started. For every list and signature it asks the
// control plane (as the session) what policy says, and signs only after an
// allow. A key the user's agent holds is signed by that agent, with its own
// constraints and confirmations; a key file is read, parsed and wiped for
// each signature. An encrypted key file is used only through the user's
// agent: the launcher never asks for a passphrase.
package sshuser

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/sshagent"
	"github.com/heliopsy/scrim/internal/sshkeys"
)

// maxKeyFile bounds the size of a private key file read.
const maxKeyFile = 64 << 10

// agentTimeout bounds one exchange with the user's own ssh-agent, which
// may wait for a confirmation (ssh-add -c) or a security key touch.
const agentTimeout = 2 * time.Minute

// dialTimeout bounds connecting to the user's own ssh-agent.
const dialTimeout = 2 * time.Second

// File is a private key file the session's filesystem view hides.
type File struct {
	// Path is the file's absolute path.
	Path string
	// Name is how policy, approvals and audit entries name it:
	// `~/.ssh/id_ed25519`.
	Name string
	// Pub is its public key.
	Pub ssh.PublicKey
	// Encrypted is set for a key that needs a passphrase: it is used only
	// when the user's own agent holds it.
	Encrypted bool
}

// Discover returns the private key files among the view's hidden entries
// under a home directory's .ssh, one per entry: two files holding the same
// key are both returned (the backend offers the key once). Each is read
// once, outside the session, to learn its public key; the parsed key is
// wiped at once. Notes say which hidden files under .ssh are not used, and
// why.
func Discover(view *fsview.Plan) (files []File, notes []string) {
	if view == nil {
		return nil, nil
	}
	for _, e := range view.Entries {
		if !e.Hidden() || e.Dir || !strings.HasPrefix(e.Home, ".ssh/") {
			continue
		}
		f, ok, note := readFile(e.Target, "~/"+e.Home)
		if note != "" {
			notes = append(notes, note)
		}
		if ok {
			files = append(files, f)
		}
	}
	return files, notes
}

// StandIn is what the session sees in place of a hidden key file: its
// public key as an authorized_keys line (`<type> <base64> <name>`), built
// from the parsed public key, never from the file's bytes. ssh -i and
// IdentityFile read it as the key's public half and so pick the matching
// key from scrim's ssh-agent.
func StandIn(f File) []byte {
	line := bytes.TrimSuffix(ssh.MarshalAuthorizedKey(f.Pub), []byte("\n"))
	if validComment(f.Name) {
		line = append(append(line, ' '), f.Name...)
	}
	return append(line, '\n')
}

// validComment reports whether name can be the comment of an
// authorized_keys line: printable, on one line, not empty.
func validComment(name string) bool {
	if name == "" || len(name) > maxCommentLen || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// maxCommentLen bounds the comment of a stand-in line.
const maxCommentLen = 1024

// readFile learns the public key of one private key file. A file that is
// not a private key (a known_hosts, a config the user chose to hide) is
// skipped without a note.
func readFile(path, name string) (File, bool, string) {
	f := File{Path: path, Name: name}
	data, err := readKey(path)
	if err != nil {
		return f, false, ""
	}
	defer secret.WipeBytes(data)
	if !looksPrivate(data) {
		return f, false, ""
	}
	s, wipe, err := sshkeys.ParseKey(data)
	switch {
	case err == nil:
		f.Pub = s.PublicKey()
		wipe()
		return f, true, ""
	case errors.Is(err, sshkeys.ErrEncrypted):
		f.Encrypted = true
		var pp *ssh.PassphraseMissingError
		if errors.As(err, &pp) && pp.PublicKey != nil {
			f.Pub = pp.PublicKey
		} else if pub := readPub(path + ".pub"); pub != nil {
			f.Pub = pub
		} else {
			return f, false, name + " is encrypted and has no readable .pub next to it; scrim's ssh-agent cannot serve it to the session"
		}
		return f, true, ""
	default:
		return f, false, name + " is hidden from the session but scrim cannot use it: " + err.Error()
	}
}

func readKey(path string) ([]byte, error) {
	fh, err := os.Open(path) //nolint:gosec // a path the user's own view hides
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	st, err := fh.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxKeyFile {
		return nil, errors.New("not a key file")
	}
	data, err := io.ReadAll(io.LimitReader(fh, maxKeyFile+1))
	if err != nil || len(data) > maxKeyFile {
		secret.WipeBytes(data)
		return nil, errors.New("not a key file")
	}
	return data, nil
}

func looksPrivate(data []byte) bool {
	i := bytes.Index(data, []byte("-----BEGIN "))
	return i >= 0 && bytes.Contains(data[i:], []byte("PRIVATE KEY-----"))
}

func readPub(path string) ssh.PublicKey {
	data, err := os.ReadFile(path) //nolint:gosec // the public half of a hidden key
	if err != nil || len(data) > maxKeyFile {
		return nil
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil
	}
	return pub
}

// Daemon is the control plane as the session sees it; *localapi.Client
// implements it.
type Daemon interface {
	sshagent.Backend
	SSHUserKeys(ctx context.Context, bindings []sshagent.Binding, keys []sshagent.Key) ([]sshagent.Key, error)
	SSHUserCheck(ctx context.Context, name string, req sshagent.SignRequest) error
}

// Backend is the session ssh-agent's backend in the launcher: the catalog's
// keys from the control plane, and the user's own keys, decided by the
// control plane and signed here. It implements sshagent.Backend.
type Backend struct {
	Daemon Daemon
	// UserAgent is the user's own ssh-agent socket (the SSH_AUTH_SOCK the
	// session replaced); empty for none.
	UserAgent string
	Log       *slog.Logger

	files atomic.Pointer[[]File]
}

// SetFiles sets the hidden key files to serve. The launcher calls it once
// the view is built, before the session starts.
func (b *Backend) SetFiles(files []File) { b.files.Store(&files) }

// Notes says which hidden key files the session cannot use now: encrypted
// ones the user's own agent does not hold.
func (b *Backend) Notes() []string {
	fp := b.files.Load()
	if fp == nil {
		return nil
	}
	inAgent := map[string]bool{}
	for _, k := range b.agentKeys() {
		inAgent[string(k.Marshal())] = true
	}
	var out []string
	for _, f := range *fp {
		if f.Encrypted && !inAgent[string(f.Pub.Marshal())] {
			out = append(out, f.Name+" is encrypted and your ssh-agent does not hold it: ssh in the session cannot use it until you ssh-add it")
		}
	}
	return out
}

func (b *Backend) log() *slog.Logger {
	if b.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return b.Log
}

// userKey is one user key that can be signed with now.
type userKey struct {
	name  string
	blob  []byte
	file  *File // nil for a key only the user's agent holds
	agent bool  // the user's agent holds it
}

// candidates returns the user keys that can be signed with: every key in
// the user's agent, and each hidden key file that is not encrypted.
func (b *Backend) candidates() []userKey {
	var out []userKey
	index := map[string]int{}
	held := b.agentKeys()
	var files []File
	if fp := b.files.Load(); fp != nil {
		files = *fp
	}
	inAgent := map[string]bool{}
	for _, k := range held {
		inAgent[string(k.Marshal())] = true
	}
	for i := range files {
		f := &files[i]
		blob := f.Pub.Marshal()
		if _, dup := index[string(blob)]; dup || (f.Encrypted && !inAgent[string(blob)]) {
			continue
		}
		index[string(blob)] = len(out)
		out = append(out, userKey{name: f.Name, blob: blob, file: f, agent: inAgent[string(blob)]})
	}
	for _, k := range held {
		blob := k.Marshal()
		if _, dup := index[string(blob)]; dup {
			continue
		}
		name := "agent:" + k.Comment
		if k.Comment == "" {
			name = "agent:" + ssh.FingerprintSHA256(k)
		}
		index[string(blob)] = len(out)
		out = append(out, userKey{name: name, blob: blob, agent: true})
	}
	return out
}

func (b *Backend) dialAgent() (net.Conn, agent.ExtendedAgent, error) {
	if b.UserAgent == "" {
		return nil, nil, errors.New("no ssh-agent of your own")
	}
	c, err := net.DialTimeout("unix", b.UserAgent, dialTimeout)
	if err != nil {
		return nil, nil, err
	}
	_ = c.SetDeadline(time.Now().Add(agentTimeout))
	return c, agent.NewClient(c), nil
}

// agentKeys lists the user's own agent; nil when there is none or it does
// not answer.
func (b *Backend) agentKeys() []*agent.Key {
	if b.UserAgent == "" {
		return nil
	}
	c, ag, err := b.dialAgent()
	if err != nil {
		b.log().Debug("your own ssh-agent is not reachable", "error", err)
		return nil
	}
	defer func() { _ = c.Close() }()
	keys, err := ag.List()
	if err != nil {
		b.log().Warn("listing your own ssh-agent's keys failed", "error", err)
		return nil
	}
	return keys
}

// SSHKeys lists the catalog keys the control plane offers, then the user
// keys policy may let the session use on this connection.
func (b *Backend) SSHKeys(ctx context.Context, bindings []sshagent.Binding) ([]sshagent.Key, error) {
	keys, err := b.Daemon.SSHKeys(ctx, bindings)
	if err != nil {
		return nil, err
	}
	cands := b.candidates()
	if len(cands) == 0 {
		return keys, nil
	}
	have := map[string]bool{}
	for _, k := range keys {
		have[string(k.Blob)] = true
	}
	ask := make([]sshagent.Key, 0, len(cands))
	for _, c := range cands {
		if !have[string(c.blob)] {
			ask = append(ask, sshagent.Key{Blob: c.blob, Comment: c.name})
		}
	}
	if len(ask) == 0 {
		return keys, nil
	}
	user, err := b.Daemon.SSHUserKeys(ctx, bindings, ask)
	if err != nil {
		// An older scrim, or one that refuses: the catalog keys still work.
		b.log().Warn("scrim did not decide about your own ssh keys; they are not offered", "error", err)
		return keys, nil
	}
	return append(keys, user...), nil
}

// SSHSign signs with a user key after the control plane allowed it, and
// passes every other request to the control plane.
func (b *Backend) SSHSign(ctx context.Context, req sshagent.SignRequest) (sshagent.Signature, error) {
	var key *userKey
	for _, c := range b.candidates() {
		if bytes.Equal(c.blob, req.Key) {
			key = &c
			break
		}
	}
	if key == nil {
		return b.Daemon.SSHSign(ctx, req)
	}
	if err := b.Daemon.SSHUserCheck(ctx, key.name, req); err != nil {
		return sshagent.Signature{}, err
	}
	if key.agent {
		return b.signWithAgent(req)
	}
	return signWithFile(key.file, req)
}

// signWithAgent has the user's own agent sign, after binding its connection
// to the same server as the session's (so keys added with destination
// constraints, ssh-add -h, work).
func (b *Backend) signWithAgent(req sshagent.SignRequest) (sshagent.Signature, error) {
	c, ag, err := b.dialAgent()
	if err != nil {
		return sshagent.Signature{}, agenttools.Errorf(agenttools.CodeUnavailable, "your own ssh-agent is not reachable")
	}
	defer func() { _ = c.Close() }()
	for _, bd := range req.Bindings {
		payload := ssh.Marshal(struct {
			HostKey, SessionID, Signature []byte
			Forwarding                    bool
		}{bd.HostKey, bd.SessionID, bd.Signature, bd.Forwarding})
		// An agent without the extension signs without the binding.
		_, _ = ag.Extension("session-bind@openssh.com", payload)
	}
	pub, err := ssh.ParsePublicKey(req.Key)
	if err != nil {
		return sshagent.Signature{}, agenttools.Errorf(agenttools.CodeInvalid, "malformed key")
	}
	sig, err := ag.SignWithFlags(pub, req.Data, agent.SignatureFlags(req.Flags))
	if err != nil {
		return sshagent.Signature{}, agenttools.Errorf(agenttools.CodeDenied, "your own ssh-agent did not sign: %v", err)
	}
	return sshagent.Signature{Format: sig.Format, Blob: sig.Blob, Rest: sig.Rest}, nil
}

// signWithFile reads, parses, signs with and wipes one key file.
func signWithFile(f *File, req sshagent.SignRequest) (sshagent.Signature, error) {
	fail := func(why string) (sshagent.Signature, error) {
		return sshagent.Signature{}, agenttools.Errorf(agenttools.CodeUnavailable, "%s: %s", f.Name, why)
	}
	data, err := readKey(f.Path)
	if err != nil {
		return fail("cannot be read")
	}
	defer secret.WipeBytes(data)
	s, wipe, err := sshkeys.ParseKey(data)
	if err != nil {
		return fail(err.Error())
	}
	defer wipe()
	if !bytes.Equal(s.PublicKey().Marshal(), f.Pub.Marshal()) {
		return fail("the file changed since the session started")
	}
	sig, err := sshkeys.SignWith(s, req.Data, req.Flags)
	if err != nil {
		return fail(fmt.Sprintf("signing failed: %v", err))
	}
	return sshagent.Signature{Format: sig.Format, Blob: sig.Blob, Rest: sig.Rest}, nil
}
