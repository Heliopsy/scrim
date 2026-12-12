// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package acceptance

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// gitSSHServer is a git host over ssh: it accepts one user key and runs
// git-upload-pack and git-receive-pack for repositories under root. The
// client side (the system's ssh with the system's configuration, git, the
// session's ssh-agent) is real; only the server is small.
type gitSSHServer struct {
	addr string
	root string
	env  []string

	mu       sync.Mutex
	accepted int // connections that authenticated
	execs    []string
}

// newGitSSHServer listens on addr:22 with a fresh host key, trusts user,
// and writes the host key to the user's known_hosts under host.
func newGitSSHServer(t *testing.T, w *world, host, addr, root string, user ssh.PublicKey) *gitSSHServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	s := &gitSSHServer{addr: net.JoinHostPort(addr, "22"), root: root, env: w.env()}
	cfg := &ssh.ServerConfig{
		MaxAuthTries: -1, // the session's agent offers every key it serves
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(k.Marshal(), user.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		t.Fatalf("git ssh server on %s (run the suite through run.sh, which adds the address): %v", s.addr, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c, cfg)
		}
	}()
	kh := filepath.Join(w.home, ".ssh/known_hosts")
	line := host + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + "\n"
	f, err := os.OpenFile(kh, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // test file
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(line)
	_ = f.Close()
	return s
}

func (s *gitSSHServer) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer func() { _ = c.Close() }()
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sc.Close() }()
	s.mu.Lock()
	s.accepted++
	s.mu.Unlock()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go s.session(ch, creqs)
	}
}

// session runs one exec request: git-upload-pack or git-receive-pack of a
// repository under root.
func (s *gitSSHServer) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	for req := range reqs {
		if req.Type != "exec" {
			_ = req.Reply(req.Type == "env", nil)
			continue
		}
		if len(req.Payload) < 4 {
			_ = req.Reply(false, nil)
			return
		}
		n := binary.BigEndian.Uint32(req.Payload)
		line := string(req.Payload[4 : 4+n])
		s.mu.Lock()
		s.execs = append(s.execs, line)
		s.mu.Unlock()
		prog, arg, _ := strings.Cut(line, " ")
		arg = strings.Trim(arg, "'\"")
		if prog != "git-upload-pack" && prog != "git-receive-pack" {
			_ = req.Reply(false, nil)
			return
		}
		repo := filepath.Join(s.root, filepath.Clean("/"+arg))
		_ = req.Reply(true, nil)
		cmd := exec.Command("git", strings.TrimPrefix(prog, "git-"), repo) //nolint:gosec // test server
		cmd.Env = s.env
		cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
		code := 0
		if err := cmd.Run(); err != nil {
			code = 1
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			}
		}
		_, _ = ch.SendRequest("exit-status", false, binary.BigEndian.AppendUint32(nil, uint32(code))) //nolint:gosec // exit codes are small
		return
	}
}

func (s *gitSSHServer) connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepted
}

// userKey writes a fresh, unencrypted ed25519 key to ~/.ssh/id_ed25519 (and
// its .pub), as ssh-keygen leaves one, and returns its public key.
func userKey(t *testing.T, w *world) ssh.PublicKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "tester@acceptance")
	if err != nil {
		t.Fatal(err)
	}
	w.write(filepath.Join(w.home, ".ssh/id_ed25519"), string(pem.EncodeToMemory(blk)))
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	w.write(filepath.Join(w.home, ".ssh/id_ed25519.pub"), string(ssh.MarshalAuthorizedKey(sp)))
	return sp
}
