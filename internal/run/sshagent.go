// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"

	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/sshagent"
	"github.com/heliopsy/scrim/internal/sshuser"
)

// maxSocketPath is the longest Unix socket path every platform binds.
const maxSocketPath = 103

// startSSHAgent serves scrim's ssh-agent on the session directory's socket
// when the plan points SSH_AUTH_SOCK at it. The agent holds no key: catalog
// keys are listed and signed by the control plane over the local API, as
// this session; the user's own keys (hidden key files, the user's own
// ssh-agent) are signed here, outside the session, once the control plane
// allowed each signature.
func (p *Prepared) startSSHAgent() error {
	sock := filepath.Join(p.Dir, FileSSHAgent)
	if !slices.ContainsFunc(p.Plan.Set, func(v Var) bool { return v.Name == "SSH_AUTH_SOCK" && v.Value == sock }) {
		return nil
	}
	if len(sock) > maxSocketPath {
		return refused("the ssh-agent socket path %s is longer than a Unix socket allows; set run.ssh-agent=false or a shorter XDG_RUNTIME_DIR", sock)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return refused("starting scrim's ssh-agent failed: %v", err)
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		_ = ln.Close()
		return refused("starting scrim's ssh-agent failed: %v", err)
	}
	user := &sshuser.Backend{Daemon: p.client}
	if own := envMap(p.opts.environ())["SSH_AUTH_SOCK"]; filepath.IsAbs(own) && own != sock {
		user.UserAgent = own
	}
	srv := &sshagent.Server{Backend: user, Accept: sameUser}
	if p.opts.Log != nil {
		srv.Log = p.opts.Log.With("component", "ssh-agent")
		user.Log = srv.Log
	}
	p.sshUser = user
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(ctx, ln); err != nil && p.opts.Log != nil {
			p.opts.Log.Warn("scrim's ssh-agent stopped", "error", err)
		}
	}()
	p.stopSSH = func() { cancel(); <-done }
	return nil
}

// serveUserSSHKeys gives scrim's ssh-agent the private key files the view
// hides under ~/.ssh, so ssh and git in the session can still sign with
// them (docs/ssh-agent.md, "Your own keys"). The keys stay outside the
// session: the launcher reads them and signs after the control plane
// allowed it. Files scrim cannot serve are named in the plan's warnings.
func (p *Prepared) serveUserSSHKeys() {
	if p.sshUser == nil {
		return
	}
	files, notes := sshuser.Discover(p.Plan.FSView)
	p.sshUser.SetFiles(files)
	for _, n := range append(notes, p.sshUser.Notes()...) {
		p.Plan.Warnings = append(p.Plan.Warnings, "ssh-agent: "+n)
	}
}

// sameUser accepts connections from this user only.
func sameUser(c net.Conn) error {
	peer, err := identity.PeerOf(c)
	if err != nil {
		return err
	}
	if peer.UID != uint32(os.Getuid()) { //nolint:gosec // uid_t is 32 bits; -1 on Windows is identity.SelfUID there
		return fmt.Errorf("peer uid %d is not this user", peer.UID)
	}
	return nil
}
