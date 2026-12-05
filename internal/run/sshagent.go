// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/heliopsy/scrim/internal/fsview"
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
//
// Each served file is shown in the view as its public key instead of being
// hidden (standInSSHKeys), so `ssh -i` and IdentityFile pick its key from
// the agent. It runs before the view is prepared: the home mirror links
// the stand-ins then.
func (p *Prepared) serveUserSSHKeys() error {
	if p.sshUser == nil {
		return nil
	}
	files, notes := sshuser.Discover(p.Plan.FSView)
	p.sshUser.SetFiles(files)
	for _, n := range append(notes, p.sshUser.Notes()...) {
		p.Plan.Warnings = append(p.Plan.Warnings, "ssh-agent: "+n)
	}
	n, err := standInSSHKeys(p.Plan.FSView, filepath.Join(p.Dir, filepath.FromSlash(sshPublicDir)), files)
	if err != nil {
		return refused("writing the public halves of your ssh keys for the session failed: %v", err)
	}
	p.sshStandIns = n
	return nil
}

// sshPublicDir holds the stand-ins of hidden key files, inside the view's
// directory so the view's keeper may mount them again.
const sshPublicDir = "fsview/ssh-public"

// standInSSHKeys turns the view's hidden entry of each key file scrim's
// agent serves into a read-only replacement showing the key's public half
// (sshuser.StandIn), written to dir. scrim's own files stay hidden, as does
// every hidden file that is not among files (not a key, or a key scrim
// cannot learn the public half of). It returns how many entries it turned.
// The Seatbelt view cannot show a file in place of another, so there every
// key file stays denied.
func standInSSHKeys(v *fsview.Plan, dir string, files []sshuser.File) (int, error) {
	if v == nil || len(files) == 0 || v.Mode == fsview.ModeSeatbelt {
		return 0, nil
	}
	byPath := make(map[string]sshuser.File, len(files))
	for _, f := range files {
		byPath[f.Path] = f
	}
	n := 0
	for i := range v.Entries {
		e := &v.Entries[i]
		f, ok := byPath[e.Target]
		if !ok || !e.Hidden() || e.Dir || e.Own {
			continue
		}
		if n == 0 {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return 0, err
			}
		}
		src := filepath.Join(dir, strconv.Itoa(n)+".pub")
		if err := writeInPlace(src, sshuser.StandIn(f)); err != nil {
			return 0, err
		}
		e.Source, e.Origin, e.ReadOnly = src, fsview.SSHPublicOrigin, true
		n++
	}
	return n, nil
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
