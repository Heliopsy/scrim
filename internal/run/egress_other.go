// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package run

import (
	"errors"
	"net"

	"github.com/heliopsy/scrim/internal/fsview"
)

// sessionNet exists on Linux only: run.network scrim needs network
// namespaces.
type sessionNet struct{}

func (p *Prepared) newSessionNet(*fsview.Launch, func() int) (*sessionNet, error) {
	return nil, errors.New("the session network needs Linux")
}

func (*sessionNet) serveEgress(net.Listener)      {}
func (*sessionNet) serveDNSPacket(net.PacketConn) {}
func (*sessionNet) serveDNSStream(net.Listener)   {}
