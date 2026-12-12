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

func (p *Prepared) newSessionNet() (*sessionNet, error) {
	return nil, errors.New("the session network needs Linux")
}

func (*sessionNet) serveEgress(net.Listener)                       {}
func (*sessionNet) watchHostPorts(*fsview.Launch, <-chan struct{}) {}
func (*sessionNet) serveDNSPacket(net.PacketConn)                  {}
func (*sessionNet) serveDNSStream(net.Listener)                    {}

func hostLoopbackPorts(string) fsview.HostPorts { return fsview.HostPorts{} }
