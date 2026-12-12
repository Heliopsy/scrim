// SPDX-License-Identifier: AGPL-3.0-only

package fsview

import "net"

// Network asks [Wrap] to start the agent in a network namespace of its own
// with loopback only (run.network: proxy-only). Nothing in it reaches
// another host: the only way out is a listener the caller serves.
type Network struct {
	// Listen are loopback TCP addresses (host:port with an IP host) bound
	// inside the namespace before the agent starts. Their listening sockets
	// are handed to the caller ([Launch.Listeners]), which serves them from
	// outside the namespace; the agent never holds them.
	Listen []Listen `json:"listen,omitempty"`
	// Mask are paths of Unix sockets, or directories holding them, that
	// let a process start commands outside the session (the session bus,
	// the systemd user manager, container engines, tmux). Each one that
	// exists is covered for the agent: a file by /dev/null, a directory by
	// an empty read-only tmpfs.
	Mask []string `json:"mask,omitempty"`
	// Redirect, when set, sends every connection that leaves the
	// namespace to scrim instead of nowhere (run.network: scrim).
	Redirect *Redirect `json:"redirect,omitempty"`
	// KeeperDir starts the keeper for a session without a filesystem view,
	// so it can write the ID maps of user namespaces the session creates
	// (Containers) and update the redirect's host ports; a view's keeper
	// serves them otherwise.
	KeeperDir string `json:"keeper_dir,omitempty"`
	// Containers, when set, gives the session the subordinate ID ranges
	// rootless podman needs (run.network: scrim).
	Containers *Containers `json:"containers,omitempty"`
}

// Redirect is the namespace's nftables table: TCP to any address other than
// loopback goes to the egress listener, DNS (UDP and TCP port 53) to the
// DNS listeners, any other UDP and all ICMP leaving loopback are rejected.
// Loopback stays the namespace's own, except a connection to a loopback port
// no socket of the namespace serves and the host listens on (the host ports,
// which [Launch.SetHostPorts] keeps up to date): it goes to the egress
// listener with its destination unchanged, so scrim can decide it. A port
// neither serves refuses the connection. Default routes over loopback make
// every address routable.
type Redirect struct {
	// Egress is the loopback port of the egress listeners (127.0.0.1 and
	// ::1, among Listen).
	Egress uint16 `json:"egress"`
	// DNS is the loopback port of the DNS listeners, UDP and TCP.
	DNS uint16 `json:"dns"`
	// IPv6 routes IPv6 out of the namespace too; without it an IPv6
	// connection fails at once (network unreachable) and clients fall back
	// to IPv4. Set when the host has an IPv6 route to the internet.
	IPv6 bool `json:"ipv6,omitempty"`
	// Host are the host ports when the agent starts.
	Host HostPorts `json:"host"`
}

// Containers are the subordinate ID ranges mapped into the session's user
// namespace, and the socket on which the keeper writes the ID maps of user
// namespaces the session creates (the newuidmap and newgidmap helpers).
type Containers struct {
	UIDs   []IDRange `json:"uids"`
	GIDs   []IDRange `json:"gids"`
	Socket string    `json:"socket"`
	// Binds are directories of the session mounted, writable, over
	// podman's per-user state that its configuration cannot move (the
	// rootless pause process's directory under XDG_RUNTIME_DIR), so the
	// session's podman never meets the one outside. A missing target is
	// created; a bind that fails is skipped.
	Binds []Bind `json:"binds,omitempty"`
}

// Bind is one writable bind mount.
type Bind struct {
	Source string `json:"source"`
	Target string `json:"target"`
}

// IDRange is a range of IDs mapped to themselves.
type IDRange struct {
	Start uint32 `json:"start"`
	Count uint32 `json:"count"`
}

// Listen is one address bound inside the network namespace.
type Listen struct {
	Addr string `json:"addr"`
	// Optional addresses (the IPv6 half of localhost) may fail to bind.
	Optional bool `json:"optional,omitempty"`
	// UDP binds a datagram socket instead of a listening TCP socket.
	UDP bool `json:"udp,omitempty"`
	// Transparent lets the listener take connections the redirect steers
	// to it without rewriting their destination (IP_TRANSPARENT): those to
	// the host's loopback services.
	Transparent bool `json:"transparent,omitempty"`
}

// HostPorts are the loopback ports the host listens on, per address
// family: a connection in the session to one of them that no program of
// the session serves goes to the egress listener (see [Redirect]).
type HostPorts struct {
	V4 []uint16 `json:"v4,omitempty"`
	V6 []uint16 `json:"v6,omitempty"`
}

// Listener is a listening socket bound inside the agent's network
// namespace, served by the caller.
type Listener struct {
	// Addr is the address it was bound to, as asked in [Listen].
	Addr     string
	Listener net.Listener
	// Packet is set instead of Listener for a UDP address.
	Packet net.PacketConn
}
