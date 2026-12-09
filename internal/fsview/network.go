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
	// so [Launch.Dial] works; a view's keeper serves it otherwise.
	KeeperDir string `json:"keeper_dir,omitempty"`
	// Containers, when set, gives the session the subordinate ID ranges
	// rootless podman needs (run.network: scrim).
	Containers *Containers `json:"containers,omitempty"`
}

// Redirect is the namespace's nftables table: TCP to any address other than
// a kept loopback port goes to the egress listener, DNS (UDP and TCP port
// 53) to the DNS listeners, any other UDP and all ICMP leaving loopback are
// rejected. Default routes over loopback make every address routable.
type Redirect struct {
	// Egress is the loopback port of the egress listeners (127.0.0.1 and
	// ::1, among Listen).
	Egress uint16 `json:"egress"`
	// DNS is the loopback port of the DNS listeners, UDP and TCP.
	DNS uint16 `json:"dns"`
	// Keep are loopback ports connections keep going to unchanged: scrim's
	// bridged listeners.
	Keep []uint16 `json:"keep,omitempty"`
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

// BypassMark is the socket mark of connections the keeper opens inside the
// namespace on scrim run's behalf: the redirect leaves them alone.
const BypassMark = 0x5c41

// Listen is one address bound inside the network namespace.
type Listen struct {
	Addr string `json:"addr"`
	// Optional addresses (the IPv6 half of localhost) may fail to bind.
	Optional bool `json:"optional,omitempty"`
	// UDP binds a datagram socket instead of a listening TCP socket.
	UDP bool `json:"udp,omitempty"`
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
