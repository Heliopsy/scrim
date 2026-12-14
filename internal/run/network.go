// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/heliopsy/scrim/internal/fsperm"
	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/runtimedir"
)

// NetworkOptions configure the agent's network (run.network).
type NetworkOptions struct {
	// Mode is run.network; empty is open.
	Mode string
	// Probe checks the network namespace works; nil is
	// fsview.ProbeNetwork.
	Probe func(ctx context.Context, helper string) fsview.Availability
	// ProbeScrim checks, for the scrim network, that the namespace also
	// takes its routes and nftables redirect; nil is
	// fsview.ProbeScrimNetwork.
	ProbeScrim func(ctx context.Context, helper string) fsview.Availability
}

// NetworkPlan is the agent's network for one session.
type NetworkPlan struct {
	// Mode is the network in effect: open, proxy-only or scrim (auto is
	// resolved to one of them).
	Mode string `json:"mode"`
	// Fallback says why run.network: auto left the network open.
	Fallback string `json:"fallback,omitempty"`
	// Containers are the subordinate ID ranges mapped for rootless podman
	// in the session (scrim), nil without.
	Containers *fsview.Containers `json:"containers,omitempty"`
	// NoContainers says why podman cannot run in the session (scrim).
	NoContainers string `json:"no_containers,omitempty"`
	warnings     []string
	// Bridges are scrim's listeners reachable inside the agent's network
	// namespace, at the same address as outside it (proxy-only).
	Bridges []Bridge `json:"bridges,omitempty"`
	// Masked are the launcher sockets and directories covered for the
	// agent (proxy-only), so a service outside the namespace cannot run a
	// command for it.
	Masked []string `json:"masked,omitempty"`
	// Gaps are what the mode does not stop.
	Gaps []string `json:"gaps,omitempty"`
	// HiddenHostPorts are ports on the host's loopback the session never
	// reaches (scrim), not even with a grant: Plan.HideHostPorts.
	HiddenHostPorts []uint16 `json:"hidden_host_ports,omitempty"`
}

// ProxyOnly reports whether the agent gets a network namespace with
// loopback only.
func (n *NetworkPlan) ProxyOnly() bool { return n != nil && n.Mode == NetworkProxyOnly }

// Scrim reports whether every connection of the agent goes through scrim.
func (n *NetworkPlan) Scrim() bool { return n != nil && n.Mode == NetworkScrim }

// Namespaced reports whether the agent gets a network namespace of its own
// with the outside services' sockets masked.
func (n *NetworkPlan) Namespaced() bool { return n.ProxyOnly() || n.Scrim() }

// Ports inside the session network: privileged, so nothing the agent
// starts can take them.
const (
	egressPort = 1
	dnsPort    = 53
)

// Bridge is one of scrim's listeners served inside the agent's network
// namespace.
type Bridge struct {
	// Addr is host:port, the same inside and outside the namespace.
	Addr string `json:"addr"`
	// What names the listener.
	What string `json:"what"`
}

// displayVars point GUI clients at a display; proxy-only removes them.
var displayVars = []string{"DISPLAY", "WAYLAND_DISPLAY"}

// Gap texts of run.network.
var (
	gapsNetworkOpen = []string{
		"a command that ignores HTTPS_PROXY and the base URLs, or dials a provider's address itself, reaches it directly and unredacted; run.network: proxy-only stops that on Linux",
	}
	gapsNetworkProxyOnly = []string{
		"Unix sockets at paths not on the mask list (a daemon in a directory of its own choosing, an ssh ControlMaster socket outside ~/.ssh, any socket created after the session starts) can still run commands or open connections outside the namespace",
		"ssh and git over ssh cannot connect (no route, no DNS): use HTTPS remotes, which go through scrim's forward proxy",
		"scrim's database proxies and chained local upstreams are not reachable from the session",
		"the system and session buses, X11 and Wayland are masked: GUI programs, the clipboard, notifications, the Secret Service keyring and NetworkManager's CLI do not work in the session",
		"your ssh-agent and gpg-agent are masked: gpg signing does not work in the session; with run.ssh-agent, ssh and SSH commit signing use your keys through scrim's agent",
	}
	gapsNetworkScrim = []string{
		"files something outside the session runs later (shell rc files, systemd user units, autostart entries, git hooks of other repositories) can carry a value out once the session is over",
		"Unix sockets at paths not on the mask list, or created after the session starts, can still reach a service outside the session",
		"a value split across connections, or encrypted by the program before it leaves, is not recognised; a connection scrim cannot read is asked about by address, not by content",
		"the system and session buses, X11 and Wayland are masked: GUI programs, the clipboard, notifications and the Secret Service keyring do not work in the session",
		"your ssh-agent and gpg-agent are masked: gpg signing does not work in the session; with run.ssh-agent, ssh and SSH commit signing use your keys through scrim's agent",
	}
)

// NetworkGaps lists what a run.network mode does not stop.
func NetworkGaps(mode string) []string {
	switch mode {
	case NetworkProxyOnly:
		return append([]string(nil), gapsNetworkProxyOnly...)
	case NetworkScrim:
		return append([]string(nil), gapsNetworkScrim...)
	}
	return append([]string(nil), gapsNetworkOpen...)
}

// resolveNetwork picks the session's network before the session is minted
// (the daemon records whether it is closed): auto resolves to scrim or open,
// and the bridged listeners are checked. It refuses rather than start the
// agent with an open network when one was asked for explicitly.
func (p *Prepared) resolveNetwork(ctx context.Context, ep Endpoints) error {
	o := p.opts
	mode := o.Network.Mode
	if mode == "" {
		mode = NetworkAuto
	}
	n := &NetworkPlan{Mode: mode}
	p.net = n
	p.forwardProxy = ep.ForwardProxy
	auto := mode == NetworkAuto
	if auto {
		n.Mode = NetworkScrim
	}
	// open falls back from auto: the reason is said, nothing is refused.
	open := func(format string, a ...any) error {
		n.Mode, n.Fallback, n.Bridges, n.Masked = NetworkOpen, fmt.Sprintf(format, a...), nil, nil
		n.Gaps = NetworkGaps(NetworkOpen)
		return nil
	}
	switch n.Mode {
	case NetworkOpen:
		n.Gaps = NetworkGaps(NetworkOpen)
		return nil
	case NetworkProxyOnly, NetworkScrim:
	default:
		return refused("run.network %q is not one of %s, %s, %s, %s", mode, NetworkAuto, NetworkScrim, NetworkOpen, NetworkProxyOnly)
	}
	n.Gaps = NetworkGaps(n.Mode)
	if runtime.GOOS != "linux" {
		if auto {
			return open("%s has no network namespaces", runtime.GOOS)
		}
		return refused("run.network is %s, which needs Linux network namespaces; %s has none (set run.network: open)", n.Mode, runtime.GOOS)
	}
	if auto && ep.ForwardProxy == "" {
		return open("scrim has no forward proxy")
	}
	add := func(raw, what string) error {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return refused("run.network is %s, but scrim's %s %q is not a URL", n.Mode, what, raw)
		}
		if !loopbackHost(u.Hostname()) {
			return refused("run.network is %s, but scrim's %s listens on %s, not on loopback: only loopback listeners can be served inside the agent's network namespace", n.Mode, what, u.Host)
		}
		addr := u.Host
		if u.Port() == "" {
			port := "80"
			if u.Scheme == "https" {
				port = "443"
			}
			addr = net.JoinHostPort(u.Hostname(), port)
		}
		n.Bridges = append(n.Bridges, Bridge{Addr: addr, What: what})
		return nil
	}
	if err := add(ep.LLMBaseURL, "LLM base URL"); err != nil {
		if auto {
			return open("%v", errors.Unwrap(err))
		}
		return err
	}
	if ep.ForwardProxy == "" {
		if n.Scrim() {
			return refused("run.network is scrim, but scrim has no forward proxy to send the session's connections through")
		}
		n.warnings = append(n.warnings, "run.network is proxy-only and scrim has no forward proxy: tools in the session have no network at all")
	} else if err := add(ep.ForwardProxy, "forward proxy"); err != nil {
		if auto {
			return open("%v", errors.Unwrap(err))
		}
		return err
	}
	probe := o.Network.Probe
	if probe == nil {
		probe = fsview.ProbeNetwork
	}
	if a := probe(ctx, o.FSView.helper()); !a.Namespace {
		if auto && a.Seccomp && !o.AllowDegraded {
			return degradedRefused("run.network is auto, but this host cannot give the agent a network namespace of its own", a)
		}
		if auto {
			why := "this host cannot give the agent a network namespace of its own: " + a.Reason
			if a.Fix != "" {
				why += "; to fix it once: " + a.Fix
			}
			return open("%s", why)
		}
		if a.Fix != "" {
			return refused("run.network is %s, but this host cannot give the agent a network namespace of its own: %s; to fix it once: %s", n.Mode, a.Reason, a.Fix)
		}
		return refused("run.network is %s, but this host cannot give the agent a network namespace of its own: %s", n.Mode, a.Reason)
	}
	if !n.Scrim() {
		return nil
	}
	probeScrim := o.Network.ProbeScrim
	if probeScrim == nil {
		probeScrim = fsview.ProbeScrimNetwork
	}
	if a := probeScrim(ctx, o.FSView.helper()); !a.Namespace {
		if auto && a.Seccomp && !o.AllowDegraded {
			return degradedRefused("run.network is auto, but this host cannot redirect the session's connections to scrim", a)
		}
		if auto {
			return open("this host cannot redirect the session's connections to scrim: %s", a.Reason)
		}
		return refused("run.network is scrim, but this host cannot redirect the session's connections to scrim: %s (set run.network: open or proxy-only)", a.Reason)
	}
	return nil
}

// buildNetwork plans the agent's network: for proxy-only, the listeners to
// bridge and the sockets to mask, after checking the host can create the
// namespace. It refuses rather than start the agent with an open network.
func (p *Prepared) buildNetwork(ctx context.Context, ep Endpoints) error {
	if p.net == nil {
		if err := p.resolveNetwork(ctx, ep); err != nil {
			return err
		}
	}
	n := p.net
	p.Plan.Network = n
	p.Plan.Warnings = append(p.Plan.Warnings, n.warnings...)
	if n.Scrim() {
		n.HiddenHostPorts = p.Plan.HideHostPorts
	}
	if !n.Namespaced() {
		p.warnOutsideService()
		return nil
	}
	o := p.opts
	n.Masked = launcherSockets(envMap(o.environ()), os.Getuid(), p.keepSockets())
	// scrim's own runtime directory is kept for the agent API, but its
	// admin socket is no business of the agent's.
	if a := filepath.Clean(ep.AdminSocket); ep.AdminSocket != "" && filepath.IsAbs(a) && a != filepath.Clean(ep.APISocket) && !slices.Contains(n.Masked, a) {
		n.Masked = append(n.Masked, a)
	}
	if o.Log != nil {
		o.Log.Debug("the agent's network namespace: paths masked for the agent", "mode", n.Mode, "masked", n.Masked)
	}
	// The display sockets are masked; clients that find no display fail
	// at once instead of trying a TCP display.
	for _, v := range displayVars {
		p.Plan.Set = slices.DeleteFunc(p.Plan.Set, func(x Var) bool { return x.Name == v })
		if _, ok := envMap(o.environ())[v]; ok && !slices.Contains(p.Plan.Unset, v) {
			p.Plan.Unset = append(p.Plan.Unset, v)
		}
	}
	slices.Sort(p.Plan.Unset)
	if n.Scrim() {
		p.planContainers(n)
	}
	return nil
}

// loopbackHost reports whether host is localhost or a loopback IP.
func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// launcherSockets are the Unix sockets, and directories of them, through
// which a process in the session could get something done outside it:
//
//   - run a command or open a connection: the D-Bus session bus (also at a
//     path DBUS_SESSION_BUS_ADDRESS names), the systemd user manager,
//     container engines (rootless and rootful podman and docker,
//     containerd, rootless containerd, CRI-O, BuildKit, libvirt, LXD,
//     Incus, and a Unix socket DOCKER_HOST, CONTAINER_HOST,
//     CONTAINERD_ADDRESS or BUILDKIT_HOST names), terminal multiplexers
//     (tmux, screen), editor servers (VS Code's IPC sockets, Neovim, the
//     Emacs server) and gvfs, which mounts remote shares;
//   - use the user's keys or a connection already open: the ssh-agent
//     (SSH_AUTH_SOCK when it is not scrim's, the OpenSSH, GNOME Keyring and
//     gcr agents, /tmp/ssh-*), ssh ControlMaster sockets under ~/.ssh, and
//     gpg-agent and dirmngr (which fetches keys from keyservers);
//   - resolve a name, which carries data out in its labels: the system bus
//     (systemd-resolved, NetworkManager; also at DBUS_SYSTEM_BUS_ADDRESS),
//     resolved's varlink sockets, nscd and avahi (mdns);
//   - type into a terminal outside: X11 and Wayland displays and the
//     accessibility bus.
//
// Both the agent's XDG_RUNTIME_DIR and the standard /run/user/<uid> are
// covered. systemd's user database (/run/systemd/userdb) stays, so user
// lookups keep working. A path that is, holds or lies inside one of keep
// (scrim's own runtime and session directories, its ssh-agent socket) is
// left alone.
func launcherSockets(env map[string]string, uid int, keep []string) []string {
	var out []string
	add := func(p string) {
		if !filepath.IsAbs(p) {
			return
		}
		p = filepath.Clean(p)
		if slices.Contains(out, p) {
			return
		}
		out = append(out, p)
	}
	glob := func(pattern string) {
		if m, err := filepath.Glob(pattern); err == nil {
			for _, p := range m {
				add(p)
			}
		}
	}
	u := strconv.Itoa(uid)
	for _, rt := range []string{env["XDG_RUNTIME_DIR"], "/run/user/" + u} {
		if rt == "" {
			continue
		}
		for _, p := range []string{
			"bus", "systemd/private", "at-spi", "gvfsd",
			"podman", "docker.sock", "dockerd-rootless", "containerd-rootless", "buildkit", "libvirt",
			"ssh-agent.socket", "openssh_agent", "keyring", "gcr", "gnupg",
			"emacs", "screen",
		} {
			add(filepath.Join(rt, p))
		}
		glob(filepath.Join(rt, "wayland-*"))
		glob(filepath.Join(rt, "vscode-ipc-*.sock"))
		glob(filepath.Join(rt, "nvim.*"))
	}
	for _, run := range []string{"/run", "/var/run"} {
		for _, p := range []string{
			"dbus/system_bus_socket", "systemd/resolve", "nscd", "avahi-daemon",
			"docker.sock", "podman", "containerd", "crio", "buildkit", "libvirt", "incus", "screen",
		} {
			add(filepath.Join(run, p))
		}
	}
	add("/var/snap/lxd/common/lxd/unix.socket")
	add("/var/lib/incus/unix.socket")
	add("/tmp/.X11-unix")
	add("/tmp/screens")
	tmux := env["TMUX_TMPDIR"]
	if tmux == "" {
		tmux = "/tmp"
	}
	add(filepath.Join(tmux, "tmux-"+u))
	for _, v := range []string{"DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS"} {
		for _, p := range dbusPaths(env[v]) {
			add(p)
		}
	}
	for _, v := range []string{"DOCKER_HOST", "CONTAINER_HOST", "BUILDKIT_HOST"} {
		add(strings.TrimPrefix(env[v], "unix://"))
	}
	add(env["CONTAINERD_ADDRESS"])
	add(env["SCREENDIR"])
	add(env["NVIM"])
	add(env["VSCODE_IPC_HOOK_CLI"])
	add(env["SSH_AUTH_SOCK"])
	if m, err := filepath.Glob("/tmp/ssh-*"); err == nil {
		for _, d := range m {
			// Another user's agent directory is no way out for this one.
			if fi, err := os.Lstat(d); err == nil && fi.IsDir() && fsperm.Owned(d, fi) == nil {
				add(d)
			}
		}
	}
	if home := env["HOME"]; home != "" {
		add(filepath.Join(home, ".screen"))
		for _, p := range sockets(filepath.Join(home, ".ssh"), 2) {
			add(p)
		}
	}
	gnupg := env["GNUPGHOME"]
	if gnupg == "" && env["HOME"] != "" {
		gnupg = filepath.Join(env["HOME"], ".gnupg")
	}
	if gnupg != "" {
		for _, s := range []string{"S.gpg-agent", "S.gpg-agent.ssh", "S.gpg-agent.extra", "S.gpg-agent.browser", "S.dirmngr", "S.keyboxd"} {
			add(filepath.Join(gnupg, s))
		}
	}
	return slices.DeleteFunc(out, func(p string) bool {
		return slices.ContainsFunc(keep, func(k string) bool {
			return k != "" && (within(k, p) || within(p, k))
		})
	})
}

// dbusPaths are the socket paths of a D-Bus address list
// ("unix:path=/run/user/1000/bus;..."). Abstract sockets belong to the
// network namespace and are unreachable already.
func dbusPaths(addr string) []string {
	var out []string
	for _, a := range strings.Split(addr, ";") {
		rest, ok := strings.CutPrefix(a, "unix:")
		if !ok {
			continue
		}
		for _, kv := range strings.Split(rest, ",") {
			if v, ok := strings.CutPrefix(kv, "path="); ok {
				if p, err := url.PathUnescape(v); err == nil {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

// sockets are the Unix sockets in dir and its subdirectories down to depth
// levels, such as ssh ControlMaster sockets in ~/.ssh.
func sockets(dir string, depth int) []string {
	entries, err := os.ReadDir(dir)
	if err != nil || depth < 1 {
		return nil
	}
	var out []string
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		switch {
		case e.Type()&fs.ModeSocket != 0:
			out = append(out, p)
		case e.IsDir():
			out = append(out, sockets(p, depth-1)...)
		}
	}
	return out
}

// within reports whether p is dir or inside it.
func within(dir, p string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// keepSockets are scrim's own paths the session needs: its runtime
// directory (the agent API, scrim mcp), the session directory and the
// ssh-agent socket the plan points SSH_AUTH_SOCK at.
func (p *Prepared) keepSockets() []string {
	env := envMap(p.opts.environ())
	keep := []string{runtimedir.UserTemp(), p.Dir}
	if xdg := env["XDG_RUNTIME_DIR"]; xdg != "" {
		keep = append(keep, filepath.Join(xdg, "scrim"))
	}
	for _, v := range p.Plan.Set {
		if v.Name == "SSH_AUTH_SOCK" {
			keep = append(keep, v.Value)
		}
	}
	return keep
}

// fsNetwork is what the namespace helper needs: each bridge's addresses
// (both halves of localhost) and the masks.
func (n *NetworkPlan) fsNetwork(keeperDir string) (*fsview.Network, map[string]string) {
	fn := &fsview.Network{Mask: n.Masked}
	targets := map[string]string{}
	if n.Scrim() {
		r := &fsview.Redirect{Egress: egressPort, DNS: dnsPort, IPv6: hostIPv6(), Host: withoutPorts(hostLoopbackPorts("/proc/net"), n.HiddenHostPorts)}
		fn.Redirect, fn.KeeperDir, fn.Containers = r, keeperDir, n.Containers
		for _, l := range sessionListeners() {
			fn.Listen = append(fn.Listen, l.Listen)
			targets[l.key()] = l.role
		}
	}
	for _, b := range n.Bridges {
		host, port, _ := net.SplitHostPort(b.Addr)
		if host == "localhost" {
			v4, v6 := net.JoinHostPort("127.0.0.1", port), net.JoinHostPort("::1", port)
			fn.Listen = append(fn.Listen, fsview.Listen{Addr: v4}, fsview.Listen{Addr: v6, Optional: true})
			targets[v4], targets[v6] = b.Addr, b.Addr
			continue
		}
		fn.Listen = append(fn.Listen, fsview.Listen{Addr: b.Addr})
		targets[b.Addr] = b.Addr
	}
	return fn, targets
}

// warnOutsideService says, on a network without a namespace, which of the
// ports the session should not reach (the agent's own background service
// outside the session) something listens on: the agent itself runs with a
// server of its own, but a copy the agent starts would attach to it, and
// nothing on this network stops it.
func (p *Prepared) warnOutsideService() {
	for _, port := range p.Plan.HideHostPorts {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			continue
		}
		_ = c.Close()
		p.Plan.Warnings = append(p.Plan.Warnings, fmt.Sprintf("something listens on %s, where %s's background service runs outside the session: "+
			"%s runs with a server of its own here, but a copy the agent starts itself would attach to it, and its model requests would not go through scrim; "+
			"stop the service or use run.network: scrim, which keeps the session from reaching it", addr, p.Plan.Preset, p.Plan.Preset))
	}
}

// withoutPorts is p without the ports in hide, in both families.
func withoutPorts(p fsview.HostPorts, hide []uint16) fsview.HostPorts {
	keep := func(ports []uint16) []uint16 {
		return slices.DeleteFunc(slices.Clone(ports), func(port uint16) bool { return slices.Contains(hide, port) })
	}
	return fsview.HostPorts{V4: keep(p.V4), V6: keep(p.V6)}
}

// hostIPv6 reports whether this host has a route to the internet over IPv6:
// connecting a UDP socket picks a route and sends nothing. Without one the
// session gets no IPv6 route either, so IPv6 connections fail at once and
// clients fall back to IPv4 instead of being relayed over IPv6 to nowhere.
// A variable so tests can pick.
var hostIPv6 = func() bool {
	c, err := net.Dial("udp6", "[2606:4700:4700::1111]:53")
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// Roles of the session network's own listeners in fsNetwork's targets.
const (
	roleEgress = "egress"
	roleDNS    = "dns"
)

// sessionListener is one of the session network's own listeners.
type sessionListener struct {
	fsview.Listen
	role string
}

func (l sessionListener) key() string { return listenerKey(l.Addr, l.UDP) }

// listenerKey tells a UDP listener from a TCP one on the same address.
func listenerKey(addr string, udp bool) string {
	if udp {
		return "udp " + addr
	}
	return addr
}

// sessionListeners are the egress and DNS listeners of the session network,
// on both halves of loopback (IPv6 optional).
func sessionListeners() []sessionListener {
	var out []sessionListener
	for _, host := range []string{"127.0.0.1", "::1"} {
		v6 := host == "::1"
		egress := net.JoinHostPort(host, strconv.Itoa(egressPort))
		dns := net.JoinHostPort(host, strconv.Itoa(dnsPort))
		out = append(out,
			sessionListener{fsview.Listen{Addr: egress, Optional: v6, Transparent: true}, roleEgress},
			sessionListener{fsview.Listen{Addr: dns, Optional: v6}, roleDNS},
			sessionListener{fsview.Listen{Addr: dns, Optional: v6, UDP: true}, roleDNS},
		)
	}
	return out
}

// serveBridge accepts connections on a listener inside the agent's network
// namespace and splices each to target, scrim's listener outside it, until
// ln is closed.
func serveBridge(ln net.Listener, target string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go splice(c, target)
	}
}

func splice(c net.Conn, target string) {
	defer func() { _ = c.Close() }()
	up, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		return
	}
	defer func() { _ = up.Close() }()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, c)
		closeWrite(up)
		close(done)
	}()
	_, _ = io.Copy(c, up)
	closeWrite(c)
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// Summary is the one-line description print-env shows.
func (n *NetworkPlan) Summary() string {
	if n.Scrim() {
		return fmt.Sprintf("scrim (network namespace; every connection goes through scrim, %d of scrim's listeners reachable as they are)", len(n.Bridges))
	}
	if n.ProxyOnly() {
		return fmt.Sprintf("proxy-only (network namespace with loopback only; %d of scrim's listeners reachable)", len(n.Bridges))
	}
	return "open (the host's network)"
}
