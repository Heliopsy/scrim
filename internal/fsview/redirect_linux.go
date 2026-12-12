// SPDX-License-Identifier: AGPL-3.0-only

package fsview

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// The session network (specs/interception "Session egress through scrim",
// design D7): every TCP connection leaving the namespace is redirected to
// scrim run's egress listener, DNS to its DNS listeners, and anything else
// that leaves loopback is rejected. Loopback is the only interface, so
// default routes over it make every address routable, and the nftables
// redirect rewrites each connection's destination to loopback; the
// original one stays readable with SO_ORIGINAL_DST. Connections to
// loopback itself are the namespace's own: a server the session starts is
// reached as it is, and a closed port refuses the connection.

// defaultRoutes adds the IPv4 default route over loopback, and the IPv6 one
// when v6 is set (the host can reach the internet over IPv6). Without it an
// IPv6 connection fails at once with "network unreachable", the C library
// sorts IPv4 addresses first, and clients that try one address family
// after the other fall back to IPv4. The IPv6 route is skipped as well when
// the namespace has no IPv6.
func defaultRoutes(v6 bool) error {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return err
	}
	if err := addDefaultRoute(unix.AF_INET, lo.Index); err != nil {
		return fmt.Errorf("IPv4: %w", err)
	}
	if v6 {
		_ = addDefaultRoute(unix.AF_INET6, lo.Index)
	}
	return nil
}

// addDefaultRoute sends RTM_NEWROUTE for family's default route through
// interface index ifindex and waits for the kernel's answer.
func addDefaultRoute(family, ifindex int) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	msg := routeMessage(family, ifindex)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	if n < unix.NLMSG_HDRLEN+4 {
		return fmt.Errorf("short netlink answer")
	}
	if binary.NativeEndian.Uint16(buf[4:6]) == unix.NLMSG_ERROR {
		if code := int32(binary.NativeEndian.Uint32(buf[unix.NLMSG_HDRLEN:])); code != 0 {
			return unix.Errno(-code)
		}
	}
	return nil
}

// routeMessage is an RTM_NEWROUTE request for a default route of family
// through ifindex, with an acknowledgement asked for.
func routeMessage(family, ifindex int) []byte {
	const rtmsgLen = 12
	attr := func(typ uint16, data []byte) []byte {
		a := make([]byte, 4+len(data))
		binary.NativeEndian.PutUint16(a[0:2], uint16(4+len(data))) //nolint:gosec // a few bytes
		binary.NativeEndian.PutUint16(a[2:4], typ)
		copy(a[4:], data)
		return a
	}
	oif := make([]byte, 4)
	binary.NativeEndian.PutUint32(oif, uint32(ifindex)) //nolint:gosec // an interface index
	attrs := attr(unix.RTA_OIF, oif)
	// Loopback's addresses have host scope, which a link route does not
	// pick as the source: name it.
	if family == unix.AF_INET {
		attrs = append(attrs, attr(unix.RTA_PREFSRC, []byte{127, 0, 0, 1})...)
	} else {
		lo := netip.IPv6Loopback().As16()
		attrs = append(attrs, attr(unix.RTA_PREFSRC, lo[:])...)
	}
	total := unix.NLMSG_HDRLEN + rtmsgLen + len(attrs)
	b := make([]byte, total)
	binary.NativeEndian.PutUint32(b[0:4], uint32(total)) //nolint:gosec // a few dozen bytes
	binary.NativeEndian.PutUint16(b[4:6], unix.RTM_NEWROUTE)
	binary.NativeEndian.PutUint16(b[6:8], unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL)
	binary.NativeEndian.PutUint32(b[8:12], 1)
	r := b[unix.NLMSG_HDRLEN:]
	r[0] = byte(family)
	r[4] = unix.RT_TABLE_MAIN
	r[5] = unix.RTPROT_BOOT
	r[6] = unix.RT_SCOPE_LINK
	r[7] = unix.RTN_UNICAST
	copy(b[unix.NLMSG_HDRLEN+rtmsgLen:], attrs)
	return b
}

// The table and sets of the session network.
const (
	redirectTable = "scrim"
	hostSet4      = "host4"
	hostSet6      = "host6"
)

// installRedirect installs the namespace's nftables table (see [Redirect])
// and reads it back. It is installed before the default routes: without
// the table, those routes send every connection to an address nothing in
// the namespace holds, where it hangs instead of failing. The steering of
// the host's loopback ports needs the kernel's socket and TPROXY
// expressions; where they are missing the table is installed without it,
// and the host's loopback stays unreachable from the session.
func installRedirect(r *Redirect) error {
	if err := flushRedirect(r, true); err == nil {
		return nil
	}
	return flushRedirect(r, false)
}

func flushRedirect(r *Redirect, host bool) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: redirectTable}
	c.DelTable(t) // a failed first attempt may have left part of it; ignore
	_ = c.Flush()
	t = c.AddTable(t)
	nat := c.AddChain(&nftables.Chain{
		Name: "redirect", Table: t, Type: nftables.ChainTypeNAT,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityNATDest,
	})
	filter := c.AddChain(&nftables.Chain{
		Name: "leave", Table: t, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookOutput, Priority: nftables.ChainPriorityFilter,
	})
	redirect, leave := redirectRules(r), leaveRules()
	for _, e := range redirect {
		c.AddRule(&nftables.Rule{Table: t, Chain: nat, Exprs: e})
	}
	for _, e := range leave {
		c.AddRule(&nftables.Rule{Table: t, Chain: filter, Exprs: e})
	}
	want := map[string]int{nat.Name: len(redirect), filter.Name: len(leave)}
	if host {
		sets := map[string]*nftables.Set{}
		for name, ports := range map[string][]uint16{hostSet4: r.Host.V4, hostSet6: r.Host.V6} {
			set := &nftables.Set{Table: t, Name: name, KeyType: nftables.TypeInetService}
			if err := c.AddSet(set, portElements(ports)); err != nil {
				return err
			}
			sets[name] = set
		}
		pre := c.AddChain(&nftables.Chain{
			Name: "host", Table: t, Type: nftables.ChainTypeFilter,
			Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityMangle,
		})
		rules := hostRules(r, sets[hostSet4], sets[hostSet6])
		for _, e := range rules {
			c.AddRule(&nftables.Rule{Table: t, Chain: pre, Exprs: e})
		}
		want[pre.Name] = len(rules)
	}
	if err := c.Flush(); err != nil {
		return err
	}
	return checkRedirect(c, want)
}

// checkRedirect reads the namespace's table back and fails unless each
// chain holds the number of rules want gives it. The kernel can drop a
// whole batch without the netlink library reporting it: with an
// expression's module missing (nft_reject_inet, nft_redir, nft_chain_nat,
// or nft_socket and nft_tproxy for the host chain) and no way to load it,
// the batch is aborted after the module request, and Flush still returns
// nil.
func checkRedirect(c *nftables.Conn, want map[string]int) error {
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: redirectTable}
	for name, n := range want {
		rules, err := c.GetRules(t, &nftables.Chain{Name: name, Table: t})
		if err != nil || len(rules) != n {
			got := fmt.Sprintf("%d of its %d rules", len(rules), n)
			if err != nil {
				got = err.Error()
			}
			return fmt.Errorf("the kernel did not keep the nftables table (chain %s: %s); a netfilter module it needs "+
				"(nf_tables, nft_chain_nat, nft_redir, nft_reject_inet) is likely missing and could not be loaded", name, got)
		}
	}
	return nil
}

// hostRules are the prerouting rules that steer a connection to the host's
// loopback: loopback traffic comes back in through prerouting, where the
// kernel looks the destination's socket up. A packet some socket of the
// namespace takes (a server of the session, an established connection)
// passes; a TCP packet to a loopback port in the host set goes to the
// egress listener by TPROXY, its destination unchanged; anything else
// passes on and is refused by the kernel when nothing listens.
func hostRules(r *Redirect, set4, set6 *nftables.Set) [][]expr.Any {
	accept := &expr.Verdict{Kind: expr.VerdictAccept}
	var out [][]expr.Any
	for _, v := range []byte{0, 1} {
		e := append(l4proto(unix.IPPROTO_TCP),
			&expr.Socket{Key: expr.SocketKeyTransparent, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{v}},
			accept)
		out = append(out, e)
	}
	steer := func(match []expr.Any, set *nftables.Set, family byte, to netip.Addr) []expr.Any {
		e := append(slices.Clone(match), l4proto(unix.IPPROTO_TCP)...)
		e = append(e,
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
			&expr.Immediate{Register: 1, Data: to.AsSlice()},
			&expr.Immediate{Register: 2, Data: binaryutil.BigEndian.PutUint16(r.Egress)},
			&expr.TProxy{Family: family, TableFamily: byte(nftables.TableFamilyINet), RegAddr: 1, RegPort: 2},
		)
		return e
	}
	out = append(out,
		steer(daddrLoopback4(), set4, unix.NFPROTO_IPV4, netip.MustParseAddr("127.0.0.1")),
		steer(daddrIs(netip.IPv6Loopback()), set6, unix.NFPROTO_IPV6, netip.IPv6Loopback()),
	)
	return out
}

// setHostPorts replaces the elements of the host sets.
func setHostPorts(p *HostPorts) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: redirectTable}
	for name, ports := range map[string][]uint16{hostSet4: p.V4, hostSet6: p.V6} {
		set, err := c.GetSetByName(t, name)
		if err != nil {
			return fmt.Errorf("the session network steers no host ports here: %w", err)
		}
		c.FlushSet(set)
		if elems := portElements(ports); len(elems) > 0 {
			if err := c.SetAddElements(set, elems); err != nil {
				return err
			}
		}
	}
	return c.Flush()
}

// portElements are set elements for ports.
func portElements(ports []uint16) []nftables.SetElement {
	var elems []nftables.SetElement
	for _, port := range ports {
		elems = append(elems, nftables.SetElement{Key: binaryutil.BigEndian.PutUint16(port)})
	}
	return elems
}

// redirectRules are the NAT output rules, in order: TCP and UDP to port 53
// go to the DNS listeners, whatever the address (the host's resolv.conf may
// name a loopback stub such as 127.0.0.53); connections to loopback are
// left alone, so scrim's bridged listeners and the session's own servers
// are reached as they are; every other TCP connection goes to the egress
// listener.
func redirectRules(r *Redirect) [][]expr.Any {
	accept := &expr.Verdict{Kind: expr.VerdictAccept}
	redir := func(port uint16) []expr.Any {
		return []expr.Any{
			&expr.Immediate{Register: 1, Data: binaryutil.BigEndian.PutUint16(port)},
			&expr.Redir{RegisterProtoMin: 1},
		}
	}
	var out [][]expr.Any
	for _, proto := range []byte{unix.IPPROTO_UDP, unix.IPPROTO_TCP} {
		e := append(l4proto(proto), dport(53)...)
		out = append(out, append(e, redir(r.DNS)...))
	}
	out = append(out, append(daddrLoopback4(), accept), append(daddrIs(netip.IPv6Loopback()), accept))
	out = append(out, append(l4proto(unix.IPPROTO_TCP), redir(r.Egress)...))
	return out
}

// leaveRules are the filter output rules: traffic to loopback (which is
// where every redirected connection now goes) passes, anything else is
// rejected.
func leaveRules() [][]expr.Any {
	accept := &expr.Verdict{Kind: expr.VerdictAccept}
	v4 := append(daddrLoopback4(), accept)
	v6 := append(daddrIs(netip.IPv6Loopback()), accept)
	reject := []expr.Any{&expr.Reject{Type: unix.NFT_REJECT_ICMPX_UNREACH, Code: unix.NFT_REJECT_ICMPX_ADMIN_PROHIBITED}}
	return [][]expr.Any{v4, v6, reject}
}

// daddrLoopback4 matches IPv4 packets to 127.0.0.0/8.
func daddrLoopback4() []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: []byte{255, 0, 0, 0}, Xor: []byte{0, 0, 0, 0}},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{127, 0, 0, 0}},
	}
}

// daddrIs matches packets of a's family to the address a.
func daddrIs(a netip.Addr) []expr.Any {
	if a.Is4() {
		b := a.As4()
		return []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: b[:]},
		}
	}
	b := a.As16()
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV6}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 24, Len: 16},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: b[:]},
	}
}

// l4proto matches the transport protocol.
func l4proto(p byte) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{p}},
	}
}

// dport matches the TCP or UDP destination port.
func dport(port uint16) []expr.Any {
	return []expr.Any{
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(port)},
	}
}
