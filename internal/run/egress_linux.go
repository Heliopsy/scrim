// SPDX-License-Identifier: AGPL-3.0-only

package run

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/localapi"
)

// The session network's two services, served by scrim run outside the
// agent's namespace on listeners bound inside it (specs/interception
// "Session egress through scrim", "Session DNS"; design D7):
//
//   - the egress listener gets every TCP connection the namespace's
//     redirect sent it, reads the original destination and hands the
//     connection to scrim's forward proxy as a CONNECT that says it was
//     redirected, with the name the session's DNS gave the address. The
//     forward proxy reads what it can (TLS, HTTP) and decides the rest.
//     Connections to loopback stay in the session's namespace, except
//     those to a port the host listens on and no program of the session
//     serves: the redirect steers them here unchanged, and the forward
//     proxy decides them as connections to the host's loopback;
//   - the DNS listeners answer queries by forwarding them to the host's
//     resolvers, after asking the daemon whether the name carries a value
//     the session watches; such a name is answered REFUSED. Addresses in
//     answers are remembered to name them in the egress CONNECT.

// nameTTL is how long an address keeps the name the session's DNS gave it.
const nameTTL = 10 * time.Minute

// sessionNet serves one session's egress and DNS listeners.
type sessionNet struct {
	proxy    string // the forward proxy, host:port
	auth     func() string
	client   *localapi.Client
	upstream []string // host resolvers, host:port
	log      func(format string, a ...any)
	// warn logs a connection out of the session that failed.
	warn func(msg string, a ...any)

	mu      sync.Mutex
	names   map[netip.Addr]named
	checked map[string]bool // name -> refused
}

type named struct {
	name    string
	expires time.Time
}

// newSessionNet prepares the session network's services.
func (p *Prepared) newSessionNet() (*sessionNet, error) {
	host, err := proxyHostPort(p.forwardProxy)
	if err != nil {
		return nil, err
	}
	id := p.Session.ID
	netLog := p.opts.NetLog
	if netLog == nil {
		netLog = p.opts.Log
	}
	s := &sessionNet{
		proxy: host, client: p.client,
		upstream: resolvers("/etc/resolv.conf"),
		names:    map[netip.Addr]named{}, checked: map[string]bool{},
		log: func(format string, a ...any) {
			if p.opts.Log != nil {
				p.opts.Log.Debug(fmt.Sprintf(format, a...))
			}
		},
		warn: func(msg string, a ...any) {
			if netLog != nil {
				netLog.Warn(msg, append([]any{"session", id}, a...)...)
			}
		},
	}
	s.auth = func() string {
		var out string
		_ = p.token.Expose(func(tok []byte) error {
			out = "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+string(tok)))
			return nil
		})
		return out
	}
	return s, nil
}

// proxyHostPort is the host:port of a forward proxy URL.
func proxyHostPort(raw string) (string, error) {
	h, ok := strings.CutPrefix(raw, "http://")
	if !ok {
		return "", fmt.Errorf("the forward proxy %q is not an http:// URL", raw)
	}
	h, _, _ = strings.Cut(h, "/")
	if _, _, err := net.SplitHostPort(h); err != nil {
		h = net.JoinHostPort(h, "80")
	}
	return h, nil
}

// serveEgress accepts redirected connections until ln is closed.
func (s *sessionNet) serveEgress(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go s.egress(c)
	}
}

func (s *sessionNet) egress(c net.Conn) {
	defer func() { _ = c.Close() }()
	dst, err := originalDst(c)
	if err != nil {
		s.warn("session egress: a connection without its original destination was closed", "error", err)
		return
	}
	up, err := net.DialTimeout("tcp", s.proxy, 10*time.Second)
	if err != nil {
		s.warn("session egress: scrim's forward proxy cannot be reached", "destination", dst.String(), "error", err)
		return
	}
	defer func() { _ = up.Close() }()
	req := "CONNECT " + dst.String() + " HTTP/1.1\r\nHost: " + dst.String() +
		"\r\nProxy-Authorization: " + s.auth() + "\r\nX-Scrim-Egress: redirected\r\n"
	if name := s.nameOf(dst.Addr()); name != "" {
		req += "X-Scrim-Egress-Name: " + name + "\r\n"
	}
	_ = up.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.WriteString(up, req+"\r\n"); err != nil {
		return
	}
	br := bufio.NewReader(up)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		s.warn("session egress: scrim's forward proxy did not answer", "destination", dst.String(), "error", err)
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		s.warn("session egress: the connection was refused", "destination", dst.String(), "status", resp.Status)
		return
	}
	_ = up.SetDeadline(time.Time{})
	pipe(c, up, br)
}

// pipe copies c to up and from (up's reader) to c, closing each write side
// when its source ends.
func pipe(c, up net.Conn, from io.Reader) {
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, c)
		closeWrite(up)
		close(done)
	}()
	_, _ = io.Copy(c, from)
	closeWrite(c)
	<-done
}

// originalDst is the destination a redirected connection was made to: its
// local address when the redirect steered it here unchanged (a connection
// to the host's loopback), else what the NAT redirect recorded.
func originalDst(c net.Conn) (netip.AddrPort, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return netip.AddrPort{}, errors.New("not a TCP connection")
	}
	local, _ := netip.ParseAddrPort(c.LocalAddr().String())
	if local.IsValid() && local.Port() != egressPort {
		return netip.AddrPortFrom(local.Addr().Unmap(), local.Port()), nil
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var out netip.AddrPort
	var serr error
	cerr := raw.Control(func(fd uintptr) {
		const soOriginalDst = 80 // SO_ORIGINAL_DST and IP6T_SO_ORIGINAL_DST
		if local.Addr().Unmap().Is4() {
			var m *unix.IPv6Mreq // 20 bytes, room for a sockaddr_in
			if m, serr = unix.GetsockoptIPv6Mreq(int(fd), unix.SOL_IP, soOriginalDst); serr == nil {
				port := binary.BigEndian.Uint16(m.Multiaddr[2:4])
				out = netip.AddrPortFrom(netip.AddrFrom4([4]byte(m.Multiaddr[4:8])), port)
			}
			return
		}
		var info *unix.IPv6MTUInfo // a sockaddr_in6 and more
		if info, serr = unix.GetsockoptIPv6MTUInfo(int(fd), unix.SOL_IPV6, soOriginalDst); serr == nil {
			port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&info.Addr.Port))[:]) //nolint:gosec // the port is in network byte order
			out = netip.AddrPortFrom(netip.AddrFrom16(info.Addr.Addr), port)
		}
	})
	if cerr != nil {
		return netip.AddrPort{}, cerr
	}
	return out, serr
}

// hostPortsInterval is how often the host's loopback ports are read.
const hostPortsInterval = 500 * time.Millisecond

// watchHostPorts keeps the redirect's host ports (the loopback ports the
// host listens on) up to date in the session until stop is closed.
func (s *sessionNet) watchHostPorts(l *fsview.Launch, stop <-chan struct{}) {
	var last string
	failed := false
	t := time.NewTicker(hostPortsInterval)
	defer t.Stop()
	for {
		p := hostLoopbackPorts("/proc/net")
		if key := fmt.Sprint(p.V4, p.V6); key != last {
			if err := l.SetHostPorts(p); err != nil {
				select {
				case <-stop:
					return // the session is ending
				default:
				}
				if !failed {
					s.warn("session egress: the host's loopback ports cannot be passed to the session; they stay unreachable from it", "error", err)
				}
				failed = true
			} else {
				last, failed = key, false
			}
		}
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

// hostLoopbackPorts are the TCP ports listening on loopback or on every
// address in the network namespace whose /proc/net is dir, per family. A
// dual-stack IPv6 listener on every address counts for IPv4 too.
func hostLoopbackPorts(dir string) fsview.HostPorts {
	v4, v6 := map[uint16]bool{}, map[uint16]bool{}
	for _, f := range []string{"tcp", "tcp6"} {
		data, err := os.ReadFile(filepath.Join(dir, f)) //nolint:gosec // the kernel's socket table
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[3] != "0A" {
				continue
			}
			hexAddr, hexPort, ok := strings.Cut(fields[1], ":")
			port, err := strconv.ParseUint(hexPort, 16, 16)
			if !ok || err != nil {
				continue
			}
			switch hexAddr {
			case "00000000", "0100007F":
				v4[uint16(port)] = true
			case "00000000000000000000000000000000":
				v4[uint16(port)], v6[uint16(port)] = true, true
			case "00000000000000000000000001000000":
				v6[uint16(port)] = true
			default:
				// 127.0.0.0/8 other than 127.0.0.1, also IPv4-mapped; each
				// 32-bit word is little-endian, so the first octet is the
				// word's last byte.
				mapped, isMapped := strings.CutPrefix(hexAddr, "0000000000000000FFFF0000")
				if !isMapped {
					mapped = hexAddr
				}
				if len(mapped) == 8 && strings.HasSuffix(mapped, "7F") {
					v4[uint16(port)] = true
				}
			}
		}
	}
	sorted := func(m map[uint16]bool) []uint16 {
		out := make([]uint16, 0, len(m))
		for p := range m {
			out = append(out, p)
		}
		slices.Sort(out)
		return out
	}
	return fsview.HostPorts{V4: sorted(v4), V6: sorted(v6)}
}

// nameOf is the name the session's DNS last gave addr, or "".
func (s *sessionNet) nameOf(a netip.Addr) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.names[a.Unmap()]
	if !ok || time.Now().After(n.expires) {
		return ""
	}
	return n.name
}

// resolvers are the nameservers of resolv.conf, as host:port; the local
// stub when there are none.
func resolvers(path string) []string {
	data, err := os.ReadFile(path) //nolint:gosec // the system resolver configuration
	var out []string
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && f[0] == "nameserver" {
				if a, err := netip.ParseAddr(f[1]); err == nil {
					out = append(out, net.JoinHostPort(a.String(), "53"))
				}
			}
		}
	}
	if len(out) == 0 {
		out = []string{"127.0.0.53:53"}
	}
	return out
}

// serveDNSPacket answers DNS queries on pc until it is closed.
func (s *sessionNet) serveDNSPacket(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			if a := s.answer(q, false); a != nil {
				_, _ = pc.WriteTo(a, from)
			}
		}()
	}
}

// serveDNSStream answers DNS over TCP on ln until it is closed.
func (s *sessionNet) serveDNSStream(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func() {
			defer func() { _ = c.Close() }()
			for {
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				var l [2]byte
				if _, err := io.ReadFull(c, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				a := s.answer(q, true)
				if a == nil {
					return
				}
				binary.BigEndian.PutUint16(l[:], uint16(len(a))) //nolint:gosec // a DNS message is at most 64 KB
				if _, err := c.Write(append(l[:], a...)); err != nil {
					return
				}
			}
		}()
	}
}

// answer is the reply to query q: REFUSED for a name carrying a watched
// value, else the host resolvers' answer. nil drops the query.
func (s *sessionNet) answer(q []byte, stream bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) == 0 {
		return nil
	}
	for _, qq := range qs {
		if s.refused(qq.Name.String()) {
			return refusedReply(h, qs)
		}
	}
	a := s.forward(q, stream)
	if a == nil {
		return nil
	}
	s.remember(a)
	return a
}

// refused asks the daemon, once per name, whether it carries a watched
// value. A name that cannot be checked is refused. The name is checked as
// the program wrote it: case can carry data.
func (s *sessionNet) refused(name string) bool {
	name = strings.TrimSuffix(name, ".")
	s.mu.Lock()
	r, ok := s.checked[name]
	s.mu.Unlock()
	if ok {
		return r
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := s.client.EgressName(ctx, name)
	r = err != nil || out.Refused
	if err != nil {
		s.log("session DNS: checking %s: %v", name, err)
	} else if r {
		s.log("session DNS: %s carries %s: refused", name, out.Ref)
	}
	s.mu.Lock()
	if err == nil {
		if len(s.checked) > 4096 {
			clear(s.checked)
		}
		s.checked[name] = r
	}
	s.mu.Unlock()
	return r
}

func refusedReply(h dnsmessage.Header, qs []dnsmessage.Question) []byte {
	h.Response, h.RCode, h.RecursionAvailable = true, dnsmessage.RCodeRefused, true
	b := dnsmessage.NewBuilder(nil, h)
	_ = b.StartQuestions()
	for _, q := range qs {
		_ = b.Question(q)
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// forward sends q to the host's resolvers in turn and returns the first
// answer; over TCP when stream, or when the UDP answer was truncated.
func (s *sessionNet) forward(q []byte, stream bool) []byte {
	for _, r := range s.upstream {
		if !stream {
			if a := exchangeUDP(r, q); a != nil {
				return a
			}
			continue
		}
		if a := exchangeTCP(r, q); a != nil {
			return a
		}
	}
	return nil
}

func exchangeUDP(server string, q []byte) []byte {
	c, err := net.DialTimeout("udp", server, 3*time.Second)
	if err != nil {
		return nil
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(q); err != nil {
		return nil
	}
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func exchangeTCP(server string, q []byte) []byte {
	c, err := net.DialTimeout("tcp", server, 3*time.Second)
	if err != nil {
		return nil
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	l := make([]byte, 2, 2+len(q))
	binary.BigEndian.PutUint16(l, uint16(len(q))) //nolint:gosec // a DNS message is at most 64 KB
	if _, err := c.Write(append(l, q...)); err != nil {
		return nil
	}
	if _, err := io.ReadFull(c, l[:2]); err != nil {
		return nil
	}
	a := make([]byte, binary.BigEndian.Uint16(l[:2]))
	if _, err := io.ReadFull(c, a); err != nil {
		return nil
	}
	return a
}

// remember keeps the A and AAAA records of answer a, to name addresses in
// the egress CONNECT.
func (s *sessionNet) remember(a []byte) {
	var p dnsmessage.Parser
	if _, err := p.Start(a); err != nil {
		return
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) == 0 {
		return
	}
	name := strings.ToLower(strings.TrimSuffix(qs[0].Name.String(), "."))
	rrs, err := p.AllAnswers()
	if err != nil {
		return
	}
	exp := time.Now().Add(nameTTL)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.names) > 4096 {
		now := time.Now()
		for k, v := range s.names {
			if now.After(v.expires) {
				delete(s.names, k)
			}
		}
	}
	for _, rr := range rrs {
		switch b := rr.Body.(type) {
		case *dnsmessage.AResource:
			s.names[netip.AddrFrom4(b.A)] = named{name, exp}
		case *dnsmessage.AAAAResource:
			s.names[netip.AddrFrom16(b.AAAA).Unmap()] = named{name, exp}
		}
	}
}
