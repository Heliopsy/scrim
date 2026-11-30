// SPDX-License-Identifier: AGPL-3.0-only

// Package connectproxy is an in-process HTTP CONNECT proxy for tests of
// scrim's upstream proxy. It records the destination of every tunnel,
// requires Basic credentials when given some, and relays bytes without
// looking at them, so TLS inside a tunnel runs end to end.
package connectproxy

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/netproxy"
)

// Proxy is a running CONNECT proxy.
type Proxy struct {
	// Addr is the proxy's 127.0.0.1:port.
	Addr string

	user, password string
	mu             sync.Mutex
	routes         map[string]string
	targets        []string
	denied         int
}

// Start runs a proxy until the test ends. With a user, every CONNECT must
// carry user and password as Basic Proxy-Authorization or gets 407.
func Start(t testing.TB, user, password string) *Proxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	p := &Proxy{Addr: l.Addr().String(), user: user, password: password, routes: map[string]string{}}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

// Route sends tunnels to target (host:port) to addr instead: tests give a
// destination a name the proxy resolves, since loopback is never proxied.
func (p *Proxy) Route(target, addr string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.routes[target] = addr
}

// Targets lists the destinations of the tunnels opened so far.
func (p *Proxy) Targets() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.targets)
}

// Denied counts CONNECTs refused for missing or wrong credentials.
func (p *Proxy) Denied() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.denied
}

// Install makes this proxy scrim's upstream proxy (netproxy.Install) for
// the rest of the test, with its credentials and noProxy as
// network.upstream-proxy.no-proxy.
func (p *Proxy) Install(t testing.TB, noProxy ...string) {
	t.Helper()
	p.InstallAs(t, p.user, p.password, noProxy...)
}

// InstallAs is Install with other credentials.
func (p *Proxy) InstallAs(t testing.TB, user, password string, noProxy ...string) {
	t.Helper()
	env := []string{"HOME=" + t.TempDir(), "SCRIM_NETWORK_UPSTREAM_PROXY_URL=http://" + p.Addr}
	if user != "" {
		env = append(env, "SCRIM_NETWORK_UPSTREAM_PROXY_USERNAME="+user,
			"SCRIM_NETWORK_UPSTREAM_PROXY_PASSWORD=env:CONNECTPROXY_TEST_PW", "CONNECTPROXY_TEST_PW="+password)
	}
	if len(noProxy) > 0 {
		env = append(env, "SCRIM_NETWORK_UPSTREAM_PROXY_NO_PROXY="+strings.Join(noProxy, ","))
	}
	cfg, err := config.Build(config.Options{Environ: env, SystemDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	np, err := netproxy.Resolve(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(netproxy.Install(np))
}

func (p *Proxy) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	if p.user != "" && req.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte(p.user+":"+p.password)) {
		p.mu.Lock()
		p.denied++
		p.mu.Unlock()
		_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n")
		return
	}
	p.mu.Lock()
	p.targets = append(p.targets, req.Host)
	dest := req.Host
	if r, ok := p.routes[req.Host]; ok {
		dest = r
	}
	p.mu.Unlock()
	up, err := net.Dial("tcp", dest)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer func() { _ = up.Close() }()
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	go func() {
		_, _ = io.Copy(up, br)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	_, _ = io.Copy(c, up)
}

// TLSServer accepts connections, runs pre on each (a protocol's plaintext
// opening, such as PostgreSQL's SSLRequest; nil for none), then a TLS
// handshake with cert, and records the server name of every handshake that
// completed before closing the connection. It stands in for a server whose
// protocol the test does not speak past TLS.
type TLSServer struct {
	// Addr is the server's 127.0.0.1:port.
	Addr string

	mu    sync.Mutex
	names []string
}

// StartTLS runs a TLSServer until the test ends.
func StartTLS(t testing.TB, cert tls.Certificate, pre func(net.Conn) error) *TLSServer {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s := &TLSServer{Addr: l.Addr().String()}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				if pre != nil && pre(c) != nil {
					return
				}
				tc := tls.Server(c, cfg)
				if tc.Handshake() != nil {
					return
				}
				s.mu.Lock()
				s.names = append(s.names, tc.ConnectionState().ServerName)
				s.mu.Unlock()
			}()
		}
	}()
	return s
}

// Handshakes lists the server names of the completed TLS handshakes.
func (s *TLSServer) Handshakes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.names)
}
