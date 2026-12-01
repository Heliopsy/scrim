// SPDX-License-Identifier: AGPL-3.0-only

package netproxy_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/netproxy"
	"github.com/heliopsy/scrim/internal/testing/certtest"
	"github.com/heliopsy/scrim/internal/testing/connectproxy"
)

// noDNS is a direct dialler that never asks a name server: a test that
// expects a direct dial to a made-up name sees it fail fast.
func noDNS() net.Dialer {
	return net.Dialer{Timeout: 5 * time.Second, Resolver: &net.Resolver{PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no DNS in this test") }}}
}

// echoTLS is a TLS server for name that echoes one line.
func echoTLS(t *testing.T, ca *certtest.CA, name string) string {
	t.Helper()
	cert := ca.Issue(t, certtest.Leaf{CN: name, DNS: []string{name}, ServerOnly: true})
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert.TLS}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, io.LimitReader(c, 5))
			}()
		}
	}()
	return l.Addr().String()
}

// TestDialerTunnelsThroughTheProxy: a TCP dial to a proxied destination is
// a CONNECT tunnel carrying the proxy's credentials, TLS to the destination
// inside it is verified against the destination's name, no-proxy
// destinations are dialled directly, and a refused tunnel is never replaced
// by a direct connection.
func TestDialerTunnelsThroughTheProxy(t *testing.T) {
	ca := certtest.NewCA(t, "dial test CA")
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	const pw = "dialer-proxy-pw-30417"
	p := connectproxy.Start(t, "scrim", pw)
	p.Route("db.proxy.test:5432", echoTLS(t, ca, "db.proxy.test"))
	// A proxy that hands the tunnel to a server with another name's
	// certificate, as one that intercepts TLS without a trusted CA would.
	p.Route("mitm.proxy.test:5432", echoTLS(t, ca, "other.proxy.test"))
	p.Install(t, "direct.proxy.test")
	d := &netproxy.Dialer{Direct: noDNS()}

	c, err := d.DialContext(t.Context(), "tcp", "db.proxy.test:5432")
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(c, &tls.Config{ServerName: "db.proxy.test", RootCAs: pool, MinVersion: tls.VersionTLS12})
	if _, err := tc.Write([]byte("hello")); err != nil {
		t.Fatalf("TLS through the tunnel: %v", err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(tc, got); err != nil || string(got) != "hello" {
		t.Fatalf("echo through the tunnel: %q %v", got, err)
	}
	_ = tc.Close()

	c, err = d.DialContext(t.Context(), "tcp", "mitm.proxy.test:5432")
	if err != nil {
		t.Fatal(err)
	}
	tc = tls.Client(c, &tls.Config{ServerName: "mitm.proxy.test", RootCAs: pool, MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(t.Context()); err == nil {
		t.Fatal("TLS accepted a certificate for another name through the tunnel")
	}
	_ = tc.Close()

	if _, err := d.DialContext(t.Context(), "tcp", "direct.proxy.test:5432"); err == nil || !strings.Contains(err.Error(), "no DNS") {
		t.Fatalf("no-proxy destination: want a direct dial, got %v", err)
	}
	if got, want := p.Targets(), []string{"db.proxy.test:5432", "mitm.proxy.test:5432"}; !slices.Equal(got, want) {
		t.Fatalf("tunnels %v, want %v", got, want)
	}

	// Wrong credentials: the tunnel fails, nothing is dialled directly and
	// the error holds no password.
	p.InstallAs(t, "scrim", "wrong-proxy-pw-88812")
	_, err = d.DialContext(t.Context(), "tcp", "db.proxy.test:5432")
	if err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("refused CONNECT: %v", err)
	}
	if strings.Contains(err.Error(), "wrong-proxy-pw") || p.Denied() != 1 || len(p.Targets()) != 2 {
		t.Fatalf("error %q, denied %d, tunnels %v", err, p.Denied(), p.Targets())
	}
}

// TestDialerTimeout: Direct.Timeout bounds the CONNECT exchange, not only
// the dial to the proxy.
func TestDialerTimeout(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }() // never answers
		}
	}()
	p := connectproxy.Start(t, "", "")
	p.Addr = l.Addr().String() // the installed proxy is the listener that never answers
	p.Install(t)
	d := &netproxy.Dialer{Direct: net.Dialer{Timeout: 200 * time.Millisecond}}
	start := time.Now()
	if _, err := d.DialContext(t.Context(), "tcp", "slow.proxy.test:4222"); err == nil {
		t.Fatal("a proxy that never answers CONNECT")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("dial took %s", time.Since(start))
	}
}
