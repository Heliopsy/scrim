// SPDX-License-Identifier: AGPL-3.0-only

package netproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"
)

// Dialer opens the control plane's TCP connections that are not HTTP
// (PostgreSQL, Valkey, NATS, the database proxy's server side) through the
// upstream proxy, as an HTTP CONNECT tunnel to the destination: the same
// proxy, exceptions and credentials as [Func] and [ConnectHeader]. The
// caller runs TLS to the destination inside the returned connection, so the
// proxy relays ciphertext. A destination the exceptions name, a Unix
// socket, or no proxy at all is dialled directly with Direct. A proxy that
// refuses the tunnel fails the dial; it is never replaced by a direct
// connection.
type Dialer struct {
	// Direct dials the proxy, or the destination when no proxy applies.
	// Its Timeout bounds the whole dial, CONNECT included.
	Direct net.Dialer
}

// DialContext connects to addr (host:port) on network.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return d.Direct.DialContext(ctx, network, addr)
	}
	pu, hdr, err := route(addr)
	if err != nil {
		return nil, err
	}
	if pu == nil {
		return d.Direct.DialContext(ctx, network, addr)
	}
	if d.Direct.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.Direct.Timeout)
		defer cancel()
	}
	return d.connect(ctx, pu, hdr, addr)
}

// Dial is DialContext without a context (nats.CustomDialer).
func (d *Dialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

// route returns the proxy for a TCP connection to addr and the headers of
// its CONNECT, or a nil URL for a direct connection. Before [Install] it
// follows the environment as [Func] does, with credentials from the proxy
// URL's user info.
func route(addr string) (*url.URL, http.Header, error) {
	target := &url.URL{Scheme: "https", Host: addr}
	p := current.Load()
	if p == nil {
		pu, err := http.ProxyFromEnvironment(&http.Request{URL: target})
		if err != nil || pu == nil {
			return nil, nil, err
		}
		out := &url.URL{Scheme: pu.Scheme, Host: withPort(pu)}
		if pu.User == nil {
			return out, nil, nil
		}
		pw, _ := pu.User.Password()
		return out, http.Header{"Proxy-Authorization": {basicAuth(pu.User.Username(), []byte(pw))}}, nil
	}
	pu, err := p.ProxyURL(target)
	if err != nil || pu == nil {
		return nil, nil, err
	}
	hdr, err := p.connectHeader(pu)
	if err != nil {
		return nil, nil, err
	}
	return &url.URL{Scheme: pu.Scheme, Host: withPort(pu)}, hdr, nil
}

func withPort(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	if u.Scheme == "https" {
		return net.JoinHostPort(u.Hostname(), "443")
	}
	return net.JoinHostPort(u.Hostname(), "80")
}

// connect opens a CONNECT tunnel to addr through the proxy pu. Errors name
// the proxy and the destination, never the credentials.
func (d *Dialer) connect(ctx context.Context, pu *url.URL, hdr http.Header, addr string) (_ net.Conn, err error) {
	fail := func(err error) error {
		return fmt.Errorf("upstream proxy %s, tunnel to %s: %w", pu, addr, err)
	}
	c, err := d.Direct.DialContext(ctx, "tcp", pu.Host)
	if err != nil {
		return nil, fail(err)
	}
	defer func() {
		if err != nil {
			_ = c.Close()
		}
	}()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if pu.Scheme == "https" {
		tc := tls.Client(c, &tls.Config{ServerName: pu.Hostname(), MinVersion: tls.VersionTLS12})
		if err := tc.HandshakeContext(ctx); err != nil {
			return nil, fail(err)
		}
		c = tc
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: addr}, Host: addr, Header: hdr}
	if req.Header == nil {
		req.Header = http.Header{}
	}
	if err := req.Write(c); err != nil {
		return nil, fail(ctxErr(ctx, err))
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, fail(ctxErr(ctx, err))
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fail(fmt.Errorf("the proxy answered %s", resp.Status))
	}
	if !stop() || ctx.Err() != nil {
		return nil, fail(context.Cause(ctx))
	}
	_ = c.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: c, r: br}, nil
	}
	return c, nil
}

func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return errors.Join(context.Cause(ctx), err)
	}
	return err
}

// bufferedConn returns bytes the proxy sent after its CONNECT answer before
// reading from the connection.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	if b.r.Buffered() > 0 {
		return b.r.Read(p)
	}
	return b.Conn.Read(p)
}
