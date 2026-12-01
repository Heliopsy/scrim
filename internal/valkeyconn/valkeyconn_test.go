// SPDX-License-Identifier: AGPL-3.0-only

package valkeyconn

import (
	"crypto/tls"
	"crypto/x509"
	"slices"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/testing/certtest"
	"github.com/heliopsy/scrim/internal/testing/connectproxy"
)

// TestDialsThroughUpstreamProxy: the client reaches Valkey through the
// upstream proxy and runs TLS to the server inside the tunnel, for the
// server's name.
func TestDialsThroughUpstreamProxy(t *testing.T) {
	ca := certtest.NewCA(t, "valkey test CA")
	cert := ca.Issue(t, certtest.Leaf{CN: "valkey.proxy.test", DNS: []string{"valkey.proxy.test"}, ServerOnly: true})
	srv := connectproxy.StartTLS(t, cert.TLS, nil)
	p := connectproxy.Start(t, "scrim", "valkey-proxy-pw-20913")
	p.Route("valkey.proxy.test:6379", srv.Addr)
	p.Install(t)

	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	c, err := New(Options{Addresses: []string{"valkey.proxy.test:6379"}, Timeout: 2 * time.Second,
		TLS: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}})
	if err == nil {
		c.Close()
		t.Fatal("the stand-in server speaks no Valkey")
	}
	if got := p.Targets(); len(got) == 0 || got[0] != "valkey.proxy.test:6379" {
		t.Fatalf("tunnels %v, want valkey.proxy.test:6379", got)
	}
	if got := srv.Handshakes(); len(got) == 0 || slices.IndexFunc(got, func(n string) bool { return n != "valkey.proxy.test" }) >= 0 {
		t.Fatalf("TLS handshakes %v, want valkey.proxy.test inside the tunnel", got)
	}
}
