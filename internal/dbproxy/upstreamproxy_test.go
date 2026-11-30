// SPDX-License-Identifier: AGPL-3.0-only

package dbproxy

import (
	"crypto/tls"
	"crypto/x509"
	"slices"
	"testing"

	"github.com/heliopsy/scrim/internal/testing/certtest"
	"github.com/heliopsy/scrim/internal/testing/connectproxy"
)

// TestDialThroughUpstreamProxy: the database proxy reaches the real server
// through the upstream proxy, by name, and its TLS to the server runs
// inside the tunnel, verified for the server's name.
func TestDialThroughUpstreamProxy(t *testing.T) {
	ca := certtest.NewCA(t, "db test CA")
	cert := ca.Issue(t, certtest.Leaf{CN: "db.proxy.test", DNS: []string{"db.proxy.test"}, ServerOnly: true})
	srv := connectproxy.StartTLS(t, cert.TLS, nil)
	p := connectproxy.Start(t, "scrim", "dbproxy-proxy-pw-50288")
	p.Route("db.proxy.test:5432", srv.Addr)
	p.Install(t)

	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	db := &Database{Name: "orders", Kind: Postgres, Address: "db.proxy.test:5432",
		TLSConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	c, err := dial(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(c, db.tlsConfig())
	if err := tc.HandshakeContext(t.Context()); err != nil {
		t.Fatalf("TLS to the server through the tunnel: %v", err)
	}
	_ = tc.Close()
	if got := p.Targets(); !slices.Equal(got, []string{"db.proxy.test:5432"}) {
		t.Fatalf("tunnels %v, want db.proxy.test:5432", got)
	}
}
