// SPDX-License-Identifier: AGPL-3.0-only

package natsconn

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/heliopsy/scrim/internal/testing/certtest"
	"github.com/heliopsy/scrim/internal/testing/connectproxy"
)

// TestDialsThroughUpstreamProxy: the connection reaches NATS through the
// upstream proxy, by name, and runs TLS to the server inside the tunnel.
func TestDialsThroughUpstreamProxy(t *testing.T) {
	ca := certtest.NewCA(t, "nats test CA")
	cert := ca.Issue(t, certtest.Leaf{CN: "nats.proxy.test", DNS: []string{"nats.proxy.test"}, ServerOnly: true})
	// A NATS server opens with INFO in plaintext, then upgrades to TLS.
	srv := connectproxy.StartTLS(t, cert.TLS, func(c net.Conn) error {
		_, err := io.WriteString(c, "INFO {\"server_id\":\"test\",\"tls_required\":true,\"max_payload\":1048576}\r\n")
		return err
	})
	p := connectproxy.Start(t, "scrim", "nats-proxy-pw-77310")
	p.Route("nats.proxy.test:4222", srv.Addr)
	p.Install(t)

	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	o := Options{Servers: []string{"tls://nats.proxy.test:4222"}, Timeout: 2 * time.Second,
		TLS: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	nc, err := nats.Connect(o.URL(), o.NATSOptions()...)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	deadline := time.Now().Add(10 * time.Second)
	for len(srv.Handshakes()) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := p.Targets(); len(got) == 0 || got[0] != "nats.proxy.test:4222" {
		t.Fatalf("tunnels %v, want nats.proxy.test:4222", got)
	}
	if got := srv.Handshakes(); len(got) == 0 || slices.IndexFunc(got, func(n string) bool { return n != "nats.proxy.test" }) >= 0 {
		t.Fatalf("TLS handshakes %v, want nats.proxy.test inside the tunnel", got)
	}
}
