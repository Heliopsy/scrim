// SPDX-License-Identifier: AGPL-3.0-only

package postgres_test

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/secret"
	"github.com/heliopsy/scrim/internal/state/postgres"
	"github.com/heliopsy/scrim/internal/testing/certtest"
	"github.com/heliopsy/scrim/internal/testing/connectproxy"
)

// TestOpenThroughUpstreamProxy: the pool reaches PostgreSQL through the
// upstream proxy, by name, and runs TLS to the server inside the tunnel,
// verified for the server's name (sslmode=verify-full). No container: the
// stand-in server answers SSLRequest and the TLS handshake, then hangs up.
func TestOpenThroughUpstreamProxy(t *testing.T) {
	ca := certtest.NewCA(t, "pg test CA")
	cert := ca.Issue(t, certtest.Leaf{CN: "pg.proxy.test", DNS: []string{"pg.proxy.test"}, ServerOnly: true})
	srv := connectproxy.StartTLS(t, cert.TLS, func(c net.Conn) error {
		req := make([]byte, 8) // SSLRequest
		if _, err := io.ReadFull(c, req); err != nil {
			return err
		}
		_, err := c.Write([]byte{'S'})
		return err
	})
	p := connectproxy.Start(t, "scrim", "pg-proxy-pw-44871")
	p.Route("pg.proxy.test:5432", srv.Addr)
	p.Install(t)

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	dsn := "host=pg.proxy.test port=5432 user=scrim dbname=scrim sslmode=verify-full sslrootcert=" + filepath.ToSlash(caFile) // a backslash escapes in a DSN
	if s, err := postgres.Open(t.Context(), secret.FromString(dsn), postgres.Options{ConnectTimeout: 3 * time.Second}); err == nil {
		_ = s.Close()
		t.Fatal("the stand-in server speaks no PostgreSQL")
	}
	if got := p.Targets(); len(got) == 0 || got[0] != "pg.proxy.test:5432" {
		t.Fatalf("tunnels %v, want pg.proxy.test:5432", got)
	}
	if got := srv.Handshakes(); len(got) == 0 || slices.IndexFunc(got, func(n string) bool { return n != "pg.proxy.test" }) >= 0 {
		t.Fatalf("TLS handshakes %v, want pg.proxy.test inside the tunnel", got)
	}
}
