// SPDX-License-Identifier: AGPL-3.0-only

package kube

import (
	"crypto/tls"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/testing/certtest"
	"github.com/heliopsy/scrim/internal/testing/connectproxy"
)

// TestReviewThroughUpstreamProxy: with the default client, TokenReview
// goes through the upstream proxy and verifies the API server's
// certificate with the configured CA inside the tunnel.
func TestReviewThroughUpstreamProxy(t *testing.T) {
	f := newFakeAPI(t)
	ca := certtest.NewCA(t, "kube test CA")
	cert := ca.Issue(t, certtest.Leaf{CN: "kube.proxy.test", DNS: []string{"kube.proxy.test"}, ServerOnly: true})
	srv := httptest.NewUnstartedServer(f.srv.Config.Handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert.TLS}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	p := connectproxy.Start(t, "scrim", "kube-proxy-pw-61125")
	p.Route("kube.proxy.test:443", srv.Listener.Addr().String())
	p.Install(t)

	dir := t.TempDir()
	caFile, tokFile := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token")
	f.reviewer = "reviewer-" + randHex(16)
	if err := os.WriteFile(caFile, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokFile, []byte(f.reviewer), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := NewReviewer(Options{APIServer: "https://kube.proxy.test", CAFile: caFile, TokenFile: tokFile})
	if err != nil {
		t.Fatal(err)
	}
	tok := jwt(time.Now().Add(time.Hour))
	f.tokens[tok] = saStatus("agents", "agent-a", "pod-1")
	if a, err := r.Review(t.Context(), []byte(tok)); err != nil || a.ServiceAccount != "agent-a" {
		t.Fatalf("review through the proxy: %+v %v", a, err)
	}
	if got := p.Targets(); !slices.Equal(got, []string{"kube.proxy.test:443"}) {
		t.Fatalf("tunnels %v, want the API server", got)
	}
}
