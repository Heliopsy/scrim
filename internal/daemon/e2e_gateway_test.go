// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/gateway"
	"github.com/heliopsy/scrim/internal/testing/certtest"
)

// freePort returns a loopback address nothing listens on.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// gatewayHarness is a harness with a gateway caller "litellm" whose token
// comes from the test env store, and returns the token.
func gatewayHarness(t *testing.T, value string, enabled bool, addr string) (*harness, string) {
	t.Helper()
	h := newHarness(t, value)
	tok := seed(t, "gwtok-")
	t.Setenv("SCRIMTEST_GW_TOKEN", tok)
	h.appendConfig(t, `gateway:
  enabled: `+map[bool]string{true: "true", false: "false"}[enabled]+`
  listen: `+addr+`
  callers:
    litellm:
      token: testenv://SCRIMTEST_GW_TOKEN
`)
	return h, tok
}

// TestGatewayOffNothingListens: with gateway.enabled off (the default),
// gateway.listen is not bound, even when it is set.
func TestGatewayOffNothingListens(t *testing.T) {
	addr := freePort(t)
	h, _ := gatewayHarness(t, seed(t, "sk-gw-"), false, addr)
	d := startDaemon(t, h)
	if d.Addrs().Gateway != "" {
		t.Fatalf("gateway listener at %s with gateway.enabled off", d.Addrs().Gateway)
	}
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		_ = c.Close()
		t.Fatalf("something listens on %s with gateway.enabled off", addr)
	}
}

// TestGatewayRefusesToStartUnsafely: on with no way to identify a gateway,
// or on a non-loopback address without TLS, the daemon does not start.
func TestGatewayRefusesToStartUnsafely(t *testing.T) {
	t.Run("no auth", func(t *testing.T) {
		h := newHarness(t, seed(t, "sk-gw-"))
		h.appendConfig(t, "gateway:\n  enabled: true\n  listen: "+freePort(t)+"\n")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		d, err := Start(ctx, h.opts)
		if err == nil {
			_ = d.Shutdown(context.Background())
			t.Fatal("started with the gateway on and no way to identify a gateway")
		}
		if !strings.Contains(err.Error(), "gateway.enabled needs a way to identify gateways") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("plain HTTP off loopback", func(t *testing.T) {
		h, _ := gatewayHarness(t, seed(t, "sk-gw-"), true, "0.0.0.0:0")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		d, err := Start(ctx, h.opts)
		if err == nil {
			_ = d.Shutdown(context.Background())
			t.Fatal("served plain HTTP on a non-loopback address")
		}
		if !strings.Contains(err.Error(), "not a loopback address") {
			t.Fatalf("error = %v", err)
		}
	})
	t.Run("short token", func(t *testing.T) {
		h := newHarness(t, seed(t, "sk-gw-"))
		t.Setenv("SCRIMTEST_GW_TOKEN", "short")
		h.appendConfig(t, "gateway:\n  enabled: true\n  listen: "+freePort(t)+
			"\n  callers:\n    litellm:\n      token: testenv://SCRIMTEST_GW_TOKEN\n")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		d, err := Start(ctx, h.opts)
		if err == nil {
			_ = d.Shutdown(context.Background())
			t.Fatal("started with a 5-byte gateway token")
		}
		if !strings.Contains(err.Error(), "shorter than 16 bytes") || strings.Contains(err.Error(), "short\"") {
			t.Fatalf("error = %v", err)
		}
	})
}

// gatewayPost posts body to the gateway listener and returns the status
// and the decoded answer.
func gatewayPost(t *testing.T, ctx context.Context, addr, path string, hdr map[string]string, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("%s: %d %s", path, resp.StatusCode, b)
	}
	return resp.StatusCode, out
}

// TestGatewayBlocksWhenScrimCannotRedact: the fake data plane has no
// redactor, so every guardrail request is answered with the block of its
// protocol, never with the text.
func TestGatewayBlocksWhenScrimCannotRedact(t *testing.T) {
	value := seed(t, "sk-gw-")
	h, tok := gatewayHarness(t, value, true, "127.0.0.1:0")
	d := startDaemon(t, h)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	auth := map[string]string{"x-api-key": tok}
	code, out := gatewayPost(t, ctx, d.Addrs().Gateway, gateway.PathLiteLLM, auth,
		`{"input_type":"request","texts":["key `+value+`"],"request_data":{}}`)
	if code != http.StatusOK || out["action"] != "BLOCKED" {
		t.Fatalf("litellm: %d %v", code, out)
	}
	_, out = gatewayPost(t, ctx, d.Addrs().Gateway, gateway.PathPortkey, auth,
		`{"request":{"json":{"messages":[{"role":"user","content":"key `+value+`"}]}},"eventType":"beforeRequestHook"}`)
	if out["verdict"] != false {
		t.Fatalf("portkey: %v", out)
	}
	_, out = gatewayPost(t, ctx, d.Addrs().Gateway, gateway.PathAgentgatewayRequest, auth,
		`{"body":{"messages":[{"role":"user","content":"key `+value+`"}]}}`)
	if a, _ := out["action"].(map[string]any); a["status_code"] != float64(503) {
		t.Fatalf("agentgateway: %v", out)
	}
	if strings.Contains(h.logs.String(), value) || strings.Contains(h.logs.String(), tok) {
		t.Fatal("a value or the gateway token reached the log")
	}
}

// TestEndToEndRealDataPlaneGateway: the gateway listener on the real data
// plane redacts a seeded value with the placeholder a provider request gets,
// refuses a caller without the token, and audits the redaction.
func TestEndToEndRealDataPlaneGateway(t *testing.T) {
	bin := realDataPlane(t)
	value := seed(t, "sk-gw-")
	h, tok := gatewayHarness(t, value, true, "127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	d := h.startReal(t, ctx, bin, "http://127.0.0.1:1")
	addr := d.Addrs().Gateway
	if addr == "" {
		t.Fatal("no gateway listener")
	}
	body := `{"input_type":"request","texts":["deploy with ` + value + `","plain"],"request_data":{}}`
	if code, _ := gatewayPost(t, ctx, addr, gateway.PathLiteLLM, nil, body); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := gatewayPost(t, ctx, addr, gateway.PathLiteLLM, map[string]string{"x-api-key": seed(t, "gwtok-")}, body); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", code)
	}
	var out map[string]any
	eventually(t, "the value redacted", func() bool {
		_, out = gatewayPost(t, ctx, addr, gateway.PathLiteLLM, map[string]string{"Authorization": "Bearer " + tok}, body)
		return out["action"] == "GUARDRAIL_INTERVENED"
	})
	texts, _ := out["texts"].([]any)
	if len(texts) != 2 || !strings.HasPrefix(texts[0].(string), "deploy with ⟦scrim:acme:") || texts[1] != "plain" {
		t.Fatalf("texts = %v", texts)
	}
	raw, _ := json.Marshal(out)
	logs := h.logs.String()
	if strings.Contains(string(raw), value) || strings.Contains(logs, value) || strings.Contains(logs, tok) {
		t.Fatal("the value or the token leaked")
	}
	at := auditText(t, ctx, d)
	if strings.Contains(at, value) || strings.Contains(at, tok) {
		t.Fatal("the value or the token reached the audit log")
	}
	if !strings.Contains(at, `"Action":"tool.redact"`) || !strings.Contains(at, `"Actor":"gateway:litellm"`) ||
		!strings.Contains(at, `litellm: 1 values replaced`) {
		t.Fatalf("no audit entry for the gateway redaction: %s", at)
	}
}

// TestEndToEndRealDataPlaneGatewayTLS: with gateway.tls the listener serves
// TLS 1.3 with the operator's certificate and takes a client certificate
// mapped by identity.client-certificates as the gateway's identity; a
// certificate from another CA is refused, and a caller token still works.
func TestEndToEndRealDataPlaneGatewayTLS(t *testing.T) {
	bin := realDataPlane(t)
	value := seed(t, "sk-gw-")
	h, tok := gatewayHarness(t, value, true, "127.0.0.1:0")
	agents := certtest.NewCA(t, "agents CA")
	operator := certtest.NewCA(t, "operator CA")
	gw := agents.Issue(t, certtest.Leaf{CN: "llm-gateway", SPIFFE: "spiffe://example.org/gateways/litellm"})
	stranger := certtest.NewCA(t, "other CA").Issue(t, certtest.Leaf{CN: "llm-gateway", SPIFFE: "spiffe://example.org/gateways/litellm"})
	server := operator.Issue(t, certtest.Leaf{CN: "scrim-gw", DNS: []string{"localhost"}, ServerOnly: true})
	files := map[string][]byte{"agents-ca.pem": agents.PEM, "gw.crt": server.CertPEM, "gw.key": server.KeyPEM}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(h.dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h.appendConfig(t, `  tls:
    cert-file: `+filepath.Join(h.dir, "gw.crt")+`
    key: file:`+filepath.Join(h.dir, "gw.key")+`
`)
	h.editConfig(t, "catalog:\n", `identity:
  client-certificates:
    enabled: true
    ca: file:`+filepath.Join(h.dir, "agents-ca.pem")+`
    agents:
      litellm-gw: "spiffe:spiffe://example.org/gateways/litellm"
catalog:
`)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	d := h.startReal(t, ctx, bin, "http://127.0.0.1:1")
	url := "https://" + strings.Replace(d.Addrs().Gateway, "127.0.0.1", "localhost", 1) + gateway.PathLiteLLM
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(operator.PEM)
	client := func(cert *certtest.Issued) *http.Client {
		c := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
		if cert != nil {
			c.Certificates = []tls.Certificate{cert.TLS}
		}
		return &http.Client{Transport: &http.Transport{TLSClientConfig: c}}
	}
	post := func(c *http.Client, hdr map[string]string) (int, map[string]any) {
		body := `{"input_type":"request","texts":["key ` + value + `"],"request_data":{}}`
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	var out map[string]any
	eventually(t, "the value redacted for the certificate's gateway", func() bool {
		_, out = post(client(&gw), nil)
		return out["action"] == "GUARDRAIL_INTERVENED"
	})
	if code, _ := post(client(&stranger), nil); code != http.StatusUnauthorized {
		t.Fatalf("a certificate from another CA: %d", code)
	}
	if code, _ := post(client(nil), nil); code != http.StatusUnauthorized {
		t.Fatalf("no credential: %d", code)
	}
	if code, out := post(client(nil), map[string]string{"x-api-key": tok}); code != http.StatusOK || out["action"] != "GUARDRAIL_INTERVENED" {
		t.Fatalf("caller token over TLS: %d %v", code, out)
	}
	if at := auditText(t, ctx, d); !strings.Contains(at, `"Actor":"mtls:litellm-gw"`) || strings.Contains(at, value) {
		t.Fatalf("audit: %s", at)
	}
}
