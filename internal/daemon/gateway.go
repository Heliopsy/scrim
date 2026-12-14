// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"

	"github.com/heliopsy/scrim/internal/agentapi"
	"github.com/heliopsy/scrim/internal/config"
	"github.com/heliopsy/scrim/internal/gateway"
	"github.com/heliopsy/scrim/internal/obs"
)

// startGateway binds gateway.listen when gateway.enabled is on: the
// guardrail endpoint LLM gateways call to have a request redacted
// (specs/interception "Gateway guardrail endpoint"). Off, nothing listens.
// It refuses to start without a way to identify a gateway, and on a
// non-loopback address without TLS.
func (d *Daemon) startGateway(ctx context.Context, cfg *config.Config) error {
	if !gateway.Enabled.Get(cfg) {
		return nil
	}
	addr := gateway.ListenAddr.Get(cfg)
	callers, err := gateway.CallersFrom(cfg)
	if err != nil {
		return err
	}
	tcfg, err := gatewayTLS(cfg)
	if err != nil {
		return err
	}
	kr, cr := d.runtime.Resolver.Kubernetes, d.runtime.Resolver.Certificates
	if tcfg == nil {
		// Client certificates need the TLS handshake.
		cr = nil
		if !loopback(addr) {
			return fmt.Errorf("%s is %s, not a loopback address: set %s and %s so a gateway's credential never "+
				"crosses a network in clear text", gateway.ListenAddr.Name(), addr, gateway.TLSCertFile.Name(), gateway.TLSKey.Name())
		}
	}
	if len(callers) == 0 && kr == nil && cr == nil {
		return fmt.Errorf("%s needs a way to identify gateways: %s.<name>.token, identity.kubernetes.enabled, or %s "+
			"with identity.client-certificates.enabled", gateway.Enabled.Name(), gateway.Callers.Key(), gateway.TLSCertFile.Name())
	}
	srv := &gateway.Server{
		Redact:       d.redact,
		Certificates: cr,
		Limits:       d.app.RateLimits,
		Auditor:      agentapi.Audit{State: d.app.State},
		MaxBody:      gateway.MaxBodySize.Get(cfg),
		Timeout:      gateway.Timeout.Get(cfg),
		Log:          obs.WithComponent(d.app.Log, "gateway"),
		// The tokens in force: a reload that rotates one applies to the
		// next request; one that no longer resolves refuses its gateway.
		Callers: func() []gateway.Caller {
			cs, err := gateway.CallersFrom(d.app.Config.Current())
			if err != nil {
				return nil
			}
			return cs
		},
	}
	if kr != nil {
		srv.Kubernetes = kr.Resolve
	}
	if tcfg != nil && cr != nil {
		// Verified per request against the trust in force, as on the edge
		// listener, so a refusal is audited instead of failing the handshake.
		tcfg.ClientAuth = tls.RequestClientCert
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("%s: %w", gateway.ListenAddr.Name(), err)
	}
	d.addrs.Gateway = ln.Addr().String()
	d.goRun("gateway", func() error { return ignoreCanceled(srv.Serve(ctx, ln, tcfg)) })
	d.log.Info("gateway guardrail listener started", "listen", d.addrs.Gateway, "tls", tcfg != nil,
		"callers", len(callers), "kubernetes", kr != nil, "client_certificates", cr != nil)
	return nil
}

// gatewayTLS loads gateway.tls.*, nil when it is not set.
func gatewayTLS(cfg *config.Config) (*tls.Config, error) {
	certFile := gateway.TLSCertFile.Get(cfg)
	ref := gateway.TLSKey.Get(cfg)
	switch {
	case certFile == "" && ref == "":
		return nil, nil
	case certFile == "" || ref == "":
		return nil, fmt.Errorf("%s and %s are set together", gateway.TLSCertFile.Name(), gateway.TLSKey.Name())
	}
	certPEM, err := os.ReadFile(certFile) //nolint:gosec // the operator's own certificate file
	if err != nil {
		return nil, fmt.Errorf("%s: %w", gateway.TLSCertFile.Name(), err)
	}
	key, ok := cfg.Secret(gateway.TLSKey)
	if !ok || key.IsZero() {
		return nil, fmt.Errorf("%s did not resolve to a value", gateway.TLSKey.Name())
	}
	var pair tls.Certificate
	err = key.Expose(func(b []byte) error {
		var perr error
		pair, perr = tls.X509KeyPair(certPEM, b)
		return perr
	})
	if err != nil {
		// tls errors name no key material.
		return nil, fmt.Errorf("%s: %w", gateway.TLSCertFile.Name(), err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{pair}}, nil
}

// loopback reports whether addr's host is a loopback address or localhost.
func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
