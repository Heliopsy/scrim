// SPDX-License-Identifier: AGPL-3.0-only

package gateway

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"time"

	"github.com/heliopsy/scrim/internal/config"
)

// Settings of the gateway guardrail listener, read by `scrim proxy` when it
// starts (gateway.callers follows reloads).
var (
	// Enabled turns the listener on.
	Enabled = config.Register(config.Spec[bool]{
		Key: "gateway.enabled",
		Description: "Serve the guardrail endpoint LLM gateways call (LiteLLM's Generic Guardrail API, Portkey's webhook " +
			"guardrail, agentgateway's guardrail webhook) on gateway.listen. Off: nothing listens. Starting with it on " +
			"and no way to identify a gateway (gateway.callers, identity.kubernetes.enabled, or gateway.tls with " +
			"identity.client-certificates.enabled) is an error.",
		Flag:            true,
		RestartRequired: true,
	})

	// ListenAddr is where the listener binds.
	ListenAddr = config.Register(config.Spec[string]{
		Key:     "gateway.listen",
		Default: "127.0.0.1:9799",
		Description: "Address of the gateway guardrail listener. A non-loopback address needs gateway.tls.cert-file: " +
			"a gateway's credential never crosses a network in clear text.",
		Flag:            true,
		RestartRequired: true,
		Validate: func(s string) error {
			_, _, err := net.SplitHostPort(s)
			return err
		},
	})

	// TLSCertFile is the listener's certificate.
	TLSCertFile = config.Register(config.Spec[string]{
		Key:  "gateway.tls.cert-file",
		Path: true,
		Description: "PEM certificate chain the gateway listener presents (end entity first). Set with gateway.tls.key " +
			"to serve TLS 1.3; then a gateway may also identify with a client certificate (identity.client-certificates). " +
			"Empty serves plain HTTP, on a loopback address only.",
		RestartRequired: true,
	})

	// TLSKey is the key of TLSCertFile.
	TLSKey = config.Register(config.Spec[config.SecretRef]{
		Key: "gateway.tls.key",
		Description: "Reference to the PEM private key of gateway.tls.cert-file (file:, env:, cred: or a store reference). " +
			"One of scrim's own credentials: redacted from provider traffic and never logged.",
		RequireReference: true,
		RestartRequired:  true,
	})

	// Callers are the gateways identified by a bearer token.
	Callers = config.RegisterCollection(config.CollectionSpec{
		Key: "gateway.callers",
		Description: "Gateways that identify with a bearer token of their own, by name: `token` is a reference (env:, " +
			"file:, cred: or a store reference, never a literal) to at least 16 bytes. A gateway sends it as " +
			"`Authorization: Bearer` or `x-api-key`. It is accepted on the gateway listener only and allows redaction " +
			"only; it joins the redaction set as one of scrim's own credentials.",
		SecretFields:     []string{"token"},
		RequireReference: true,
		RequiredFields:   []string{"token"},
	})

	// MaxBodySize bounds a guardrail request.
	MaxBodySize = config.Register(config.Spec[int]{
		Key:     "gateway.max-body-size",
		Default: defaultMaxBody,
		Description: "Largest guardrail request body in bytes. A larger one is blocked, never passed through. One text " +
			"in it may be at most 3 MiB, the redactor's own limit.",
		RestartRequired: true,
		Validate: func(n int) error {
			if n < 1<<10 || n > 64<<20 {
				return errors.New("must be between 1024 and 67108864")
			}
			return nil
		},
	})

	// Timeout bounds the redaction of one guardrail request.
	Timeout = config.Register(config.Spec[time.Duration]{
		Key:     "gateway.timeout",
		Default: defaultTimeout,
		Description: "How long redacting one guardrail request may take before scrim answers that the request is " +
			"blocked. Keep it below the gateway's own timeout for the guardrail call.",
		RestartRequired: true,
		Validate: func(d time.Duration) error {
			if d < 100*time.Millisecond || d > 5*time.Minute {
				return errors.New("must be between 100ms and 5m")
			}
			return nil
		},
	})
)

// Defaults of gateway.max-body-size and gateway.timeout.
const (
	defaultMaxBody = 8 << 20
	defaultTimeout = 10 * time.Second
)

// minTokenLen is the shortest caller token accepted.
const minTokenLen = 16

var callerName = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

func validCallerName(name string) error {
	if !callerName.MatchString(name) {
		return fmt.Errorf("%s.%s: the name must be lower-case words with dashes", Callers.Key(), name)
	}
	return nil
}
