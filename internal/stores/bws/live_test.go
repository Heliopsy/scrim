// SPDX-License-Identifier: AGPL-3.0-only

package bws

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/heliopsy/scrim/internal/stores"
)

// TestLiveSecretsManager checks interoperability with Bitwarden's own
// service and clients, which the synthetic fixtures cannot: it logs in to
// a real Secrets Manager with a machine account, so the identity server's
// encrypted_payload is decrypted with the key scrim derives, then lists a
// project, so its name and keys as Bitwarden's web vault wrote them are
// decrypted, and reads one value written there.
//
// It is skipped unless SCRIM_BWS_LIVE_TOKEN is set, and only logs in
// without SCRIM_BWS_LIVE_REF. It never writes. To run it:
//
//  1. In a Bitwarden organisation with Secrets Manager, create a project,
//     add a secret to it in the web vault, and give a machine account read
//     access to the project. Create an access token for the account.
//
//  2. Run, with the value you typed in place of VALUE (only its SHA-256
//     reaches the test):
//
//     SCRIM_BWS_LIVE_TOKEN='0.<id>.<secret>:<key>' \
//     SCRIM_BWS_LIVE_REF='<project>/<key>' \
//     SCRIM_BWS_LIVE_SHA256="$(printf %s 'VALUE' | sha256sum | cut -d' ' -f1)" \
//     go test -run '^TestLiveSecretsManager$' -v ./internal/stores/bws
//
// SCRIM_BWS_LIVE_SERVER_URL selects another server (the EU cloud,
// https://vault.bitwarden.eu, or a self-hosted one); the default is the US
// cloud. Nothing the test prints contains a value.
func TestLiveSecretsManager(t *testing.T) {
	token := os.Getenv("SCRIM_BWS_LIVE_TOKEN")
	if token == "" {
		t.Skip("SCRIM_BWS_LIVE_TOKEN is not set (see the comment above this test)")
	}
	opts := map[string]any{"token": "env:SCRIM_BWS_LIVE_TOKEN"}
	if u := os.Getenv("SCRIM_BWS_LIVE_SERVER_URL"); u != "" {
		opts["server-url"] = u
	}
	a, err := New(t.Context(), stores.Instance{Name: "bws", Kind: Kind, Options: opts, Resolve: resolver(token)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })
	if err := a.Health(t.Context()); err != nil {
		t.Fatalf("login: %v", err)
	}
	r, sum := os.Getenv("SCRIM_BWS_LIVE_REF"), os.Getenv("SCRIM_BWS_LIVE_SHA256")
	if r == "" {
		t.Log("logged in; set SCRIM_BWS_LIVE_REF to check a project and a value too")
		return
	}
	project, _, _ := strings.Cut(r, "/")
	ms, err := a.List(t.Context(), ref(project))
	if err != nil {
		t.Fatalf("List %s: %v", project, err)
	}
	if !slices.ContainsFunc(ms, func(m stores.Metadata) bool { return m.Ref.Path == r }) {
		t.Errorf("%s is not among the %d secrets listed in %s", r, len(ms), project)
	}
	s, err := a.Read(t.Context(), ref(r))
	if err != nil {
		t.Fatalf("Read %s: %v", r, err)
	}
	defer s.Wipe()
	v, ok := s.Fields[FieldValue]
	if !ok {
		t.Fatalf("Read %s: no value field", r)
	}
	var got string
	_ = v.Expose(func(b []byte) error {
		h := sha256.Sum256(b)
		got = hex.EncodeToString(h[:])
		return nil
	})
	if sum != "" && got != sum {
		t.Errorf("the value of %s does not have the expected SHA-256", r)
	}
}
