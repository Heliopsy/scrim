// SPDX-License-Identifier: AGPL-3.0-only

package providercred

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// TestCredentialPlaceholderMatchesDataPlane pins the derivation to the bytes
// the data plane derives (body_matches_the_control_plane in
// dataplane/crates/scrim-llm/src/credential.rs).
// The vector's session token is the hex SHA-256 of a fixed label on both
// sides (vector_token there), so no test key is written as a literal.
func TestCredentialPlaceholderMatchesDataPlane(t *testing.T) {
	sum := sha256.Sum256([]byte("scrim credential placeholder test vector"))
	token := []byte(hex.EncodeToString(sum[:]))
	if got := placeholderBody(token, AnthropicOAuth, 50); got != "Shn9OlbOkgyx7JDS2PNwMVBrTDMDUpCuwA4WvHZD_DMTlkJpun" {
		t.Fatalf("placeholder body %q", got)
	}
}

func TestPlaceholderShape(t *testing.T) {
	a, b := []byte("scrim_st_"+rand.Text()), []byte("scrim_st_"+rand.Text())
	seen := map[string]bool{}
	for _, k := range Kinds {
		p := k.Placeholder(a)
		if !strings.HasPrefix(p, k.prefix) || !strings.HasSuffix(p, k.suffix) || len(p) != len(k.prefix)+k.length+len(k.suffix) {
			t.Errorf("%s: %q has the wrong shape", k.Name, p)
		}
		if p != k.Placeholder(a) || p == k.Placeholder(b) || seen[p] {
			t.Errorf("%s: not deterministic, or shared between sessions or kinds", k.Name)
		}
		seen[p] = true
		if strings.Contains(p, "scrim_st_") {
			t.Errorf("%s: the token shows", k.Name)
		}
		if got, ok := Lookup(k.Name); !ok || got.Name != k.Name {
			t.Errorf("Lookup(%s)", k.Name)
		}
	}
	if _, ok := Lookup("carrier-pigeon"); ok {
		t.Error("unknown kind found")
	}
}
