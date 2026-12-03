// SPDX-License-Identifier: AGPL-3.0-only

package providercred

import (
	"strings"
	"testing"
)

// TestCredentialPlaceholderMatchesDataPlane pins the derivation to the bytes
// the data plane derives (body_matches_the_control_plane in
// dataplane/crates/scrim-llm/src/credential.rs).
func TestCredentialPlaceholderMatchesDataPlane(t *testing.T) {
	if got := placeholderBody([]byte("scrim_st_test_vector"), AnthropicOAuth, 50); got != "-qt0edAb_Oh4Ci4u1Q__p5tzutl2Q2FuaQS3GLRR3IQtqQTlAD" {
		t.Fatalf("placeholder body %q", got)
	}
}

func TestPlaceholderShape(t *testing.T) {
	a, b := []byte("scrim_st_aaaaaaaaaaaaaaaa_one"), []byte("scrim_st_bbbbbbbbbbbbbbbb_two")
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
