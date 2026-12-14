// SPDX-License-Identifier: AGPL-3.0-only

package fixturegen

import (
	"bytes"
	"flag"
	"os"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the bws adapter's fixtures_test.go")

const path = "../../fixtures_test.go"

// TestFixturesUpToDate fails when the bws adapter's fixtures_test.go is not
// what Generate writes; -update rewrites it.
func TestFixturesUpToDate(t *testing.T) {
	want := Generate()
	if *update {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s is stale: run go generate ./internal/stores/bws/internal/fixturegen", path)
	}
}

// TestGenerateIsDeterministic: the same source on every run, so the check
// above is meaningful.
func TestGenerateIsDeterministic(t *testing.T) {
	if !bytes.Equal(Generate(), Generate()) {
		t.Error("two runs differ")
	}
}
