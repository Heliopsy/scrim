// SPDX-License-Identifier: AGPL-3.0-only

package gate

import (
	"os"
	"testing"

	"github.com/heliopsy/scrim/internal/testing/pgtest"
)

// TestRestartWithPostgres needs a PostgreSQL server: see package pgtest.
func TestMain(m *testing.M) {
	code := m.Run()
	pgtest.Stop()
	os.Exit(code)
}
