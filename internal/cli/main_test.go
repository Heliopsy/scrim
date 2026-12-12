// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"os"
	"testing"

	"github.com/heliopsy/scrim/internal/fsview"
	"github.com/heliopsy/scrim/internal/testing/pgtest"
	"github.com/heliopsy/scrim/internal/testing/testhome"
)

// TestMain keeps every test away from the user's own HOME and XDG
// directories: the local profile keeps state, keys and sockets there. A
// start as the filesystem view helper runs the helper instead. A
// PostgreSQL container started by pgtest is removed at the end.
//
// scrim run starts a missing daemon by running its own executable, which
// here is the test binary: that would run this package's tests again in
// the background. Tests get no scrim binary, so such a run is refused.
func TestMain(m *testing.M) {
	fsview.Main()
	scrimExecutable = func() (string, error) {
		return "", errors.New("no scrim binary in the cli tests")
	}
	code := testhome.Run(m)
	pgtest.Stop()
	os.Exit(code)
}
