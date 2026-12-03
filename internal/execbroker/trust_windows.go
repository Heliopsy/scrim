// SPDX-License-Identifier: AGPL-3.0-only

package execbroker

import "os"

func openNoFollow(path string) (*os.File, error) { return os.Open(path) } //nolint:gosec // a configured program path

// trustedPath refuses: brokered commands do not run on Windows.
func trustedPath(string) error { return ErrUnsupported }
