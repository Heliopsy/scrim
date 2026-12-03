// SPDX-License-Identifier: AGPL-3.0-only

package install

import "io/fs"

// ownerUID has no meaning on Windows, where scrim install does not run.
func ownerUID(fs.FileInfo) (uint32, bool) { return 0, false }
