// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix && !linux

package execbroker

import "syscall"

func platformAttr(*syscall.SysProcAttr) {}

// readOnlyDirsSupported: there is no mount namespace to make a directory
// read-only for one process, so read-only-dirs is refused.
const readOnlyDirsSupported = false
