// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package execbroker

import "syscall"

// ProcAttr starts a process in its own process group, as who when that is
// another identity than scrim's, with no supplementary groups, killed when
// scrim dies where the platform allows it.
func ProcAttr(who Account) *syscall.SysProcAttr { return sysProcAttr(who) }
