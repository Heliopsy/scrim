// SPDX-License-Identifier: AGPL-3.0-only

package execbroker

import (
	"github.com/heliopsy/scrim/internal/identity"
	"github.com/heliopsy/scrim/internal/secret"
)

// The pieces the MCP server broker (internal/mcpbroker) shares with the
// exec broker: who a process runs as, where a program is found and the
// broker's own check over output.

// Account is the operating-system identity a brokered process runs as.
type Account = account

// ResolveAccount resolves a user name or numeric ID (exec.user); empty is
// scrim's own user.
func ResolveAccount(spec string) (Account, error) { return runAs(spec) }

// LookPath finds name in a PATH-style list of directories, never the
// agent's.
func LookPath(name, path string) string { return lookPath(name, path) }

// Leaks reports whether out holds one of values (at least 6 bytes long)
// verbatim, reversed, or hex, base64 (any alignment), base32 or percent
// encoded. It is independent of the data plane's redactor.
func Leaks(out []byte, values []secret.Value) bool { return leaks(out, values) }

// LocalUID is the caller's Unix user when it reached scrim over a local
// socket.
func LocalUID(id identity.Identity) (uint32, bool) { return localUID(id) }
