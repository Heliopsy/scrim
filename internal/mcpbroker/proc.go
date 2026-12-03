// SPDX-License-Identifier: AGPL-3.0-only

package mcpbroker

import (
	"io"

	"github.com/heliopsy/scrim/internal/execbroker"
)

// procSpec is one server process to start. argv and env may hold values;
// the broker wipes them once the process started.
type procSpec struct {
	path string
	argv [][]byte
	env  [][]byte
	dir  string
	who  execbroker.Account
}

// process is a running server.
type process struct {
	stdin  io.WriteCloser
	stdout io.Reader
	stderr io.Reader
	pid    func() int
	// kill kills the whole process group; wait reaps it. Both may be
	// called more than once.
	kill func()
	wait func()
}
