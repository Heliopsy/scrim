// SPDX-License-Identifier: AGPL-3.0-only

package mcpbroker

import (
	"errors"

	"github.com/heliopsy/scrim/internal/execbroker"
)

var errWindows = errors.New("brokered MCP servers are not supported on Windows")

func startProcess(procSpec) (*process, error) { return nil, errWindows }

func scratchDir(execbroker.Account) (string, error) { return "", errWindows }

func writeOwned(string, []byte, execbroker.Account) error { return errWindows }
