// SPDX-License-Identifier: AGPL-3.0-only

package agentapi

import "github.com/heliopsy/scrim/internal/localapi"

// SetMCP serves the brokered MCP server routes with b (internal/mcpbroker).
// Call it before Serve.
func (r *Runtime) SetMCP(b localapi.MCPBroker) { r.api.MCP = b }
