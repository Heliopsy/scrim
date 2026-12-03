// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/heliopsy/scrim/internal/agenttools"
)

// mcpBridge relays standard input and output to a brokered MCP server.
func mcpBridge(e *Env) *cobra.Command {
	return &cobra.Command{
		Use:   "bridge <name>",
		Short: "Relay stdio to a brokered MCP server scrim runs outside the session",
		Long: "Connects standard input and output to the MCP server mcp.servers.<name>, which scrim starts outside the " +
			"scrim run session with the secrets, display and network its configuration gives it. Every message from the " +
			"server is redacted and every tool call goes through the server's tool lists and scrim's policy. Only " +
			"configured servers can be started, with their configured command and arguments.\n\n" +
			"scrim run registers one bridge per configured server with the agent; it is not meant to be run by hand.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := agentClient(e)
			if err != nil {
				return err
			}
			defer c.Close()
			conn, err := c.MCPConnect(cmd.Context(), args[0])
			if err != nil {
				var ae *agenttools.Error
				if errors.As(err, &ae) {
					return fmt.Errorf("scrim mcp bridge %s: %s", args[0], ae.Message)
				}
				return fmt.Errorf("scrim mcp bridge %s: %w", args[0], err)
			}
			defer func() { _ = conn.Close() }()
			go func() {
				_, _ = io.Copy(conn, e.Stdin)
				// The agent closed its end: tell scrim, which stops the
				// server, and keep reading what the server still sends.
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}()
			_, err = io.Copy(e.Stdout, conn)
			return err
		},
	}
}
