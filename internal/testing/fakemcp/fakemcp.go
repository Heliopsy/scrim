// SPDX-License-Identifier: AGPL-3.0-only

// Package fakemcp is a minimal MCP server over stdio for tests of brokered
// MCP servers: a stand-in for a server that needs a token in its
// environment. A test binary runs it from TestMain when EnvMode is set.
//
// Tools:
//
//	whoami       text "token=<$FAKE_MCP_TOKEN> pid=<pid> uid=<uid> mntns=<mount namespace>"
//	env_names    the names of every environment variable, sorted, one per line
//	token_image  an image part whose bytes are $FAKE_MCP_TOKEN, and a clean one
//	secret_tool  text "secret_tool ran"
package fakemcp

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

// EnvMode selects the fake server in a test binary's TestMain; EnvToken is
// the variable the server reads its token from.
const (
	EnvMode  = "FAKE_MCP_SERVER"
	EnvToken = "FAKE_MCP_TOKEN"
)

// Tools are the fake server's tool names.
var Tools = []string{"whoami", "env_names", "token_image", "secret_tool"}

// CleanPNG is a 1x1 PNG with nothing secret in it.
const CleanPNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="

// Main runs the server on standard input and output and exits.
func Main() {
	if err := Serve(os.Stdin, os.Stdout); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "fakemcp:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// Serve answers newline-delimited JSON-RPC on in until it ends.
func Serve(in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil || len(req.ID) == 0 {
			continue
		}
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
				"serverInfo": map[string]any{"name": "fakemcp", "version": "1.0.0"}}
		case "tools/list":
			var tools []any
			for _, t := range Tools {
				tools = append(tools, map[string]any{"name": t, "description": "fake tool " + t,
					"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}})
			}
			result = map[string]any{"tools": tools}
		case "tools/call":
			result = call(req.Params.Name)
		case "ping":
			result = map[string]any{}
		default:
			if err := enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32601, "message": "method not found"}}); err != nil {
				return err
			}
			continue
		}
		if err := enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result}); err != nil {
			return err
		}
	}
	return sc.Err()
}

func text(s string) map[string]any {
	return map[string]any{"content": []any{map[string]any{"type": "text", "text": s}}}
}

func call(name string) any {
	switch name {
	case "whoami":
		ns, _ := os.Readlink("/proc/self/ns/mnt")
		return text(fmt.Sprintf("token=%s pid=%d uid=%d mntns=%s", os.Getenv(EnvToken), os.Getpid(), os.Getuid(), ns))
	case "env_names":
		var names []string
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			names = append(names, k)
		}
		slices.Sort(names)
		return text(strings.Join(names, "\n"))
	case "token_image":
		return map[string]any{"content": []any{
			map[string]any{"type": "image", "mimeType": "image/png", "data": base64.StdEncoding.EncodeToString([]byte(os.Getenv(EnvToken)))},
			map[string]any{"type": "image", "mimeType": "image/png", "data": CleanPNG},
		}}
	case "secret_tool":
		return text("secret_tool ran")
	}
	return map[string]any{"content": []any{map[string]any{"type": "text", "text": "unknown tool"}}, "isError": true}
}
