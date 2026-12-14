// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/heliopsy/scrim/internal/agenthooks"
	"github.com/heliopsy/scrim/internal/agenttools"
	"github.com/heliopsy/scrim/internal/install"
	"github.com/heliopsy/scrim/internal/localapi"
	agentrun "github.com/heliopsy/scrim/internal/run"
)

// hookWait bounds one hook's call to scrim, below the hook timeout the
// agents are given (install.HookTimeout).
const hookWait = 20 * time.Second

// toolCallWait bounds a PreToolUse hook's call, which may wait for an
// approval: a little over the server's own bound, below the timeout the
// agents give that hook (install.ToolHookTimeout).
const toolCallWait = localapi.MaxToolCallWait + 15*time.Second

// Hooks is the command agents run as hooks (specs/interception "Hooks-only
// mode is reported as partial"). `scrim install --hooks` installs it.
func (Commands) Hooks(e *Env) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hooks",
		Short: "Agent hooks that decide tool calls, redact tool results and check prompts (installed by scrim install --hooks)",
		Long: "Before each tool call the hook has scrim's rules decide the call (docs/approvals.md, tool-call approvals). " +
			"After it, and before each prompt, hooks-only interception, the weakest method: scrim sees tool results and prompts, " +
			"never the model traffic, and nothing restores placeholders. Install with `scrim install --hooks`, remove with " +
			"`scrim uninstall --hooks`; docs/interception.md (method 6).",
	}
	var call agenthooks.Call
	var plugin bool
	run := &cobra.Command{
		Use:   "run --agent claude|codex|gemini --event PreToolUse|BeforeTool|PostToolUse|UserPromptSubmit",
		Short: "Handle one hook call: the agent's hook JSON on standard input, the answer on standard output",
		Long: "PreToolUse (Claude Code, Codex) and BeforeTool (Gemini CLI) send the tool name, MCP server, shell command and file path to scrim's local API, which redacts " +
			"them and decides the call with the policy rules (op tool.call), waiting for an approval when a rule asks. " +
			"A denied call is blocked with the reason; an allowed one gets no answer, so the agent's own permissions still " +
			"apply. When scrim cannot decide, the call goes ahead with a warning, or is denied with --fail-closed. " +
			"PostToolUse sends the tool result and UserPromptSubmit the prompt through the data plane's redactor and guard. " +
			"Claude Code gets the redacted tool result in place of the original; Codex gets the result blocked, with the " +
			"redacted result as the reason. A prompt holding a known value is blocked. When scrim cannot redact, the tool " +
			"result is withheld and the prompt blocked. Input that is not hook JSON exits 2.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if plugin && slices.Contains(agenthooks.Agents, call.Agent) {
				_, installed := install.InstalledHook(call.Agent, call.Event, e.getenv)
				if agenthooks.PluginDefers(call.Event, installed, e.getenv(agentrun.EnvSessionID) != "") {
					// Read the input the agent sends, so it never sees a
					// broken pipe, and answer nothing: the call goes on.
					_, _ = io.Copy(io.Discard, io.LimitReader(cmd.InOrStdin(), 64<<20))
					return nil
				}
			}
			var r agenthooks.API = unavailableAPI{}
			if c, err := agentClient(e); err == nil {
				defer c.Close()
				r = c
			}
			wait := hookWait
			if call.Event == agenthooks.EventPreToolUse || call.Event == agenthooks.EventBeforeTool {
				wait = toolCallWait
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), wait)
			defer cancel()
			err := agenthooks.Run(ctx, call, cmd.InOrStdin(), cmd.OutOrStdout(), r)
			if errors.Is(err, agenthooks.ErrBadInput) {
				return &ExitCodeError{Code: 2, Err: err}
			}
			return err
		},
	}
	run.Flags().StringVar(&call.Agent, "agent", "", "the agent running the hook: claude, codex or gemini")
	run.Flags().StringVar(&call.Event, "event", "", "the hook event: PreToolUse, PostToolUse or UserPromptSubmit (Claude Code, Codex); BeforeTool (Gemini CLI)")
	run.Flags().BoolVar(&call.FailClosed, "fail-closed", false,
		"PreToolUse and BeforeTool: deny a tool call scrim cannot decide (not running, cannot redact) instead of letting it run with a warning")
	run.Flags().BoolVar(&plugin, "plugin", false,
		"run as the hook of scrim's agent plugin or extension: do nothing when scrim install --hooks installed scrim's own hook "+
			"for the same agent and event, and for PostToolUse and UserPromptSubmit inside scrim run, which redacts on its own "+
			"(docs/agent-plugins.md)")
	_ = run.MarkFlagRequired("agent")
	_ = run.MarkFlagRequired("event")
	cmd.AddCommand(run)
	return cmd
}

// unavailableAPI stands in when the configuration cannot be loaded: the
// hook then withholds and blocks, and a tool call gets the hook's failure
// behaviour, as with scrim down.
type unavailableAPI struct{}

var errNoConfig = agenttools.Errorf(agenttools.CodeUnavailable, "scrim's configuration could not be loaded")

func (unavailableAPI) Redact(context.Context, []byte) (localapi.RedactOutput, error) {
	return localapi.RedactOutput{}, errNoConfig
}

func (unavailableAPI) ToolCall(context.Context, localapi.ToolCallInput) (localapi.ToolCallOutput, error) {
	return localapi.ToolCallOutput{}, errNoConfig
}
