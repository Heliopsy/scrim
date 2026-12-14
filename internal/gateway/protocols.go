// SPDX-License-Identifier: AGPL-3.0-only

package gateway

import (
	"context"
	"errors"
	"fmt"
	"strconv"
)

// LiteLLM's Generic Guardrail API (litellm/types/proxy/guardrails/
// guardrail_hooks/generic_guardrail_api.py, GenericGuardrailAPIRequest and
// GenericGuardrailAPIResponse): LiteLLM posts `texts` (one per text the
// model sees), `tool_calls`, `structured_messages` (OpenAI chat rows) and
// `tools`, for `input_type` request or response. A rewrite is `action:
// GUARDRAIL_INTERVENED` with `texts` aligned one to one with those sent,
// and the other fields when they changed; `action: BLOCKED` raises in the
// proxy whatever its fail-open settings.
var liteLLM = protocol{
	name: "litellm",
	handle: func(ctx context.Context, c core, raw []byte) (any, result, error) {
		var in map[string]any
		if err := decodeJSON(raw, &in); err != nil {
			return nil, result{}, err
		}
		var total result
		out := map[string]any{"action": "NONE"}
		if t, ok := in["texts"]; ok && t != nil {
			arr, ok := t.([]any)
			if !ok {
				return nil, total, errors.New("texts is not a list")
			}
			strs := make([]string, len(arr))
			for i, x := range arr {
				s, ok := x.(string)
				if !ok {
					return nil, total, fmt.Errorf("texts[%d] is not a string", i)
				}
				strs[i] = s
			}
			red, res, err := c.strings(ctx, strs)
			if err != nil {
				return nil, total, err
			}
			total.merge(res)
			out["texts"] = red
		}
		for _, field := range []string{"tool_calls", "structured_messages", "tools"} {
			v, ok := in[field]
			if !ok || v == nil {
				continue
			}
			red, res, err := c.jsonValue(ctx, v)
			if err != nil {
				return nil, total, fmt.Errorf("%s: %w", field, err)
			}
			if res.Replacements > 0 {
				out[field] = red
			}
			total.merge(res)
		}
		if total.Replacements == 0 {
			return map[string]any{"action": "NONE"}, total, nil
		}
		out["action"] = "GUARDRAIL_INTERVENED"
		return out, total, nil
	},
	block: func(reason string) any {
		return map[string]any{"action": "BLOCKED", "blocked_reason": reason}
	},
}

// Portkey's webhook guardrail (plugins/default/webhook.ts): Portkey posts
// its hook context, `request.json` the request body as the client sent it,
// `response.json` the provider's answer, and `eventType`
// beforeRequestHook or afterRequestHook. A rewrite is `transformedData.
// request.json` (or `response.json`), the whole body, which replaces the
// one Portkey holds. `verdict: false` fails the check, which blocks the
// request when the guardrail's hook denies on failure.
var portkey = protocol{
	name: "portkey",
	handle: func(ctx context.Context, c core, raw []byte) (any, result, error) {
		var in map[string]any
		if err := decodeJSON(raw, &in); err != nil {
			return nil, result{}, err
		}
		part := "request"
		switch ev, _ := in["eventType"].(string); ev {
		case "beforeRequestHook", "":
		case "afterRequestHook":
			part = "response"
		default:
			return nil, result{}, fmt.Errorf("unknown eventType %q", ev)
		}
		sec, _ := in[part].(map[string]any)
		body, ok := sec["json"]
		if !ok || body == nil {
			return map[string]any{"verdict": true}, result{}, nil
		}
		red, res, err := c.jsonValue(ctx, body)
		if err != nil {
			return nil, res, err
		}
		if res.Replacements == 0 {
			return map[string]any{"verdict": true}, res, nil
		}
		return map[string]any{
			"verdict":         true,
			"transformedData": map[string]any{part: map[string]any{"json": red}},
			"data":            map[string]any{"replacements": res.Replacements},
		}, res, nil
	},
	block: func(reason string) any {
		return map[string]any{"verdict": false, "data": map[string]any{"explanation": reason}}
	},
}

// agentgateway's guardrail webhook (crates/agentgateway/src/llm/policy/
// webhook.rs): POST /request carries `body.messages`, POST /response
// `body.choices[].message`, each message `role` and `content` text only.
// A Mask action returns the same messages, same count and roles, with the
// content masked; agentgateway patches the request's text in place. A
// Reject action returns the status and body agentgateway answers the
// client with.
var (
	agentgatewayRequest = protocol{
		name: "agentgateway",
		handle: func(ctx context.Context, c core, raw []byte) (any, result, error) {
			return agentgatewayMask(ctx, c, raw, "messages")
		},
		block: agentgatewayReject,
	}
	agentgatewayResponse = protocol{
		name: "agentgateway",
		handle: func(ctx context.Context, c core, raw []byte) (any, result, error) {
			return agentgatewayMask(ctx, c, raw, "choices")
		},
		block: agentgatewayReject,
	}
)

func agentgatewayMask(ctx context.Context, c core, raw []byte, list string) (any, result, error) {
	var in struct {
		Body map[string][]map[string]any `json:"body"`
	}
	if err := decodeJSON(raw, &in); err != nil {
		return nil, result{}, err
	}
	items := in.Body[list]
	msgs := make([]map[string]any, len(items))
	for i, it := range items {
		m := it
		if list == "choices" {
			mm, ok := it["message"].(map[string]any)
			if !ok {
				return nil, result{}, fmt.Errorf("choices[%d] has no message", i)
			}
			m = mm
		}
		msgs[i] = m
	}
	strs := make([]string, len(msgs))
	for i, m := range msgs {
		if _, ok := m["role"].(string); !ok {
			return nil, result{}, fmt.Errorf("%s[%d] has no role", list, i)
		}
		s, ok := m["content"].(string)
		if !ok {
			return nil, result{}, fmt.Errorf("%s[%d] content is not text", list, i)
		}
		strs[i] = s
	}
	red, res, err := c.strings(ctx, strs)
	if err != nil {
		return nil, res, err
	}
	if res.Replacements == 0 {
		return map[string]any{"action": map[string]any{}}, res, nil
	}
	out := make([]any, len(msgs))
	for i, m := range msgs {
		msg := map[string]any{"role": m["role"], "content": red[i]}
		if list == "choices" {
			out[i] = map[string]any{"message": msg}
		} else {
			out[i] = msg
		}
	}
	return map[string]any{"action": map[string]any{
		"body":   map[string]any{list: out},
		"reason": "scrim replaced " + strconv.Itoa(res.Replacements) + " secret values with placeholders",
	}}, res, nil
}

func agentgatewayReject(reason string) any {
	return map[string]any{"action": map[string]any{"status_code": 503, "body": reason, "reason": reason}}
}
