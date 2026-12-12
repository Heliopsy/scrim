// SPDX-License-Identifier: AGPL-3.0-only

//! Which bytes of a provider request are protocol rather than content.
//!
//! A request body is JSON a provider parses strictly. Its keys, roles, block types, tool call
//! ids, tool names, model name, media types and every number are protocol: a registered value
//! that happens to occur there (`user` in `"role":"user"`, four characters inside a
//! `toolu_...` id, `3000` as `max_tokens`) must not be replaced, or the provider rejects the
//! request (an unknown role, a `tool_use_id` that matches no `tool_use`, a placeholder where a
//! number goes) and keeps rejecting it on every resend of the conversation.
//!
//! [`exempt`] walks the body once and lists the byte spans of those tokens: the content of the
//! protocol keys the API names, of string values under its identifier keys, every number and
//! literal, and inside tool definitions (the API's schema roots, such as `tools`) every key and
//! string but descriptions. Nothing inside a content object (a tool call's `input`, a Gemini
//! `functionCall.args`) is exempt: those keys and strings are the model's. The redactor and the
//! guard leave the listed spans alone ([`crate::outgoing`]); everything else, unknown fields
//! included, is redacted and checked as before. Values in the strings of known content fields
//! (text, tool results, tool inputs, system text) are therefore always found.

use crate::codec::Api;

/// The protocol of one API.
#[derive(Debug)]
pub(crate) struct Rules {
    /// Keys of protocol objects. The key itself is exempt; keys not listed are redacted like
    /// content, so a detector that reads key names (`"password":`) still sees them.
    pub keys: &'static [&'static str],
    /// Keys whose string values are identifiers the protocol defines or the provider issued.
    /// Identifiers the client picks for its user (`user`, `metadata.user_id`) may carry
    /// personal data and are content.
    pub ids: &'static [&'static str],
    /// Keys whose object values are the model's own content: nothing under them is exempt.
    pub content: &'static [&'static str],
    /// Root members that hold definitions (tool schemas): every key and string in them is
    /// exempt but the strings under [`Rules::schema_text`]. Two at most
    /// ([`crate::codec::Plan::schemas`]).
    pub schemas: &'static [&'static str],
    /// Keys under a schema root whose strings are prose, redacted like content.
    pub schema_text: &'static [&'static str],
}

const ANTHROPIC: Rules = Rules {
    keys: &[
        "model",
        "max_tokens",
        "stream",
        "temperature",
        "top_p",
        "top_k",
        "tool_choice",
        "thinking",
        "budget_tokens",
        "service_tier",
        "anthropic_version",
        "stop_sequences",
        "metadata",
        "user_id",
        "messages",
        "role",
        "content",
        "system",
        "type",
        "text",
        "id",
        "name",
        "input",
        "tool_use_id",
        "is_error",
        "source",
        "media_type",
        "data",
        "url",
        "file_id",
        "cache_control",
        "ttl",
        "signature",
        "citations",
        "title",
        "context",
        "tools",
        "description",
        "input_schema",
        "disable_parallel_tool_use",
        "container",
        "context_management",
        "mcp_servers",
    ],
    ids: &[
        "type",
        "role",
        "id",
        "tool_use_id",
        "name",
        "model",
        "media_type",
        "file_id",
        "ttl",
        "container",
        "service_tier",
    ],
    content: &["input"],
    schemas: &["tools"],
    schema_text: &["description"],
};

const OPENAI_CHAT: Rules = Rules {
    keys: &[
        "model",
        "messages",
        "role",
        "content",
        "type",
        "text",
        "name",
        "id",
        "tool_calls",
        "tool_call_id",
        "function",
        "arguments",
        "image_url",
        "url",
        "detail",
        "input_audio",
        "data",
        "format",
        "file",
        "file_id",
        "file_data",
        "filename",
        "refusal",
        "audio",
        "tools",
        "tool_choice",
        "parallel_tool_calls",
        "max_tokens",
        "max_completion_tokens",
        "temperature",
        "top_p",
        "n",
        "stream",
        "stream_options",
        "include_usage",
        "stop",
        "seed",
        "user",
        "reasoning_effort",
        "response_format",
        "service_tier",
        "store",
        "metadata",
        "logprobs",
        "top_logprobs",
        "presence_penalty",
        "frequency_penalty",
        "modalities",
    ],
    ids: &[
        "type",
        "role",
        "id",
        "tool_call_id",
        "name",
        "model",
        "format",
        "detail",
        "file_id",
        "reasoning_effort",
        "service_tier",
    ],
    content: &[],
    schemas: &["tools", "response_format"],
    schema_text: &["description"],
};

const OPENAI_RESPONSES: Rules = Rules {
    keys: &[
        "model",
        "input",
        "instructions",
        "role",
        "content",
        "type",
        "text",
        "id",
        "call_id",
        "name",
        "arguments",
        "output",
        "status",
        "image_url",
        "file_id",
        "file_data",
        "filename",
        "detail",
        "input_audio",
        "data",
        "format",
        "summary",
        "encrypted_content",
        "tools",
        "tool_choice",
        "parallel_tool_calls",
        "max_output_tokens",
        "temperature",
        "top_p",
        "stream",
        "store",
        "user",
        "reasoning",
        "effort",
        "previous_response_id",
        "prompt_cache_key",
        "safety_identifier",
        "service_tier",
        "include",
        "metadata",
        "truncation",
    ],
    ids: &[
        "type",
        "role",
        "id",
        "call_id",
        "name",
        "model",
        "status",
        "detail",
        "format",
        "file_id",
        "effort",
        "previous_response_id",
        "service_tier",
    ],
    content: &[],
    schemas: &["tools", "text"],
    schema_text: &["description"],
};

const GEMINI: Rules = Rules {
    keys: &[
        "contents",
        "role",
        "parts",
        "text",
        "thought",
        "thoughtSignature",
        "thought_signature",
        "inlineData",
        "inline_data",
        "mimeType",
        "mime_type",
        "data",
        "fileData",
        "file_data",
        "fileUri",
        "file_uri",
        "functionCall",
        "function_call",
        "functionResponse",
        "function_response",
        "name",
        "id",
        "args",
        "response",
        "systemInstruction",
        "system_instruction",
        "tools",
        "toolConfig",
        "tool_config",
        "generationConfig",
        "generation_config",
        "safetySettings",
        "safety_settings",
        "cachedContent",
        "cached_content",
        "model",
    ],
    ids: &[
        "role",
        "name",
        "id",
        "mimeType",
        "mime_type",
        "model",
        "cachedContent",
        "cached_content",
    ],
    content: &["args", "response"],
    schemas: &["tools"],
    schema_text: &["description"],
};

const CONVERSE: Rules = Rules {
    keys: &[
        "messages",
        "role",
        "content",
        "text",
        "toolUse",
        "toolUseId",
        "name",
        "input",
        "toolResult",
        "status",
        "json",
        "image",
        "document",
        "video",
        "format",
        "source",
        "bytes",
        "reasoningContent",
        "reasoningText",
        "signature",
        "redactedContent",
        "system",
        "cachePoint",
        "type",
        "toolConfig",
        "inferenceConfig",
        "maxTokens",
        "temperature",
        "topP",
        "stopSequences",
        "additionalModelRequestFields",
        "modelId",
    ],
    ids: &[
        "role",
        "toolUseId",
        "name",
        "status",
        "format",
        "type",
        "modelId",
    ],
    content: &["input", "json"],
    schemas: &["toolConfig"],
    schema_text: &["description"],
};

/// The protocol rules of `api`; `None` for a body scrim has no codec for, which is redacted
/// whole.
pub(crate) fn rules(api: Api) -> Option<&'static Rules> {
    match api {
        Api::AnthropicMessages => Some(&ANTHROPIC),
        Api::OpenAiChat => Some(&OPENAI_CHAT),
        Api::OpenAiResponses => Some(&OPENAI_RESPONSES),
        Api::Gemini => Some(&GEMINI),
        Api::BedrockConverse => Some(&CONVERSE),
        Api::Generic => None,
    }
}

/// Deepest nesting walked. A deeper body is left without exemptions (redacted and checked
/// whole, as before), never rejected here.
const MAX_DEPTH: usize = 128;

/// Appends to `out` the spans of `body` that are protocol under `rules`, ascending and
/// disjoint, each a non-empty run of bytes inside a JSON string or a whole number or literal.
/// Returns `false`, with `out` as it was, when `body` is not JSON this walk can read; the caller
/// then exempts nothing.
pub(crate) fn exempt(body: &[u8], rules: &'static Rules, out: &mut Vec<(usize, usize)>) -> bool {
    let from = out.len();
    let mut w = Walk {
        b: body,
        i: 0,
        rules,
        out,
    };
    let ok = w
        .value(Ctx {
            key: None,
            content: false,
            schema: false,
            depth: 0,
        })
        .is_some()
        && {
            w.ws();
            w.i == body.len()
        };
    if !ok {
        out.truncate(from);
    }
    ok
}

#[derive(Clone, Copy)]
struct Ctx<'b> {
    /// The key this value stands under (an array's elements share its key); `None` at the root
    /// or under a key with escapes.
    key: Option<&'b [u8]>,
    /// Inside the model's own content.
    content: bool,
    /// Inside a definition (tool schema).
    schema: bool,
    depth: usize,
}

struct Walk<'b, 'o> {
    b: &'b [u8],
    i: usize,
    rules: &'static Rules,
    out: &'o mut Vec<(usize, usize)>,
}

fn listed(list: &[&str], key: Option<&[u8]>) -> bool {
    key.is_some_and(|k| list.iter().any(|l| l.as_bytes() == k))
}

impl<'b> Walk<'b, '_> {
    fn ws(&mut self) {
        while let Some(&c) = self.b.get(self.i) {
            if !matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
                break;
            }
            self.i += 1;
        }
    }

    fn mark(&mut self, s: usize, e: usize) {
        if e > s {
            self.out.push((s, e));
        }
    }

    /// The string starting at the quote at `self.i`: its content span and whether it holds an
    /// escape.
    fn string(&mut self) -> Option<(usize, usize, bool)> {
        let s = self.i + 1;
        let mut j = s;
        let mut escaped = false;
        loop {
            let off = memchr::memchr2(b'"', b'\\', self.b.get(j..)?)?;
            j += off;
            if self.b[j] == b'"' {
                self.i = j + 1;
                return Some((s, j, escaped));
            }
            escaped = true;
            j += 2;
        }
    }

    fn value(&mut self, cx: Ctx<'b>) -> Option<()> {
        if cx.depth > MAX_DEPTH {
            return None;
        }
        self.ws();
        match *self.b.get(self.i)? {
            b'{' => self.object(cx),
            b'[' => self.array(cx),
            b'"' => {
                let (s, e, _) = self.string()?;
                let exempt = !cx.content
                    && if cx.schema {
                        !listed(self.rules.schema_text, cx.key)
                    } else {
                        listed(self.rules.ids, cx.key)
                    };
                if exempt {
                    self.mark(s, e);
                }
                Some(())
            }
            _ => {
                // A number or a literal: never a place for a placeholder.
                let s = self.i;
                while let Some(&c) = self.b.get(self.i) {
                    if !(c.is_ascii_alphanumeric() || matches!(c, b'-' | b'+' | b'.')) {
                        break;
                    }
                    self.i += 1;
                }
                if self.i == s {
                    return None;
                }
                self.mark(s, self.i);
                Some(())
            }
        }
    }

    fn object(&mut self, cx: Ctx<'b>) -> Option<()> {
        self.i += 1;
        self.ws();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Some(());
        }
        loop {
            self.ws();
            if self.b.get(self.i) != Some(&b'"') {
                return None;
            }
            let (s, e, escaped) = self.string()?;
            let key = (!escaped).then(|| &self.b[s..e]);
            let protocol = cx.schema || listed(self.rules.keys, key);
            if !cx.content && protocol {
                self.mark(s, e);
            }
            self.ws();
            if self.b.get(self.i) != Some(&b':') {
                return None;
            }
            self.i += 1;
            let child = Ctx {
                key,
                content: cx.content || listed(self.rules.content, key),
                schema: cx.schema || (cx.depth == 0 && listed(self.rules.schemas, key)),
                depth: cx.depth + 1,
            };
            self.value(child)?;
            self.ws();
            match self.b.get(self.i)? {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    fn array(&mut self, cx: Ctx<'b>) -> Option<()> {
        self.i += 1;
        self.ws();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            return Some(());
        }
        let child = Ctx {
            depth: cx.depth + 1,
            ..cx
        };
        loop {
            self.value(child)?;
            self.ws();
            match self.b.get(self.i)? {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spans(api: Api, body: &str) -> Vec<&str> {
        let mut out = Vec::new();
        assert!(exempt(body.as_bytes(), rules(api).unwrap(), &mut out));
        out.iter().map(|&(s, e)| &body[s..e]).collect()
    }

    #[test]
    fn anthropic_protocol_tokens_are_exempt_content_is_not() {
        let body = r#"{"model":"claude-x","max_tokens":3000,"metadata":{"user_id":"user_1"},
            "messages":[{"role":"user","content":[{"type":"text","text":"main user 3000"}]},
            {"role":"assistant","content":[{"type":"tool_use","id":"toolu_01main","name":"Bash",
              "input":{"command":"ls main","type":"user","n":3000}}]},
            {"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_01main",
              "content":"main"}]}],
            "tools":[{"name":"Bash","description":"run main","input_schema":{"type":"object",
              "properties":{"command":{"type":"string","enum":["user"]}},"required":["command"]}}],
            "unknown":{"secret_key":"user"}}"#;
        let got = spans(Api::AnthropicMessages, body);
        let expect = [
            "model",
            "claude-x",
            "max_tokens",
            "3000",
            "metadata",
            "user_id",
            "messages",
            "role",
            "user",
            "content",
            "type",
            "text",
            "text",
            "role",
            "assistant",
            "content",
            "type",
            "tool_use",
            "id",
            "toolu_01main",
            "name",
            "Bash",
            "input",
            // Inside `input`: only the number.
            "3000",
            "role",
            "user",
            "content",
            "type",
            "tool_result",
            "tool_use_id",
            "toolu_01main",
            "content",
            "tools",
            "name",
            "Bash",
            "description",
            "input_schema",
            "type",
            "object",
            "properties",
            "command",
            "type",
            "string",
            "enum",
            "user",
            "required",
            "command",
        ];
        assert_eq!(got, expect);
    }

    #[test]
    fn unreadable_bodies_exempt_nothing() {
        let r = rules(Api::AnthropicMessages).unwrap();
        for body in [&b"{\"a\":"[..], b"{\"a\":1}x", b"not json", b"{\"a\" 1}"] {
            let mut out = vec![(0, 1)];
            assert!(!exempt(body, r, &mut out));
            assert_eq!(out, vec![(0, 1)]);
        }
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert!(!exempt(deep.as_bytes(), r, &mut Vec::new()));
        assert!(rules(Api::Generic).is_none());
    }
}
