// SPDX-License-Identifier: AGPL-3.0-only

// Package providercred describes the provider credentials scrim can hold for
// an agent (specs/llm-proxy "Provider credentials by reference"): which
// route and header each kind travels in, which variables `scrim run` gives
// the agent a placeholder in, and how that placeholder is derived from the
// session token. The data plane derives the same placeholders
// (dataplane/crates/scrim-llm/src/credential.rs).
package providercred

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"slices"
)

// Kind names.
const (
	AnthropicAPIKey = "anthropic-api-key"
	AnthropicOAuth  = "anthropic-oauth"
	OpenAIAPIKey    = "openai-api-key"
	GeminiAPIKey    = "gemini-api-key"
)

// Kind is one kind of provider credential.
type Kind struct {
	// Name is the kind's name in settings and in the snapshot.
	Name string
	// Route is the built-in LLM route the credential is used on.
	Route string
	// Header is where the agent sends it, Scheme what precedes it there.
	Header, Scheme string
	// Env are the variables `scrim run` sets to the placeholder.
	Env []string
	// Clear are inherited variables `scrim run` removes, because the agent
	// would send them in place of the placeholder.
	Clear []string
	// prefix, length and suffix of the placeholder: the shape of the
	// provider's keys, for clients that check it.
	prefix string
	length int
	suffix string
}

// Kinds lists every kind.
var Kinds = []Kind{
	{Name: AnthropicAPIKey, Route: "anthropic", Header: "x-api-key",
		Env: []string{"ANTHROPIC_API_KEY"}, Clear: []string{"ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"},
		prefix: "sk-ant-api03-", length: 93, suffix: "AA"},
	{Name: AnthropicOAuth, Route: "anthropic", Header: "authorization", Scheme: "Bearer ",
		Env: []string{"CLAUDE_CODE_OAUTH_TOKEN"}, Clear: []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"},
		prefix: "sk-ant-oat01-", length: 93, suffix: "AA"},
	{Name: OpenAIAPIKey, Route: "openai", Header: "authorization", Scheme: "Bearer ",
		Env:    []string{"OPENAI_API_KEY", "CODEX_API_KEY"},
		prefix: "sk-proj-", length: 156},
	{Name: GeminiAPIKey, Route: "gemini", Header: "x-goog-api-key",
		Env:    []string{"GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENERATIVE_AI_API_KEY"},
		prefix: "AIza", length: 35},
}

// Names lists the kind names.
func Names() []string {
	out := make([]string, len(Kinds))
	for i, k := range Kinds {
		out[i] = k.Name
	}
	return out
}

// Lookup returns the kind called name.
func Lookup(name string) (Kind, bool) {
	i := slices.IndexFunc(Kinds, func(k Kind) bool { return k.Name == name })
	if i < 0 {
		return Kind{}, false
	}
	return Kinds[i], true
}

// label separates placeholder derivation from every other use of a session
// token as a key.
const label = "scrim credential placeholder v1\x00"

// placeholderBody is the first n characters of the URL-safe base64 of
// HMAC-SHA256 blocks keyed by the session token over the label, the kind's
// name and the block number.
func placeholderBody(token []byte, kind string, n int) string {
	out := make([]byte, 0, n+43)
	for block := byte(0); len(out) < n; block++ {
		m := hmac.New(sha256.New, token)
		m.Write([]byte(label))
		m.Write([]byte(kind))
		m.Write([]byte{0, block})
		out = base64.RawURLEncoding.AppendEncode(out, m.Sum(nil))
	}
	return string(out[:n])
}

// Placeholder is what the session whose token is token holds in place of a
// credential of kind k. It reveals nothing about the token, and scrim
// replaces it only while the session is live.
func (k Kind) Placeholder(token []byte) string {
	return k.prefix + placeholderBody(token, k.Name, k.length) + k.suffix
}
