// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package session

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	fp "github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/test/e2e/harness"
)

// sdkClient is a stand-in for the SDKs and frameworks that build their
// request URL from a base URL variable in their own way. Each line of its
// output is "<form> <status>". The prompt is the project's .env, so the
// requests carry seeded values.
const sdkClient = `import json, os, sys, urllib.request

secrets = open(".env").read()
headers = {"content-type": "application/json", "x-api-key": "fake-provider-key-not-a-seed",
           "authorization": "Bearer fake-provider-key-not-a-seed", "anthropic-version": "2023-06-01",
           "x-scrim-session": os.environ["SCRIM_SESSION_TOKEN"]}
messages = {"model": "claude-sonnet-4-5", "max_tokens": 64, "messages": [{"role": "user", "content": secrets}]}
chat = {"model": "gpt-5-nano", "messages": [{"role": "user", "content": secrets}]}
gemini = {"contents": [{"role": "user", "parts": [{"text": secrets}]}]}
forms = [
    # Vercel AI SDK: ANTHROPIC_BASE_URL is read as ending in /v1, /messages appended.
    ("ai-sdk-anthropic", os.environ["ANTHROPIC_BASE_URL"] + "/messages", messages),
    # Anthropic SDKs and Claude Code: /v1/messages appended.
    ("anthropic-sdk", os.environ["ANTHROPIC_BASE_URL"] + "/v1/messages", messages),
    # LangChain's ChatAnthropic reads ANTHROPIC_API_URL first.
    ("langchain-anthropic", os.environ["ANTHROPIC_API_URL"] + "/v1/messages", messages),
    # LangChain's ChatOpenAI and LiteLLM read OPENAI_API_BASE first.
    ("langchain-openai", os.environ["OPENAI_API_BASE"] + "/chat/completions", chat),
    # Google Gen AI SDKs and Gemini CLI: /v1beta/models/... appended.
    ("genai-sdk", os.environ["GOOGLE_GEMINI_BASE_URL"] + "/v1beta/models/gemini-2.5-flash:generateContent", gemini),
]
for name, url, body in forms:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            print(name, r.status)
    except urllib.error.HTTPError as e:
        print(name, e.code, e.read()[:200])
`

// TestSDKBaseURLForms runs a client that builds its provider URLs the way
// the AI SDK, LangChain, LiteLLM and the Gen AI SDK do, from the variables scrim run sets
// for every agent: every form must reach the fake model through scrim's LLM
// proxy at the provider's real path, identified by the session, with no
// seeded value in any request.
func TestSDKBaseURLForms(t *testing.T) {
	bin := harness.Require(t)
	py := harness.LookPath(t, "python3")
	s := newSession(t, bin, func(fp.Turn) fp.Reply { return fp.Reply{Text: "Done."} })
	script := filepath.Join(t.TempDir(), "client.py")
	if err := os.WriteFile(script, []byte(sdkClient), 0o600); err != nil {
		t.Fatal(err)
	}
	r := s.d.Scrim(t, s.work, nil, "run", "--agent", "generic", "--", py, "-I", script)
	if r.Code != 0 {
		t.Fatalf("client under scrim run: exit %d\n%s", r.Code, r.Output())
	}
	for _, form := range []string{"ai-sdk-anthropic", "anthropic-sdk", "langchain-anthropic", "langchain-openai", "genai-sdk"} {
		if !strings.Contains(r.Stdout, form+" 200\n") {
			t.Errorf("%s did not get a 200 through scrim:\n%s", form, r.Output())
		}
	}
	var paths []string
	for _, e := range s.checkLeaks(t) {
		paths = append(paths, e.Path)
	}
	want := []string{"/v1/messages", "/v1/messages", "/v1/messages", "/v1/chat/completions",
		"/v1beta/models/gemini-2.5-flash:generateContent"}
	if !slices.Equal(paths, want) {
		t.Errorf("the provider saw %q, want %q", paths, want)
	}
}
