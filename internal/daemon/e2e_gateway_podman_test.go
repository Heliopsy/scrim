// SPDX-License-Identifier: AGPL-3.0-only

package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heliopsy/scrim/internal/testing/fakeprovider"
	"github.com/heliopsy/scrim/internal/testing/podtest"
	"github.com/heliopsy/scrim/internal/testing/testpodman"
)

// Gateway images the guardrail end-to-end tests run.
const (
	// renovate: datasource=docker depName=ghcr.io/berriai/litellm
	litellmTag = "v1.113.4"
	// renovate: datasource=docker depName=ghcr.io/agentgateway/agentgateway
	agentgatewayTag = "v1.8.1"
	// renovate: datasource=docker depName=docker.io/portkeyai/gateway
	portkeyTag = "1.15.2"
)

// gatewayContainer runs a gateway image on the host network, so it reaches
// scrim's loopback gateway listener and the fake provider, and waits until
// ready answers. Without podman the test is skipped, unless
// SCRIM_TEST_PODMAN=1 (CI) makes that a failure.
func gatewayContainer(t *testing.T, kind, image string, ready func() bool, args ...string) string {
	t.Helper()
	if os.Getenv("SCRIM_TEST_PODMAN") == "0" {
		t.Skip("SCRIM_TEST_PODMAN=0")
	}
	skip := func(format string, a ...any) {
		t.Helper()
		if os.Getenv("SCRIM_TEST_PODMAN") == "1" {
			t.Fatalf(format, a...)
		}
		t.Skipf(format, a...)
	}
	if _, err := exec.LookPath("podman"); err != nil {
		skip("podman not found")
	}
	name := podtest.Prefix() + "-" + kind + "-" + podtest.RandHex(4)
	run := append([]string{"run", "-d", "--name", name, "--network", "host", "--memory", "1g"}, args[:len(args)-1]...)
	run = append(run, image)
	run = append(run, strings.Fields(args[len(args)-1])...)
	out, err := testpodman.Command(run...).CombinedOutput()
	if err != nil {
		skip("podman run %s: %v: %s", image, err, strings.TrimSpace(string(out)))
	}
	t.Cleanup(func() { _ = testpodman.Command("rm", "-f", "-v", "-t", "2", name).Run() })
	deadline := time.Now().Add(3 * time.Minute)
	for !ready() {
		state, _ := testpodman.Command("inspect", "-f", "{{.State.Running}}", name).Output()
		if time.Now().After(deadline) || strings.TrimSpace(string(state)) != "true" {
			logs, _ := testpodman.Command("logs", "--tail", "40", name).CombinedOutput()
			t.Fatalf("%s never became ready:\n%s", name, logs)
		}
		time.Sleep(500 * time.Millisecond)
	}
	return name
}

func containerLogs(name string) string {
	out, _ := testpodman.Command("logs", "--tail", "60", name).CombinedOutput()
	return string(out)
}

func httpOK(url string) func() bool {
	return func() bool {
		resp, err := http.Get(url) //nolint:gosec,noctx // a loopback test server
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode < 500
	}
}

// chatRequest posts an OpenAI chat completion through a gateway.
func chatRequest(t *testing.T, ctx context.Context, url string, hdr map[string]string, body map[string]any) (int, string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// conversation is a chat whose user message, earlier tool call and tool
// result all carry the value.
func conversation(model, value string) map[string]any {
	return map[string]any{
		"model": model,
		"messages": []any{
			map[string]any{"role": "system", "content": "You are a deploy bot."},
			map[string]any{"role": "user", "content": "deploy with the key " + value},
			map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{
				"id": "call_1", "type": "function",
				"function": map[string]any{"name": "bash", "arguments": `{"command":"export API_KEY=` + value + `"}`},
			}}},
			map[string]any{"role": "tool", "tool_call_id": "call_1", "content": "API_KEY=" + value},
		},
	}
}

// textConversation is a chat whose messages carry the value in their text
// only. agentgateway's webhook is given message text, never tool call
// arguments (docs/gateways.md), so a value in a tool call is not covered
// there.
func textConversation(model, value string) map[string]any {
	return map[string]any{
		"model": model,
		"messages": []any{
			map[string]any{"role": "system", "content": "You are a deploy bot."},
			map[string]any{"role": "user", "content": "deploy with the key " + value},
			map[string]any{"role": "assistant", "content": "I will use " + value + " for the deploy."},
			map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "the key again: " + value}}},
		},
	}
}

// checkProvider fails when the provider received the value in any
// request, and returns the chat completions it received after the first
// from (gateways also probe /v1/models).
func checkProvider(t *testing.T, fake *fakeprovider.Server, from int, value string) []fakeprovider.Exchange {
	t.Helper()
	var chats []fakeprovider.Exchange
	for _, e := range fake.Exchanges() {
		if strings.Contains(string(e.Body), value) || strings.Contains(string(e.Body), value[len(value)-12:]) {
			t.Fatalf("the provider received the value:\n%s", e.Body)
		}
		if e.Method == http.MethodPost && strings.HasSuffix(e.Path, "/chat/completions") {
			chats = append(chats, e)
		}
	}
	return chats[min(from, len(chats)):]
}

// TestGatewayLiteLLM runs the real LiteLLM proxy with scrim as its Generic
// Guardrail API (pre_call and post_call) in front of the fake provider.
// The provider receives placeholders only, in the user text, the earlier
// tool call's arguments and the tool result; a wrong token blocks the
// request; with scrim down the request is blocked, not forwarded.
func TestGatewayLiteLLM(t *testing.T) {
	bin := realDataPlane(t)
	fake := fakeprovider.New(fakeprovider.Options{})
	up := httptest.NewServer(fake)
	defer up.Close()
	value := seed(t, "sk-gw-")
	h, tok := gatewayHarness(t, value, true, "127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	d := h.startReal(t, ctx, bin, up.URL)

	port := strings.TrimPrefix(freePort(t), "127.0.0.1:")
	cfg := filepath.Join(h.dir, "litellm.yaml")
	if err := os.WriteFile(cfg, []byte(`model_list:
  - model_name: fake-gpt
    litellm_params:
      model: openai/fake-gpt
      api_base: `+up.URL+`/v1
      api_key: os.environ/FAKE_PROVIDER_KEY
guardrails:
  - guardrail_name: scrim
    litellm_params:
      guardrail: generic_guardrail_api
      mode: [pre_call, post_call]
      api_base: http://`+d.Addrs().Gateway+`
      api_key: os.environ/SCRIM_GATEWAY_TOKEN
      default_on: true
      unreachable_fallback: fail_closed
  - guardrail_name: scrim-wrong-token
    litellm_params:
      guardrail: generic_guardrail_api
      mode: pre_call
      api_base: http://`+d.Addrs().Gateway+`
      api_key: os.environ/WRONG_TOKEN
      default_on: false
`), 0o644); err != nil { //nolint:gosec // read by the container's user
		t.Fatal(err)
	}
	base := "http://127.0.0.1:" + port
	master := seed(t, "sk-litellm-")
	auth := map[string]string{"Authorization": "Bearer " + master}
	name := gatewayContainer(t, "litellm", "ghcr.io/berriai/litellm:"+litellmTag, httpOK(base+"/health/liveliness"),
		"-v", cfg+":/scrim/litellm.yaml:ro,Z",
		"-e", "SCRIM_GATEWAY_TOKEN="+tok, "-e", "WRONG_TOKEN="+seed(t, "gwtok-"), "-e", "FAKE_PROVIDER_KEY=fake-key", "-e", "LITELLM_MASTER_KEY="+master,
		"--config /scrim/litellm.yaml --host 127.0.0.1 --port "+port)

	code, reply := chatRequest(t, ctx, base+"/v1/chat/completions", auth, conversation("fake-gpt", value))
	if code != http.StatusOK {
		t.Fatalf("through LiteLLM: %d %s\n%s", code, reply, containerLogs(name))
	}
	ex := checkProvider(t, fake, 0, value)
	if len(ex) != 1 {
		t.Fatalf("provider saw %d requests", len(ex))
	}
	if n := strings.Count(string(ex[0].Body), "⟦scrim:acme:"); n < 3 {
		t.Fatalf("%d placeholders in what the provider saw (want the user text, the tool call and the tool result):\n%s", n, ex[0].Body)
	}
	if strings.Contains(reply, value) {
		t.Fatal("the reply holds the value")
	}

	// A guardrail with a token scrim does not know blocks the request.
	body := conversation("fake-gpt", value)
	body["guardrails"] = []string{"scrim-wrong-token"}
	if code, reply = chatRequest(t, ctx, base+"/v1/chat/completions", auth, body); code == http.StatusOK {
		t.Fatalf("a request through a guardrail with a wrong token passed: %s", reply)
	}
	if at := auditText(t, ctx, d); !strings.Contains(reply, "401") || !strings.Contains(at, `"Reason":"unknown token"`) {
		t.Fatalf("not refused by scrim: %d %s", code, reply)
	}
	if n := len(checkProvider(t, fake, 1, value)); n != 0 {
		t.Fatalf("the provider saw %d requests through the wrong-token guardrail", n)
	}

	// scrim down: the guardrail is unreachable and the request is blocked.
	if err := d.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if code, reply = chatRequest(t, ctx, base+"/v1/chat/completions", auth, conversation("fake-gpt", value)); code == http.StatusOK {
		t.Fatalf("a request passed with scrim down: %s", reply)
	}
	if !strings.Contains(reply, "Generic Guardrail API failed") {
		t.Fatalf("not blocked by the guardrail: %d %s", code, reply)
	}
	if n := len(checkProvider(t, fake, 1, value)); n != 0 {
		t.Fatalf("the provider saw %d requests with scrim down", n)
	}
	if strings.Contains(h.logs.String(), value) || strings.Contains(h.logs.String(), tok) {
		t.Fatal("the value or the token reached scrim's log")
	}
}

// TestGatewayAgentgateway runs agentgateway with scrim as its request and
// response guardrail webhook in front of the fake provider: the provider
// receives placeholders only, a wrong token blocks the request, and with
// scrim down the request is blocked (failureMode failClosed, the default).
func TestGatewayAgentgateway(t *testing.T) {
	bin := realDataPlane(t)
	fake := fakeprovider.New(fakeprovider.Options{})
	up := httptest.NewServer(fake)
	defer up.Close()
	value := seed(t, "sk-gw-")
	h, tok := gatewayHarness(t, value, true, "127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	d := h.startReal(t, ctx, bin, up.URL)

	port := strings.TrimPrefix(freePort(t), "127.0.0.1:")
	cfg := filepath.Join(h.dir, "agentgateway.yaml")
	if err := os.WriteFile(cfg, []byte(agentgatewayConfig(port, up.URL, d.Addrs().Gateway)), 0o644); err != nil { //nolint:gosec // read by the container's user
		t.Fatal(err)
	}
	base := "http://127.0.0.1:" + port
	name := gatewayContainer(t, "agentgateway", "ghcr.io/agentgateway/agentgateway:"+agentgatewayTag, httpOK(base+"/"),
		"-v", cfg+":/scrim/agentgateway.yaml:ro,Z",
		"-e", "SCRIM_GATEWAY_TOKEN="+tok, "-e", "WRONG_TOKEN="+seed(t, "gwtok-"), "-e", "FAKE_PROVIDER_KEY=fake-key",
		"-f /scrim/agentgateway.yaml")

	url := base + "/v1/chat/completions"
	code, reply := chatRequest(t, ctx, url, nil, textConversation("fake-gpt", value))
	if code != http.StatusOK {
		t.Fatalf("through agentgateway: %d %s\n%s", code, reply, containerLogs(name))
	}
	ex := checkProvider(t, fake, 0, value)
	if len(ex) != 1 {
		t.Fatalf("provider saw %d requests", len(ex))
	}
	if n := strings.Count(string(ex[0].Body), "⟦scrim:acme:"); n != 3 {
		t.Fatalf("%d placeholders in what the provider saw:\n%s", n, ex[0].Body)
	}

	if code, reply = chatRequest(t, ctx, url, nil, textConversation("fake-wrong-token", value)); code == http.StatusOK {
		t.Fatalf("a request through a webhook with a wrong token passed: %s", reply)
	}
	if at := auditText(t, ctx, d); !strings.Contains(at, `"Reason":"unknown token"`) {
		t.Fatalf("scrim did not refuse the wrong token: %d %s\n%s", code, reply, containerLogs(name))
	}
	if n := len(checkProvider(t, fake, 1, value)); n != 0 {
		t.Fatalf("the provider saw %d requests through the wrong-token webhook", n)
	}

	if err := d.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if code, reply = chatRequest(t, ctx, url, nil, textConversation("fake-gpt", value)); code == http.StatusOK {
		t.Fatalf("a request passed with scrim down: %s", reply)
	}
	if !strings.Contains(reply, "failed to process LLM request") {
		t.Fatalf("not blocked by the guardrail: %d %s", code, reply)
	}
	if n := len(checkProvider(t, fake, 1, value)); n != 0 {
		t.Fatalf("the provider saw %d requests with scrim down", n)
	}
}

// agentgatewayConfig is a standalone agentgateway on port with two models
// on the fake provider: fake-gpt guarded by scrim's webhook with the
// gateway's token, fake-wrong-token with a token scrim does not know.
func agentgatewayConfig(port, upstream, gw string) string {
	model := func(name, tokenEnv string) string {
		guard := `      - webhook:
          target:
            host: ` + gw + `
            policies:
              backendAuth:
                key: "$` + tokenEnv + `"
`
		return `  - name: ` + name + `
    provider:
      custom:
        formats:
        - type: completions
    params:
      apiKey: "$FAKE_PROVIDER_KEY"
      model: fake-gpt
      baseUrl: "` + upstream + `/v1"
    guardrails:
      request:
` + guard + `      response:
` + guard
	}
	return `gateways:
  default:
    port: ` + port + `
llm:
  models:
` + model("fake-gpt", "SCRIM_GATEWAY_TOKEN") + model("fake-wrong-token", "WRONG_TOKEN")
}

// TestGatewayPortkey runs the open source Portkey gateway with scrim as a
// webhook input guardrail (deny on failure, failOnError) in front of the
// fake provider: the provider receives placeholders only, in the user text,
// the earlier tool call and the tool result; a wrong token blocks the
// request; with scrim down the request is blocked.
func TestGatewayPortkey(t *testing.T) {
	bin := realDataPlane(t)
	fake := fakeprovider.New(fakeprovider.Options{})
	up := httptest.NewServer(fake)
	defer up.Close()
	value := seed(t, "sk-gw-")
	h, tok := gatewayHarness(t, value, true, "127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	d := h.startReal(t, ctx, bin, up.URL)

	port := strings.TrimPrefix(freePort(t), "127.0.0.1:")
	base := "http://127.0.0.1:" + port
	name := gatewayContainer(t, "portkey", "docker.io/portkeyai/gateway:"+portkeyTag, httpOK(base+"/"),
		"--entrypoint", "node", "build/start-server.js --headless --port="+port)

	// The guardrail is part of the request's config, as Portkey's inline
	// configs are; the token travels in the webhook's headers.
	config := func(token string) map[string]string {
		raw, _ := json.Marshal(map[string]any{
			"provider": "openai", "api_key": "fake-key", "custom_host": up.URL + "/v1",
			"input_guardrails": []any{map[string]any{
				"deny": true,
				"default.webhook": map[string]any{
					"webhookURL":  "http://" + d.Addrs().Gateway + "/portkey",
					"headers":     map[string]string{"Authorization": "Bearer " + token},
					"failOnError": true,
					"timeout":     5000,
				},
			}},
		})
		return map[string]string{"x-portkey-config": string(raw)}
	}
	url := base + "/v1/chat/completions"
	code, reply := chatRequest(t, ctx, url, config(tok), conversation("fake-gpt", value))
	if code != http.StatusOK {
		t.Fatalf("through Portkey: %d %s\n%s", code, reply, containerLogs(name))
	}
	ex := checkProvider(t, fake, 0, value)
	if len(ex) != 1 {
		t.Fatalf("provider saw %d requests", len(ex))
	}
	if n := strings.Count(string(ex[0].Body), "⟦scrim:acme:"); n < 3 {
		t.Fatalf("%d placeholders in what the provider saw:\n%s", n, ex[0].Body)
	}

	if code, reply = chatRequest(t, ctx, url, config(seed(t, "gwtok-")), conversation("fake-gpt", value)); code == http.StatusOK {
		t.Fatalf("a request through a webhook with a wrong token passed: %s", reply)
	}
	if !strings.Contains(reply, "hooks_failed") {
		t.Fatalf("not blocked by the guardrail: %d %s", code, reply)
	}
	if at := auditText(t, ctx, d); !strings.Contains(at, `"Reason":"unknown token"`) {
		t.Fatalf("scrim did not refuse the wrong token: %d %s", code, reply)
	}
	if n := len(checkProvider(t, fake, 1, value)); n != 0 {
		t.Fatalf("the provider saw %d requests through the wrong-token webhook", n)
	}

	if err := d.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if code, reply = chatRequest(t, ctx, url, config(tok), conversation("fake-gpt", value)); code == http.StatusOK {
		t.Fatalf("a request passed with scrim down: %s", reply)
	}
	if !strings.Contains(reply, "hooks_failed") {
		t.Fatalf("not blocked by the guardrail: %d %s", code, reply)
	}
	if n := len(checkProvider(t, fake, 1, value)); n != 0 {
		t.Fatalf("the provider saw %d requests with scrim down", n)
	}
}
