# Tasks

## 1. Listener and core

- [x] 1.1 `internal/gateway`: one redaction core over the data plane's redactor (every string, deduplicated, at most 4 calls at once, a failure fails the request); verify: `go test ./internal/gateway/`
- [x] 1.2 Adapters: LiteLLM Generic Guardrail API, Portkey webhook guardrail, agentgateway webhook (request and response); verify: `TestLiteLLMRedactsTextsToolCallsAndMessages`, `TestPortkeyRewritesTheWholeBody`, `TestAgentgatewayMasksMessagesAndChoices`
- [x] 1.3 Fail closed with each format's block answer; verify: `TestFailClosedEveryProtocol`, `TestGatewayBlocksWhenScrimCannotRedact`
- [x] 1.4 Limits: `gateway.max-body-size`, `gateway.timeout`, `ratelimit.gateway.*`; verify: `TestLimits`

## 2. Callers and wiring

- [x] 2.1 Caller tokens (`gateway.callers`), Kubernetes tokens, client certificates over `gateway.tls.*`; verify: `TestAuthRefusals`, `TestKubernetesCaller`, `TestEndToEndRealDataPlaneGatewayTLS`
- [x] 2.2 Daemon wiring: off by default, refuses to start without a way to identify callers or on a non-loopback address without TLS; verify: `TestGatewayOffNothingListens`, `TestGatewayRefusesToStartUnsafely`
- [x] 2.3 Audit without values; verify: `TestEndToEndRealDataPlaneGateway`

## 3. Gateways end to end (podman, CI job `gateways`)

- [x] 3.1 LiteLLM v1.113.4; verify: `TestGatewayLiteLLM` (placeholders in user text, tool call and tool result; wrong token and scrim down block)
- [x] 3.2 agentgateway v1.8.1; verify: `TestGatewayAgentgateway` (message text; wrong token and scrim down block)
- [x] 3.3 Portkey gateway 1.15.2; verify: `TestGatewayPortkey`

## 4. Docs

- [x] 4.1 docs/gateways.md section per gateway, fail-closed settings, coverage limits; `just config-docs`, `just cli-docs`
