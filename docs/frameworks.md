# Frameworks and SDKs

An application built on an LLM framework reaches scrim the way an agent does: through scrim's base
URLs, which `scrim run` sets for every command, or through the forward proxy. This page says which
variable each framework reads, in which form, and how to send the session header so scrim knows
which session a request belongs to.

## Without code changes

```sh
scrim run --agent generic -- python app.py
scrim run --agent generic -- node app.mjs
```

`scrim run` sets the base URL variables below for every command
([run.md](run.md#environment-contract)), replacing inherited ones with a warning. Clients that read
them send their model requests to scrim's LLM proxy; anything else goes through the forward proxy,
where scrim's LLM proxy takes requests for the provider hosts (`api.anthropic.com`,
`api.openai.com`, `generativelanguage.googleapis.com`).

| Variable | Value | Read by |
| --- | --- | --- |
| `ANTHROPIC_BASE_URL` | `http://127.0.0.1:<port>/anthropic` | Anthropic SDKs, LangChain, PydanticAI, CrewAI, LiteLLM, and the Vercel AI SDK and Mastra (see below) |
| `ANTHROPIC_API_URL` | the same | LangChain's `ChatAnthropic`, before `ANTHROPIC_BASE_URL` |
| `ANTHROPIC_API_BASE` | the same | LiteLLM, before `ANTHROPIC_BASE_URL` |
| `OPENAI_BASE_URL` | `http://127.0.0.1:<port>/openai/v1` | OpenAI SDKs, the Vercel AI SDK, the OpenAI Agents SDK, PydanticAI, CrewAI, LiteLLM, Mastra |
| `OPENAI_API_BASE` | the same | LangChain's `ChatOpenAI`, before `OPENAI_BASE_URL`; CrewAI and LiteLLM after it |
| `GOOGLE_GEMINI_BASE_URL` | `http://127.0.0.1:<port>/gemini` | the Google Gen AI SDKs, and LangChain, PydanticAI and CrewAI through them |

The Anthropic SDKs append `/v1/messages` to their base URL; the Vercel AI SDK, and Mastra through
it, read `ANTHROPIC_BASE_URL` as ending in the version and append `/messages`. scrim serves both:
`/anthropic/messages` reaches the provider as `/v1/messages`
([interception.md](interception.md#one-engine-several-listeners)). OpenAI clients put `/v1` in the base URL, and
scrim forwards their paths as they come.

An inherited `GEMINI_API_BASE` (LiteLLM) is removed: see [LiteLLM and Aider](#litellm-and-aider).

## The session header

Requests to the base URLs that carry `x-scrim-session: <token>` are identified as the session's,
so policy rules on the agent and the session's own project values apply; scrim strips the header
before the provider. Without it a request is redacted as an unknown caller
([identity.md](identity.md)). The token is in `SCRIM_SESSION_TOKEN` inside a `scrim run` session.
Every framework below takes default headers; the snippets add the header when the variable is set,
so the same code runs outside `scrim run`, where scrim's default listener is
`http://127.0.0.1:9790` (`proxy.listen`).

## Traces and telemetry

Tracing and observability exporters post prompts and tool output to their own endpoints, not to the
model's base URL: the OpenAI Agents SDK's traces, Logfire, LangSmith. Under `scrim run` they go
through the forward proxy, which redacts requests only for the hosts scrim routes, and the OpenAI
Agents SDK's trace endpoint is on `api.openai.com`, where its body is redacted as a whole. With a
base URL set in code and no `scrim run`, they bypass scrim: turn them off, or point them at a
collector you run yourself.

## LangChain

`ChatOpenAI` reads `OPENAI_API_BASE`, then `OPENAI_BASE_URL`; `ChatAnthropic` reads
`ANTHROPIC_API_URL`, then `ANTHROPIC_BASE_URL`; `ChatGoogleGenerativeAI` leaves the base URL to the
Gen AI SDK, which reads `GOOGLE_GEMINI_BASE_URL`. `scrim run` sets all of them. In code
(langchain-openai 1.8, langchain-anthropic 1.9, langchain-google-genai 4.6):

```python
import os
from langchain_anthropic import ChatAnthropic
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_openai import ChatOpenAI

token = os.environ.get("SCRIM_SESSION_TOKEN")
headers = {"x-scrim-session": token} if token else {}

gpt = ChatOpenAI(model="gpt-5-nano", base_url="http://127.0.0.1:9790/openai/v1", default_headers=headers)
claude = ChatAnthropic(model="claude-sonnet-4-5", base_url="http://127.0.0.1:9790/anthropic",
                       default_headers=headers)
gemini = ChatGoogleGenerativeAI(model="gemini-2.5-flash", base_url="http://127.0.0.1:9790/gemini",
                                additional_headers=headers)
```

In JavaScript, `@langchain/openai` takes `configuration: {baseURL, defaultHeaders}` and
`@langchain/anthropic` takes `anthropicApiUrl` and `clientOptions: {defaultHeaders}`; they read the
same variables in the same order. LangChain falls back to `LANGSMITH_GATEWAY` only after the
provider variables, but its `langsmith_gateway()` context manager overrides even an explicit
`base_url`: do not use it with scrim.

## Vercel AI SDK

`@ai-sdk/openai` reads `OPENAI_BASE_URL` and `@ai-sdk/anthropic` reads `ANTHROPIC_BASE_URL`, so both
work under `scrim run` unchanged. `@ai-sdk/google` reads no base URL variable; give it scrim's
route with the API version. In code (`ai` 7.1):

```ts
import { createAnthropic } from "@ai-sdk/anthropic";
import { createGoogle } from "@ai-sdk/google";
import { createOpenAI } from "@ai-sdk/openai";

const token = process.env.SCRIM_SESSION_TOKEN;
const headers = token ? { "x-scrim-session": token } : undefined;

const anthropic = createAnthropic({ baseURL: "http://127.0.0.1:9790/anthropic/v1", headers });
const openai = createOpenAI({ baseURL: "http://127.0.0.1:9790/openai/v1", headers });
const google = createGoogle({ baseURL: "http://127.0.0.1:9790/gemini/v1beta", headers });
```

The AI SDK's Anthropic base URL ends in the API version (`/anthropic/v1`); without it the provider
appends `/messages` to `/anthropic`, which scrim also accepts.

## OpenAI Agents SDK

The default provider reads `OPENAI_BASE_URL`. Its tracing exporter posts every span (prompts, tool
inputs and outputs) to `https://api.openai.com/v1/traces/ingest`, whatever the model's base URL, so
turn tracing off, or keep the app under `scrim run`, where that request goes through the forward
proxy. In code (openai-agents 0.27):

```python
import os
from agents import set_default_openai_client, set_tracing_disabled
from openai import AsyncOpenAI

token = os.environ.get("SCRIM_SESSION_TOKEN")
set_tracing_disabled(True)  # or OPENAI_AGENTS_DISABLE_TRACING=1
set_default_openai_client(
    AsyncOpenAI(base_url="http://127.0.0.1:9790/openai/v1",
                default_headers={"x-scrim-session": token} if token else None),
    use_for_tracing=False,
)
```

In JavaScript, `setTracingDisabled(true)` and `setDefaultOpenAIClient(new OpenAI({baseURL,
defaultHeaders}))` from `@openai/agents` do the same; `OPENAI_AGENTS_DISABLE_TRACING=1` works in both.

## PydanticAI

Model strings (`openai:...`, `anthropic:...`, `google:...`) build providers that read
`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL` and `GOOGLE_GEMINI_BASE_URL`. The providers take no headers
argument: pass a client of your own, or `extra_headers` in the model settings. In code (v2.81):

```python
import os
from anthropic import AsyncAnthropic
from openai import AsyncOpenAI
from pydantic_ai import Agent
from pydantic_ai.models.anthropic import AnthropicModel
from pydantic_ai.models.openai import OpenAIResponsesModel
from pydantic_ai.providers.anthropic import AnthropicProvider
from pydantic_ai.providers.openai import OpenAIProvider

token = os.environ.get("SCRIM_SESSION_TOKEN")
headers = {"x-scrim-session": token} if token else None

gpt = OpenAIResponsesModel("gpt-5-nano", provider=OpenAIProvider(
    openai_client=AsyncOpenAI(base_url="http://127.0.0.1:9790/openai/v1", default_headers=headers)))
claude = AnthropicModel("claude-sonnet-4-5", provider=AnthropicProvider(
    anthropic_client=AsyncAnthropic(base_url="http://127.0.0.1:9790/anthropic", default_headers=headers)))
agent = Agent(claude)
```

For Gemini, `GoogleProvider(base_url="http://127.0.0.1:9790/gemini")` with
`model_settings={"extra_headers": headers}`. Logfire instrumentation sends prompts to Logfire, not
through the model's base URL ([Traces and telemetry](#traces-and-telemetry)).

## CrewAI

CrewAI's native providers read `OPENAI_BASE_URL`, then `OPENAI_API_BASE`, and `ANTHROPIC_BASE_URL`
through the Anthropic SDK. In code (1.15), the OpenAI provider takes `base_url` and
`default_headers`; the Anthropic provider takes `base_url`, with headers in `client_params`, and
drops a `default_headers` argument without a word:

```python
import os
from crewai import LLM

token = os.environ.get("SCRIM_SESSION_TOKEN")
headers = {"x-scrim-session": token} if token else {}

gpt = LLM(model="openai/gpt-5-nano", base_url="http://127.0.0.1:9790/openai/v1", default_headers=headers)
claude = LLM(model="anthropic/claude-sonnet-4-5", base_url="http://127.0.0.1:9790/anthropic",
             client_params={"default_headers": headers})
```

CrewAI's Gemini provider ignores `base_url`: it reads `GOOGLE_GEMINI_BASE_URL`, or
`client_params={"http_options": HttpOptions(base_url="http://127.0.0.1:9790/gemini", headers=headers)}`.

## Mastra

A model configured with `url` speaks the OpenAI API (Chat Completions, or the Responses API with
`api: "responses"`) and uses only the `apiKey` given with it. Without `url`, Mastra reads
`OPENAI_BASE_URL` and `ANTHROPIC_BASE_URL` (through the AI SDK, so in either form), and
`GOOGLE_BASE_URL` for Gemini, which `scrim run` does not set. In code (`@mastra/core` 1.89):

```ts
import { createAnthropic } from "@ai-sdk/anthropic";
import { Agent } from "@mastra/core/agent";

const token = process.env.SCRIM_SESSION_TOKEN;
const headers = token ? { "x-scrim-session": token } : undefined;

const gpt = new Agent({
  name: "gpt", instructions: "...",
  model: {
    id: "openai/gpt-5-nano", url: "http://127.0.0.1:9790/openai/v1",
    apiKey: process.env.OPENAI_API_KEY, headers,
  },
});
const claude = new Agent({
  name: "claude", instructions: "...",
  model: createAnthropic({ baseURL: "http://127.0.0.1:9790/anthropic/v1", headers })("claude-sonnet-4-5"),
});
```

For Gemini, set `GOOGLE_BASE_URL=http://127.0.0.1:9790/gemini/v1beta` or pass a `createGoogle`
model as above.

## LiteLLM and Aider

LiteLLM reads `ANTHROPIC_API_BASE`, then `ANTHROPIC_BASE_URL`, appending `/v1/messages`, and
`OPENAI_BASE_URL`, then `OPENAI_API_BASE`; `scrim run` sets all four. For Gemini it reads only
`GEMINI_API_BASE`, and builds the URL from it differently by version (`{base}/models/{model}:{method}`
from 1.82, `{base}:{method}` in 1.75, which Aider 0.86 pins), so no single value works. `scrim run`
removes an inherited `GEMINI_API_BASE`: LiteLLM then calls `generativelanguage.googleapis.com`,
which the forward proxy hands to scrim's LLM proxy. With LiteLLM 1.82 or later you can set
`GEMINI_API_BASE=http://127.0.0.1:9790/gemini/v1beta` in code.

Aider has a preset ([run.md](run.md#aider-aider)).
