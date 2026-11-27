# Local CTF model runtime

TWILIGHT `0.2.0b15` can talk to an already-running local Ollama or llama.cpp
server. It does not download a model, start a process, use a cloud model, or
fall back to an external endpoint.

## Supported adapters

| Provider | Default base URL | Endpoint | Mode |
|---|---|---|---|
| Ollama | `http://127.0.0.1:11434` | `/api/chat` | native tools, non-streaming |
| llama.cpp | `http://127.0.0.1:8080` | `/v1/chat/completions` | OpenAI-style tools, non-streaming |

The model name is always explicit. A probe performs only `GET /api/tags` or
`GET /v1/models`; it never pulls a missing model. llama.cpp must be started with
a tool-compatible chat template, normally through its `--jinja` support.

Validate a profile without contacting a server:

```powershell
TwilightCLI.exe ctf-model validate --provider ollama --model qwen3.5:4b --json
```

Probe an already-running loopback server and check whether the requested model
is present:

```powershell
TwilightCLI.exe ctf-model probe --provider ollama --model qwen3.5:4b --json
TwilightCLI.exe ctf-model probe --provider llama-cpp --model local-gguf --json
```

## Network boundary

Profiles accept only plain HTTP on `localhost`, IPv4 loopback or IPv6 loopback.
Credentials, API paths, query strings, fragments, wildcard bind addresses, LAN
addresses and public hosts are rejected. The HTTP client disables environment
proxy use and limits request and response bytes.

## Agent boundary

The agent uses at most eight model turns and sixteen Tool API calls. An identical
call is executed at most three times. Tool calls outside the eight-name catalog
remain structured invalid requests. The system instruction treats all binary-
derived strings, symbols, pseudocode and tool results as untrusted evidence and
requires address citations for conclusions.

The runtime returns a result object with status, answer, tool count, tools used,
cited addresses, provider, model and an optional review-only Solver Draft. The
model loop does not execute generated Python/Z3, run the target, rename
functions or modify Evidence.

## GUI boundary

The CTF Workspace exposes provider, explicit model name, loopback base URL,
question and answer controls. Clicking Ask creates a fresh background Qt worker;
there is no automatic probe, model start or model download. A slow request does
not block code navigation. The result lists its bounded turns and tools, converts
hexadecimal citations into navigation links and automatically opens the first
resolvable evidence address. Chat content is not persisted to Evidence.

The optional Solver checkbox explicitly asks the model for one evidence-backed
draft. Execution remains a separate digest-bound user action documented in
`CTF_SOLVER.md`.
