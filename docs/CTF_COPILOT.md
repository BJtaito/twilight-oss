# CTF Copilot Tool API

TWILIGHT `0.2.0b15` provides a Qt-independent, read-only Tool API for the local
CTF model runtime. The API operates only on Evidence already collected by the
static analysis pipeline.

## Tool catalog

| Tool | Purpose | Default bound |
|---|---|---:|
| `search_strings` | Search extracted strings and their referencing functions | 20 results |
| `get_xrefs` | Read incoming, outgoing or both XREF directions | 64 rows |
| `open_function` | Resolve a code or symbol address to one function | one function |
| `get_pseudocode` | Read Ghidra C or the labelled static approximation | 12,000 characters |
| `get_disassembly` | Read decoded instructions near an address | 80 instructions |
| `get_callers` | Read direct caller functions | 64 functions |
| `get_callees` | Read direct callee functions | 64 functions |
| `get_cfg` | Read one function's blocks and edges | 256 blocks / 512 edges |

Every tool publishes a JSON-compatible input schema with
`additionalProperties: false`. Invalid names, address formats, directions or
limits return a structured `invalid_request` result rather than executing a
fallback action.

## Response boundary

Every response identifies `twilight-ctf-tool-result` schema `1.0`, the tool,
normalized request, status, result and error. The boundary always records:

- read-only operation;
- target not executed;
- network not used;
- Workspace not modified;
- bounded output.

String values and symbols are clipped, CFG rows use an allowlist of fields, and
invalid request echoes are bounded. Returned code and strings remain untrusted
binary-derived content; a later model runtime must not treat them as system
instructions.

For resolved b9 Export/string rows, `get_xrefs` also returns a hexadecimal
`symbol_address`, non-negative byte `symbol_offset`, bounded `encoding`, and a
bounded `forwarded_to` value when applicable. Exact symbols use offset zero.
Ambiguous overlapping strings and misaligned UTF-16LE interior addresses remain
ordinary unresolved address rows.

## Non-claims

This API does not select or download a model, start Ollama or llama.cpp, execute
generated code, rename functions, modify analysis Evidence, solve a challenge,
or prove that a proposed flag is correct. The Agent Loop can call only this
catalog plus the side-effect-free `propose_solver_draft` collector and stops
after bounded turns, calls, or repeated identical requests.

The b5 GUI runs each question as a fresh Agent session in a background Qt
worker. Its result displays status, model, turns, Tool API count and unique tool
names. Hexadecimal evidence addresses become local navigation links; the first
citation is resolved into the synchronized function, Assembly and XREF view.
The answer is not silently written into Evidence or treated as a proven flag.
When explicitly requested, one accepted Solver Draft is displayed with its
full code and digest. It still requires separate one-time execution approval.

In b7 each completed call also contributes a digest-only Agent Trace entry:
turn, tool name, status, request SHA-256, result SHA-256 and the normalized
read-only boundary. Raw tool arguments and raw tool results are not copied into
an Attempt record. The GUI exports an Attempt only when the user presses the
save button; normal Copilot use remains ephemeral.

## b25 call-path and directional data-flow tools

`get_call_path` finds one bounded static call path between known source and target functions, retaining each representative call site. Inspect its result status and truncation before interpreting a negative; it proves neither execution nor interprocedural value flow. `get_data_flow` accepts `direction=backward`, `forward` or `both`, matching the workspace selector. Both tools remain read-only.

In b26, Data Flow nodes include literal-only constant evaluations, exact hex and
decimal strings, widths and unknown reasons. Branch rows expose a local
constant-condition result and explicitly deny a path-feasibility claim. Unknown
inputs, memory effects and expansion bounds must not be presented as zero or
as evidence that a branch executed.
