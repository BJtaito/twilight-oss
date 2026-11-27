# Static call-path navigation

TWILIGHT b25 adds a shortest static call path between two known functions.
In CTF Workspace, select the source function, open **Call Graph**, enter the
target's hexadecimal code address and choose **호출 경로 찾기**. An address inside
an unambiguous function resolves to that function; gaps between explicit function
ranges do not. The maximum call-edge depth defaults to 16 in the GUI and can be
set from 0 to 32.

The result shows one row per call edge. Double-click the caller, representative
call site or destination to navigate to that address in the existing workspace.
Changing the source function or opening another analysis clears the previous
path. This avoids displaying a path belonging to a different source or sample.

## Evidence and limits

- Breadth-first traversal finds one deterministic shortest path in the retained
  graph. It handles recursion and cycles without repeating functions.
- Each hop keeps its existing kind, computed flag and available call site.
  Observed call sites are preferred over function-level Ghidra hints. If a pair
  has multiple sites, one representative is shown; the direct-call table retains
  the other edges. A Ghidra hint never acquires an invented call-site address.
- Depth counts edges: depth 0 permits only a known function's zero-hop self path.
  Unknown self addresses do not become fabricated functions.
- The graph has at most 10,000 functions and 50,000 edges. A search visits at most
  10,000 functions. Export truncation, graph truncation and exhausted traversal
  budgets remain visible.

| Status | Meaning |
|---|---|
| found | One observed static path was found; truncation may still be flagged |
| not_found | No path exists in the retained graph within an exhaustive search |
| incomplete | A negative search reached a bound or uses truncated evidence |
| unknown_function | An endpoint is absent from the retained graph |

A negative result is about this loaded graph, not the entire original program.
Indirect calls, missing symbols, decompiler uncertainty, inlining and omitted
functions can hide real relationships. A positive result does not prove runtime
reachability or transfer argument/return values across functions. Function-local
SSA identities are never treated as interprocedural values.

## Read-only Copilot tools

`get_call_path(source, target, max_depth=32)` resolves code addresses and returns
the same bounded status, path and call-site metadata. The tool never launches
a target, solver or network request. Unknown endpoints return a tool-level
`not_found`; a bounded search with known endpoints returns `ok` with
`result.status=incomplete`.

`get_data_flow(address, max_nodes=256, direction="both")` now exposes the same
`backward`, `forward` and `both` choices as the GUI. These are still function-local
P-code slices, with the existing labelled assembly fallback.
