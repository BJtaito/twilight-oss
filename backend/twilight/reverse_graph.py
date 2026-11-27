from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable


MAX_CALL_GRAPH_NODES = 10_000
MAX_CALL_GRAPH_EDGES = 50_000
MAX_CALL_PATH_DEPTH = 32


@dataclass(frozen=True, slots=True)
class CallGraphNode:
    address: int
    name: str
    role: str
    score: int

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class CallGraphEdge:
    source: int
    target: int
    call_site: int | None
    kind: str
    computed: bool

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _forward_sort_key(edge: CallGraphEdge) -> tuple[object, ...]:
    # Prefer an observed call site over a function-level Ghidra hint and keep a
    # deterministic representative when a pair has several static call sites.
    return (
        edge.source, edge.target, edge.call_site is None, edge.computed,
        edge.call_site if edge.call_site is not None else 0, edge.kind,
    )


@dataclass(frozen=True, slots=True)
class CallGraph:
    nodes: tuple[CallGraphNode, ...]
    edges: tuple[CallGraphEdge, ...]
    truncated: bool
    # Adjacency indexes derived once at construction so repeated path traces and
    # caller/callee lookups on the same (immutable) graph do not re-scan or
    # re-sort the whole edge set. Excluded from equality and repr.
    _forward: dict[int, dict[int, CallGraphEdge]] = field(
        default=None, compare=False, repr=False
    )
    _callers: dict[int, tuple[CallGraphEdge, ...]] = field(
        default=None, compare=False, repr=False
    )
    _callees: dict[int, tuple[CallGraphEdge, ...]] = field(
        default=None, compare=False, repr=False
    )

    def __post_init__(self) -> None:
        known = {node.address for node in self.nodes}
        callers: dict[int, list[CallGraphEdge]] = {}
        callees: dict[int, list[CallGraphEdge]] = {}
        # Caller/callee indexes preserve self.edges order to match the previous
        # linear-scan behaviour exactly.
        for edge in self.edges:
            callees.setdefault(edge.source, []).append(edge)
            callers.setdefault(edge.target, []).append(edge)
        # The forward index keeps one representative edge per (source, target),
        # choosing it with the same tie-break the BFS used to apply per call.
        forward: dict[int, dict[int, CallGraphEdge]] = {}
        for edge in sorted(self.edges, key=_forward_sort_key):
            if edge.source in known and edge.target in known:
                forward.setdefault(edge.source, {}).setdefault(edge.target, edge)
        object.__setattr__(
            self, "_callers",
            {key: tuple(value) for key, value in callers.items()},
        )
        object.__setattr__(
            self, "_callees",
            {key: tuple(value) for key, value in callees.items()},
        )
        object.__setattr__(self, "_forward", forward)

    def callers(self, address: int) -> tuple[CallGraphEdge, ...]:
        return self._callers.get(int(address), ())

    def callees(self, address: int) -> tuple[CallGraphEdge, ...]:
        return self._callees.get(int(address), ())

    def shortest_path(
        self,
        source: int,
        target: int,
        *,
        max_depth: int = MAX_CALL_PATH_DEPTH,
    ) -> tuple[int, ...]:
        return trace_call_path(self, source, target, max_depth=max_depth).path


@dataclass(frozen=True, slots=True)
class CallPathResult:
    source: int
    target: int
    status: str
    path: tuple[int, ...]
    hops: tuple[CallGraphEdge, ...]
    visited_count: int
    max_depth: int
    truncated: bool
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "target": self.target,
            "status": self.status,
            "path": list(self.path),
            "hops": [edge.to_dict() for edge in self.hops],
            "hop_count": len(self.hops),
            "visited_count": self.visited_count,
            "max_depth": self.max_depth,
            "truncated": self.truncated,
            "reasons": list(self.reasons),
            "boundary": {
                "static_only": True,
                "target_executed": False,
                "runtime_reachability_proven": False,
                "argument_or_return_flow_proven": False,
            },
        }


def trace_call_path(
    graph: CallGraph,
    source: int,
    target: int,
    *,
    max_depth: int = MAX_CALL_PATH_DEPTH,
    max_visited: int = MAX_CALL_GRAPH_NODES,
) -> CallPathResult:
    """Find one deterministic shortest static path, retaining one edge per hop.

    Depth counts call edges, not functions. A bounded or truncated negative
    result is incomplete; even an exhaustive negative covers only this graph.
    Function-local SSA IDs and parameter values never cross this boundary.
    """
    for name, value in (("source", source), ("target", target)):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 1 << 64:
            raise ValueError(f"{name} must be a 64-bit non-negative integer address")
    for name, value, maximum in (
        ("max_depth", max_depth, MAX_CALL_PATH_DEPTH),
        ("max_visited", max_visited, MAX_CALL_GRAPH_NODES),
    ):
        minimum = 0 if name == "max_depth" else 1
        if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
            raise ValueError(f"{name} must be between {minimum} and {maximum}")
    known = {node.address for node in graph.nodes}
    reasons: list[str] = []
    if graph.truncated:
        reasons.append("call graph evidence was truncated")

    def result(status, path=(), hops=(), visited=0, limited=False):
        return CallPathResult(
            source, target, status, tuple(path), tuple(hops), visited,
            max_depth, graph.truncated or limited, tuple(reasons),
        )

    if source not in known or target not in known:
        reasons.append("source or target function is absent from the loaded call graph")
        return result("unknown_function")
    if source == target:
        return result("found", (source,), visited=1)

    # Reuse the adjacency index built once with the graph; it already keeps a
    # deterministic representative edge per (source, target) pair.
    adjacency = graph._forward
    queue = deque([(source, 0)])
    parents: dict[int, CallGraphEdge | None] = {source: None}
    depth_limited = False
    visit_limited = False
    while queue:
        current, depth = queue.popleft()
        following_edges = adjacency.get(current, {})
        if depth >= max_depth:
            depth_limited = depth_limited or any(peer not in parents for peer in following_edges)
            continue
        for peer in sorted(following_edges):
            if peer in parents:
                continue
            if len(parents) >= max_visited:
                visit_limited = True
                continue
            edge = following_edges[peer]
            parents[peer] = edge
            if peer == target:
                hops = []
                cursor = target
                while cursor != source:
                    previous = parents[cursor]
                    hops.append(previous)
                    cursor = previous.source
                hops.reverse()
                return result("found", (source, *(item.target for item in hops)), hops, len(parents))
            queue.append((peer, depth + 1))
    if depth_limited:
        reasons.append("maximum call-edge depth reached")
    if visit_limited:
        reasons.append("maximum visited-function budget reached")
    return result("incomplete" if reasons else "not_found", visited=len(parents),
                  limited=depth_limited or visit_limited)


def build_call_graph(workspace: object) -> CallGraph:
    functions = tuple(getattr(workspace, "functions", ()) or ())[:MAX_CALL_GRAPH_NODES]
    starts = {int(getattr(function, "address", 0)) for function in functions}
    nodes = tuple(
        CallGraphNode(
            address=int(getattr(function, "address", 0)),
            name=str(
                getattr(function, "display_name", "")
                or getattr(function, "name", "")
            ),
            role=str(getattr(function, "role", "")),
            score=int(getattr(function, "review_score", 0)),
        )
        for function in functions
    )
    edges: list[CallGraphEdge] = []
    seen: set[tuple[int, int, int | None]] = set()
    truncated = (
        len(tuple(getattr(workspace, "functions", ()) or ())) > len(functions)
        or any(bool(getattr(function, "rich_truncated", False)) for function in functions)
    )

    def add(
        source: int,
        target: int,
        call_site: int | None,
        kind: str,
        computed: bool,
    ) -> None:
        nonlocal truncated
        if source not in starts or target not in starts:
            return
        key = (source, target, call_site)
        if key in seen:
            return
        if len(edges) >= MAX_CALL_GRAPH_EDGES:
            truncated = True
            return
        seen.add(key)
        edges.append(CallGraphEdge(source, target, call_site, kind, computed))

    for function in functions:
        source = int(getattr(function, "address", 0))
        for reference in getattr(function, "references", ()) or ():
            if not isinstance(reference, dict):
                continue
            kind = str(reference.get("kind") or reference.get("type") or "")
            is_call = (
                kind.casefold() == "function"
                or bool(reference.get("call"))
                or "call" in kind.casefold()
            )
            if not is_call:
                continue
            target = reference.get("target")
            if isinstance(target, int):
                add(
                    source,
                    target,
                    int(reference["source"])
                    if isinstance(reference.get("source"), int)
                    else None,
                    kind or "call",
                    bool(reference.get("computed")),
                )
        for called in getattr(function, "callee_functions", ()) or ():
            if isinstance(called, dict) and isinstance(called.get("address"), int):
                add(source, int(called["address"]), None, "ghidra-call", False)

    edges.sort(
        key=lambda edge: (
            edge.source,
            edge.target,
            edge.call_site if edge.call_site is not None else -1,
        )
    )
    return CallGraph(nodes, tuple(edges), truncated)


def call_rows(
    graph: CallGraph,
    address: int,
    functions: Iterable[object],
) -> tuple[dict[str, Any], ...]:
    names = {
        int(getattr(function, "address", 0)): str(
            getattr(function, "display_name", "")
            or getattr(function, "name", "")
        )
        for function in functions
    }
    rows: list[dict[str, Any]] = []
    for direction, values in (
        ("caller", graph.callers(address)),
        ("callee", graph.callees(address)),
    ):
        for edge in values:
            peer = edge.source if direction == "caller" else edge.target
            rows.append(
                {
                    "direction": direction,
                    "address": peer,
                    "name": names.get(peer, f"sub_{peer:x}"),
                    "call_site": edge.call_site,
                    "kind": edge.kind,
                    "computed": edge.computed,
                }
            )
    return tuple(rows)
