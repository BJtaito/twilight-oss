from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from typing import Any, Iterable


@dataclass(frozen=True, slots=True)
class FunctionCandidate:
    address: int
    end: int | None
    name: str
    sources: tuple[str, ...]
    confidence: str


@dataclass(frozen=True, slots=True)
class BasicBlock:
    id: str
    start: int
    end: int
    instruction_count: int
    terminator: str
    function_address: int | None = None


@dataclass(frozen=True, slots=True)
class ControlFlowEdge:
    source: str
    target: str
    kind: str
    source_function: int | None = None
    target_function: int | None = None
    scope: str = "unscoped"


@dataclass(frozen=True, slots=True)
class CallXref:
    source: int
    target: int | None
    target_kind: str
    resolved: bool
    source_function: int | None = None
    target_function: int | None = None


@dataclass(frozen=True, slots=True)
class FunctionGraph:
    address: int
    end: int
    name: str
    confidence: str
    sources: tuple[str, ...]
    boundary: str
    block_count: int
    instruction_count: int
    internal_edge_count: int
    outbound_edge_count: int
    inbound_edge_count: int
    entry_block: str
    decoded: bool


@dataclass(frozen=True, slots=True)
class ControlFlowResult:
    graph_model_version: str
    function_candidates: tuple[FunctionCandidate, ...]
    function_graphs: tuple[FunctionGraph, ...]
    default_function: int | None
    basic_blocks: tuple[BasicBlock, ...]
    edges: tuple[ControlFlowEdge, ...]
    call_xrefs: tuple[CallXref, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def analyze_control_flow(
    disassembly: dict[str, Any] | None,
    tls_callbacks: Iterable[int] = (),
    runtime_functions: Iterable[Any] = (),
) -> ControlFlowResult:
    instructions = (
        disassembly.get("instructions", []) if isinstance(disassembly, dict) else []
    )
    normalized = sorted(
        (item for item in instructions if isinstance(item, dict)),
        key=lambda item: int(item.get("address", 0)),
    )
    by_address = {int(item.get("address", 0)): item for item in normalized}
    addresses = sorted(by_address)
    address_set = set(addresses)
    sources: dict[int, set[str]] = {}
    runtime_ranges: dict[int, tuple[int, str]] = {}
    for item in runtime_functions:
        value = item if isinstance(item, dict) else item.to_dict()
        start = int(value.get("start", 0))
        end = int(value.get("end", 0))
        if start and end > start:
            runtime_ranges[start] = (end, str(value.get("name") or f"sub_{start:x}"))
            sources.setdefault(start, set()).add("pdata-runtime-function")
    entry = int(disassembly.get("entry_point", 0)) if isinstance(disassembly, dict) else 0
    if entry in address_set:
        sources.setdefault(entry, set()).add("entry-point")
    for callback in tls_callbacks:
        value = int(callback)
        if value in address_set:
            sources.setdefault(value, set()).add("tls-callback")

    leaders = set(sources)
    call_xrefs: list[CallXref] = []
    for index, address in enumerate(addresses):
        item = by_address[address]
        mnemonic = str(item.get("mnemonic", "")).lower()
        flow = str(item.get("flow", ""))
        target = item.get("target_address")
        target_value = int(target) if isinstance(target, int) else None
        if flow == "call":
            resolved = target_value in address_set if target_value is not None else False
            call_xrefs.append(
                CallXref(
                    address,
                    target_value,
                    str(item.get("target_kind", "")),
                    resolved,
                )
            )
            if resolved and target_value is not None:
                leaders.add(target_value)
                sources.setdefault(target_value, set()).add(f"direct-call:0x{address:x}")
        if flow in {"branch", "jump"}:
            if target_value in address_set:
                leaders.add(target_value)
            next_address = _next_contiguous(addresses, index, item)
            if next_address is not None:
                leaders.add(next_address)
        elif flow == "return":
            next_address = _next_contiguous(addresses, index, item)
            if next_address is not None:
                leaders.add(next_address)
    for region in disassembly.get("regions", []) if isinstance(disassembly, dict) else []:
        start = int(region.get("virtual_address", 0))
        if start in address_set:
            leaders.add(start)
            sources.setdefault(start, set()).add("executable-region")

    candidates = []
    for address, values in sorted(sources.items()):
        confidence = "high" if {"entry-point", "pdata-runtime-function"} & values else "medium"
        if values == {"executable-region"}:
            confidence = "low"
        end, name = runtime_ranges.get(address, (None, f"sub_{address:x}"))
        candidates.append(
            FunctionCandidate(
                address,
                end,
                name,
                tuple(sorted(values)),
                confidence,
            )
        )

    blocks: list[BasicBlock] = []
    block_instructions: dict[str, list[dict[str, Any]]] = {}
    current: list[dict[str, Any]] = []
    previous_end: int | None = None
    for item in normalized:
        address = int(item.get("address", 0))
        if current and (address in leaders or previous_end != address):
            _finish_block(current, blocks, block_instructions)
            current = []
        current.append(item)
        previous_end = address + int(item.get("size", 0))
        if str(item.get("flow", "")) in {"branch", "jump", "return"}:
            _finish_block(current, blocks, block_instructions)
            current = []
            previous_end = None
    if current:
        _finish_block(current, blocks, block_instructions)

    ranges = _function_ranges(candidates, blocks)
    gap_candidates = _decoded_gap_candidates(blocks, ranges)
    if gap_candidates:
        candidates.extend(gap_candidates)
        candidates.sort(key=lambda candidate: candidate.address)
        ranges = _function_ranges(candidates, blocks)
    blocks = [
        replace(
            block,
            function_address=_function_owner(block.start, ranges),
        )
        for block in blocks
    ]
    address_to_block: dict[int, str] = {}
    block_by_id = {block.id: block for block in blocks}
    for block in blocks:
        for item in block_instructions[block.id]:
            address_to_block[int(item.get("address", 0))] = block.id
    edges: list[ControlFlowEdge] = []
    seen_edges: set[tuple[str, str, str]] = set()
    for index, block in enumerate(blocks):
        last = block_instructions[block.id][-1]
        flow = str(last.get("flow", ""))
        target = last.get("target_address")
        target_block = address_to_block.get(target) if isinstance(target, int) else None
        if flow in {"branch", "jump"} and target_block is not None:
            _add_edge(edges, seen_edges, block.id, target_block, "taken")
        if flow not in {"jump", "return"} and index + 1 < len(blocks):
            next_block = blocks[index + 1]
            if block.end == next_block.start:
                _add_edge(edges, seen_edges, block.id, next_block.id, "fallthrough")

    edges = [
        replace(
            edge,
            source_function=block_by_id[edge.source].function_address,
            target_function=block_by_id[edge.target].function_address,
            scope=_edge_scope(
                block_by_id[edge.source].function_address,
                block_by_id[edge.target].function_address,
            ),
        )
        for edge in edges
    ]
    call_xrefs = [
        replace(
            call,
            source_function=_function_owner(call.source, ranges),
            target_function=(
                _function_owner(call.target, ranges)
                if call.target is not None
                else None
            ),
        )
        for call in call_xrefs
    ]
    function_graphs = _function_graphs(candidates, ranges, blocks, edges)
    default_function = _default_function(function_graphs, entry)
    return ControlFlowResult(
        "2.0",
        tuple(candidates),
        tuple(function_graphs),
        default_function,
        tuple(blocks),
        tuple(edges),
        tuple(call_xrefs),
        (
            "함수 후보는 x64 .pdata, Entry Point, TLS Callback, Direct Call Target과 실행 Region 시작점 기반입니다.",
            "Indirect Call, Jump Table, Exception Handler와 난독화된 Control Flow는 불완전할 수 있습니다.",
            "Basic Block은 현재 제한된 선형 디스어셈블 범위 안에서만 구성됩니다.",
            "함수별 CFG는 .pdata 범위를 우선 사용하고 나머지는 다음 후보 또는 디코딩 끝으로 제한한 조사 View입니다.",
            ".pdata와 다른 함수 후보가 덮지 않는 연속 디코딩 Block은 decoded-gap 저신뢰 범위로 분리합니다.",
            "대규모 CFG 화면은 원본 분석을 바꾸지 않고 선택 함수의 연결된 Block을 명시적 상한 안에서 축약합니다.",
        ),
    )


def _function_ranges(
    candidates: list[FunctionCandidate],
    blocks: list[BasicBlock],
) -> tuple[tuple[FunctionCandidate, int, str], ...]:
    decoded_end = max((block.end for block in blocks), default=0)
    ranges: list[tuple[FunctionCandidate, int, str]] = []
    for index, candidate in enumerate(candidates):
        if candidate.end is not None and candidate.end > candidate.address:
            boundary = (
                "pdata"
                if "pdata-runtime-function" in candidate.sources
                else "decoded-gap"
            )
            ranges.append((candidate, candidate.end, boundary))
            continue
        next_address = (
            candidates[index + 1].address
            if index + 1 < len(candidates)
            else 0
        )
        if next_address > candidate.address:
            ranges.append((candidate, next_address, "next-candidate"))
        else:
            ranges.append(
                (
                    candidate,
                    max(decoded_end, candidate.address + 1),
                    "decoded-range",
                )
            )
    return tuple(ranges)


def _decoded_gap_candidates(
    blocks: list[BasicBlock],
    ranges: tuple[tuple[FunctionCandidate, int, str], ...],
) -> list[FunctionCandidate]:
    unowned = [
        block
        for block in blocks
        if _function_owner(block.start, ranges) is None
    ]
    if not unowned:
        return []
    groups: list[list[BasicBlock]] = []
    for block in unowned:
        if groups and groups[-1][-1].end == block.start:
            groups[-1].append(block)
        else:
            groups.append([block])
    return [
        FunctionCandidate(
            address=group[0].start,
            end=group[-1].end,
            name=f"decoded_gap_{group[0].start:x}",
            sources=("decoded-gap",),
            confidence="low",
        )
        for group in groups
    ]


def _function_owner(
    address: int,
    ranges: tuple[tuple[FunctionCandidate, int, str], ...],
) -> int | None:
    explicit = [
        (candidate, end)
        for candidate, end, boundary in ranges
        if boundary == "pdata" and candidate.address <= address < end
    ]
    if explicit:
        candidate, _end = min(
            explicit,
            key=lambda value: (
                value[1] - value[0].address,
                -value[0].address,
            ),
        )
        return candidate.address
    inferred = [
        candidate
        for candidate, end, _boundary in ranges
        if candidate.address <= address < end
    ]
    if inferred:
        return max(inferred, key=lambda candidate: candidate.address).address
    return None


def _edge_scope(
    source_function: int | None,
    target_function: int | None,
) -> str:
    if source_function is None or target_function is None:
        return "unscoped"
    if source_function == target_function:
        return "intra-function"
    return "cross-function"


def _function_graphs(
    candidates: list[FunctionCandidate],
    ranges: tuple[tuple[FunctionCandidate, int, str], ...],
    blocks: list[BasicBlock],
    edges: list[ControlFlowEdge],
) -> list[FunctionGraph]:
    result: list[FunctionGraph] = []
    for candidate, end, boundary in ranges:
        owned_blocks = [
            block
            for block in blocks
            if block.function_address == candidate.address
        ]
        internal_edges = sum(
            edge.source_function == candidate.address
            and edge.target_function == candidate.address
            for edge in edges
        )
        outbound_edges = sum(
            edge.source_function == candidate.address
            and edge.target_function != candidate.address
            for edge in edges
        )
        inbound_edges = sum(
            edge.target_function == candidate.address
            and edge.source_function != candidate.address
            for edge in edges
        )
        entry_block = next(
            (
                block.id
                for block in owned_blocks
                if block.start == candidate.address
            ),
            owned_blocks[0].id if owned_blocks else "",
        )
        result.append(
            FunctionGraph(
                address=candidate.address,
                end=end,
                name=candidate.name,
                confidence=candidate.confidence,
                sources=candidate.sources,
                boundary=boundary,
                block_count=len(owned_blocks),
                instruction_count=sum(
                    block.instruction_count for block in owned_blocks
                ),
                internal_edge_count=internal_edges,
                outbound_edge_count=outbound_edges,
                inbound_edge_count=inbound_edges,
                entry_block=entry_block,
                decoded=bool(owned_blocks),
            )
        )
    return result


def _default_function(
    graphs: list[FunctionGraph],
    entry_point: int,
) -> int | None:
    for graph in graphs:
        if graph.address == entry_point and graph.decoded:
            return graph.address
    for graph in graphs:
        if graph.decoded:
            return graph.address
    return None


def _next_contiguous(
    addresses: list[int], index: int, item: dict[str, Any]
) -> int | None:
    if index + 1 >= len(addresses):
        return None
    expected = addresses[index] + int(item.get("size", 0))
    return addresses[index + 1] if addresses[index + 1] == expected else None


def _finish_block(
    instructions: list[dict[str, Any]],
    blocks: list[BasicBlock],
    block_instructions: dict[str, list[dict[str, Any]]],
) -> None:
    first, last = instructions[0], instructions[-1]
    start = int(first.get("address", 0))
    end = int(last.get("address", 0)) + int(last.get("size", 0))
    block_id = f"block-0x{start:x}"
    blocks.append(
        BasicBlock(
            block_id,
            start,
            end,
            len(instructions),
            str(last.get("flow", "")) or "linear",
        )
    )
    block_instructions[block_id] = list(instructions)


def _add_edge(
    edges: list[ControlFlowEdge],
    seen: set[tuple[str, str, str]],
    source: str,
    target: str,
    kind: str,
) -> None:
    key = (source, target, kind)
    if key not in seen:
        seen.add(key)
        edges.append(ControlFlowEdge(source, target, kind))
