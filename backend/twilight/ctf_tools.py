from __future__ import annotations

from bisect import bisect_left
from collections.abc import Mapping
from typing import Any, Callable

from twilight.ctf_workspace import CtfNavigationIndex
from twilight.reverse_graph import MAX_CALL_PATH_DEPTH, build_call_graph, trace_call_path
from twilight.reverse_dataflow import MAX_DATA_FLOW_NODES, analyze_function_data_flow
from twilight.reverse_workspace import (
    ReverseFunction,
    build_reverse_workspace,
    render_pseudocode,
)


CTF_TOOL_RESULT_SCHEMA_VERSION = "1.0"
MAX_QUERY_CHARS = 256
MAX_STRING_RESULTS = 100
MAX_XREF_RESULTS = 256
MAX_DISASSEMBLY_COUNT = 256
MAX_PSEUDOCODE_CHARS = 32_000
MAX_CFG_BLOCKS = 256
MAX_CFG_EDGES = 512
MAX_STACK_VARIABLES = 2_048


class CtfToolSession:
    """Bounded, read-only tool surface for a local CTF copilot."""

    def __init__(self, primary: object) -> None:
        self._primary = primary
        self._workspace = build_reverse_workspace(primary)
        self._call_graph = build_call_graph(self._workspace)
        self._navigation = CtfNavigationIndex(self._workspace.functions)
        self._functions = {
            function.address: function for function in self._workspace.functions
        }
        disassembly = _document(primary, "disassembly")
        rich_instructions = (
            row
            for function in self._workspace.functions
            for row in function.instructions
        )
        instruction_index: dict[int, dict[str, Any]] = {
            int(row["address"]): dict(row)
            for row in rich_instructions
            if isinstance(row, dict) and isinstance(row.get("address"), int)
        }
        for row in disassembly.get("instructions", []):
            if not isinstance(row, dict) or not isinstance(row.get("address"), int):
                continue
            instruction_index.setdefault(int(row["address"]), dict(row))
        self._instructions = tuple(
            instruction_index[address] for address in sorted(instruction_index)
        )
        self._instruction_addresses = tuple(
            int(row["address"]) for row in self._instructions
        )
        cross_references = _document(primary, "cross_references")
        xref_index: dict[tuple[int, int, str], dict[str, Any]] = {}
        for row in cross_references.get("records", []):
            if (
                isinstance(row, dict)
                and isinstance(row.get("source"), int)
                and isinstance(row.get("target"), int)
            ):
                key = (
                    int(row["source"]),
                    int(row["target"]),
                    str(row.get("kind") or ""),
                )
                xref_index[key] = dict(row)
        for function in self._workspace.functions:
            for row in function.references:
                if not isinstance(row.get("source"), int) or not isinstance(
                    row.get("target"), int
                ):
                    continue
                key = (
                    int(row["source"]),
                    int(row["target"]),
                    str(row.get("kind") or ""),
                )
                xref_index.setdefault(key, dict(row))
        self._xrefs = tuple(
            xref_index[key]
            for key in sorted(xref_index, key=lambda value: (value[0], value[1], value[2]))
        )
        self._dispatch: dict[str, Callable[..., dict[str, Any]]] = {
            "search_strings": self.search_strings,
            "get_xrefs": self.get_xrefs,
            "open_function": self.open_function,
            "get_pseudocode": self.get_pseudocode,
            "get_disassembly": self.get_disassembly,
            "get_callers": self.get_callers,
            "get_callees": self.get_callees,
            "get_call_path": self.get_call_path,
            "get_cfg": self.get_cfg,
            "get_stack_variables": self.get_stack_variables,
            "get_data_flow": self.get_data_flow,
            "get_branch_constraints": self.get_branch_constraints,
        }

    @staticmethod
    def tool_catalog() -> tuple[dict[str, Any], ...]:
        address = {
            "oneOf": [
                {"type": "integer", "minimum": 0},
                {"type": "string", "pattern": "^0[xX][0-9a-fA-F]+$"},
            ]
        }
        return (
            _tool(
                "search_strings",
                "Search bounded extracted strings and return evidence addresses.",
                {
                    "query": {"type": "string", "minLength": 1, "maxLength": MAX_QUERY_CHARS},
                    "limit": {"type": "integer", "minimum": 1, "maximum": MAX_STRING_RESULTS},
                },
                ("query",),
            ),
            _tool(
                "get_xrefs",
                "Return bounded incoming or outgoing cross-references for an address.",
                {
                    "address": address,
                    "direction": {"type": "string", "enum": ["to", "from", "both"]},
                    "limit": {"type": "integer", "minimum": 1, "maximum": MAX_XREF_RESULTS},
                },
                ("address",),
            ),
            _tool(
                "open_function",
                "Resolve a code or symbol address to one evidence-backed function.",
                {
                    "address": address,
                    "prefer_incoming": {"type": "boolean"},
                },
                ("address",),
            ),
            _tool(
                "get_pseudocode",
                "Return Ghidra C when available, otherwise the labelled static approximation.",
                {
                    "address": address,
                    "max_chars": {"type": "integer", "minimum": 256, "maximum": MAX_PSEUDOCODE_CHARS},
                },
                ("address",),
            ),
            _tool(
                "get_disassembly",
                "Return bounded decoded instructions beginning near an address.",
                {
                    "address": address,
                    "count": {"type": "integer", "minimum": 1, "maximum": MAX_DISASSEMBLY_COUNT},
                },
                ("address",),
            ),
            _tool("get_callers", "Return bounded direct callers of a function.", {"address": address, "limit": {"type": "integer", "minimum": 1, "maximum": MAX_XREF_RESULTS}}, ("address",)),
            _tool("get_callees", "Return bounded direct callees from a function.", {"address": address, "limit": {"type": "integer", "minimum": 1, "maximum": MAX_XREF_RESULTS}}, ("address",)),
            _tool(
                "get_call_path",
                "Find one bounded shortest static call path between two functions; this does not prove execution or argument flow.",
                {
                    "source": address,
                    "target": address,
                    "max_depth": {"type": "integer", "minimum": 0, "maximum": MAX_CALL_PATH_DEPTH},
                },
                ("source", "target"),
            ),
            _tool("get_cfg", "Return bounded basic blocks and edges for one function.", {"address": address}, ("address",)),
            _tool(
                "get_stack_variables",
                "Return Ghidra-derived parameters, locals, and stack-frame evidence for one function.",
                {"address": address},
                ("address",),
            ),
            _tool(
                "get_data_flow",
                "Return a bounded directional P-code slice with literal-only integer constants. "
                "Check anchor_status: address-unmapped shows a function overview rather than the requested instruction. "
                "Assembly fallback does not evaluate values.",
                {
                    "address": address,
                    "direction": {"type": "string", "enum": ["both", "backward", "forward"]},
                    "max_nodes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_DATA_FLOW_NODES,
                    },
                },
                ("address",),
            ),
            _tool(
                "get_branch_constraints",
                "Return bounded branch-condition candidates and literal-only condition calculations; neither proves runtime reachability.",
                {
                    "address": address,
                    "max_nodes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_DATA_FLOW_NODES,
                    },
                },
                ("address",),
            ),
        )

    def invoke(self, name: str, arguments: Mapping[str, object] | None = None) -> dict[str, Any]:
        safe_name = str(name)[:128]
        if arguments is not None and not isinstance(arguments, Mapping):
            return self._response(
                safe_name,
                "invalid_request",
                {},
                error="arguments must be an object",
            )
        values = dict(arguments or {})
        tool = self._dispatch.get(safe_name)
        if tool is None:
            return self._response(
                safe_name,
                "invalid_request",
                _request_snapshot(values),
                error=f"unknown CTF tool: {safe_name}",
            )
        try:
            return tool(**values)
        except (TypeError, ValueError) as exc:
            return self._response(
                safe_name,
                "invalid_request",
                _request_snapshot(values),
                error=str(exc),
            )

    def search_strings(self, query: str, limit: int = 20) -> dict[str, Any]:
        normalized = str(query).strip()
        if not normalized or len(normalized) > MAX_QUERY_CHARS:
            raise ValueError(f"query must contain 1 to {MAX_QUERY_CHARS} characters")
        applied_limit = _bounded(limit, 1, MAX_STRING_RESULTS, "limit")
        strings = _rows(self._primary, "strings")
        insights = {
            int(row.get("address", 0)): row
            for row in _document(self._primary, "string_analysis").get("insights", [])
            if isinstance(row, dict) and isinstance(row.get("address"), int)
        }
        matched = [
            row
            for row in strings
            if normalized.casefold() in str(row.get("value", "")).casefold()
        ]
        output = []
        for row in matched[:applied_limit]:
            address = int(row.get("address", 0))
            references = self._navigation.references_to(address)
            insight = insights.get(address, {})
            output.append(
                {
                    "address": _hex(address),
                    "value": str(row.get("value", ""))[:512],
                    "value_truncated": len(str(row.get("value", ""))) > 512,
                    "encoding": str(row.get("encoding", "")),
                    "category": str(insight.get("category", "")),
                    "risk": str(insight.get("risk", "")),
                    "xref_count": len(references),
                    "reference_functions": self._reference_function_addresses(references),
                }
            )
        return self._response(
            "search_strings",
            "ok",
            {"query": normalized, "limit": applied_limit},
            result={
                "match_count": len(matched),
                "returned_count": len(output),
                "truncated": len(matched) > len(output),
                "items": output,
            },
        )

    def get_xrefs(
        self,
        address: int | str,
        direction: str = "to",
        limit: int = 64,
    ) -> dict[str, Any]:
        target = _address(address)
        if direction not in {"to", "from", "both"}:
            raise ValueError("direction must be one of: to, from, both")
        applied_limit = _bounded(limit, 1, MAX_XREF_RESULTS, "limit")
        rows = [
            row
            for row in self._xrefs
            if (
                direction in {"to", "both"} and int(row["target"]) == target
            )
            or (
                direction in {"from", "both"} and int(row["source"]) == target
            )
        ]
        rows.sort(key=lambda row: (int(row["source"]), int(row["target"]), str(row.get("kind", ""))))
        output = [self._xref_row(row) for row in rows[:applied_limit]]
        return self._response(
            "get_xrefs",
            "ok",
            {"address": _hex(target), "direction": direction, "limit": applied_limit},
            result={
                "match_count": len(rows),
                "returned_count": len(output),
                "truncated": len(rows) > len(output),
                "items": output,
            },
        )

    def open_function(
        self,
        address: int | str,
        prefer_incoming: bool = False,
    ) -> dict[str, Any]:
        requested = _address(address)
        location = self._navigation.resolve(
            requested,
            prefer_incoming=bool(prefer_incoming),
        )
        function = self._functions.get(location.function_address or -1)
        if function is None:
            return self._response(
                "open_function",
                "not_found",
                {"address": _hex(requested), "prefer_incoming": bool(prefer_incoming)},
                error="no decoded or decompiled function contains this evidence address",
            )
        return self._response(
            "open_function",
            "ok",
            {"address": _hex(requested), "prefer_incoming": bool(prefer_incoming)},
            result=self._function_row(
                function,
                selected_instruction=location.instruction_address,
                reference_target=location.reference_target,
                resolution=location.resolution,
            ),
        )

    def get_pseudocode(
        self,
        address: int | str,
        max_chars: int = 12_000,
    ) -> dict[str, Any]:
        requested = _address(address)
        applied_limit = _bounded(max_chars, 256, MAX_PSEUDOCODE_CHARS, "max_chars")
        function = self._find_function(requested)
        if function is None:
            return self._response(
                "get_pseudocode",
                "not_found",
                {"address": _hex(requested), "max_chars": applied_limit},
                error="function not found",
            )
        rendered = render_pseudocode(function)
        clipped = rendered[:applied_limit]
        return self._response(
            "get_pseudocode",
            "ok",
            {"address": _hex(requested), "max_chars": applied_limit},
            result={
                "function": self._function_row(function),
                "source": "ghidra" if function.decompiled_code else "twilight-static-approximation",
                "text": clipped,
                "characters": len(clipped),
                "truncated": len(rendered) > len(clipped),
            },
        )

    def get_disassembly(
        self,
        address: int | str,
        count: int = 80,
    ) -> dict[str, Any]:
        requested = _address(address)
        applied_count = _bounded(count, 1, MAX_DISASSEMBLY_COUNT, "count")
        index = bisect_left(self._instruction_addresses, requested)
        if index and (
            index >= len(self._instruction_addresses)
            or self._instruction_addresses[index] != requested
        ):
            index -= 1
        selected = self._instructions[index : index + applied_count]
        output = [
            {
                "address": _hex(int(row["address"])),
                "bytes": str(row.get("bytes_hex", "")),
                "mnemonic": str(row.get("mnemonic", "")),
                "operands": str(row.get("operands", "")),
                "flow": str(row.get("flow", "")),
                "target": _hex(row["target_address"]) if isinstance(row.get("target_address"), int) else None,
                "target_kind": str(row.get("target_kind", "")),
            }
            for row in selected
        ]
        return self._response(
            "get_disassembly",
            "ok" if output else "not_found",
            {"address": _hex(requested), "count": applied_count},
            result={"returned_count": len(output), "items": output},
            error=None if output else "no decoded instructions are available near this address",
        )

    def get_callers(self, address: int | str, limit: int = 64) -> dict[str, Any]:
        function = self._find_function(_address(address))
        if function is None:
            return self._not_found("get_callers", address)
        rows = [
            row
            for row in self._xrefs
            if row.get("kind") == "function" and int(row["target"]) == function.address
        ]
        return self._call_result(
            "get_callers",
            function,
            rows,
            limit,
            caller=True,
            linked_functions=function.caller_functions,
        )

    def get_callees(self, address: int | str, limit: int = 64) -> dict[str, Any]:
        function = self._find_function(_address(address))
        if function is None:
            return self._not_found("get_callees", address)
        rows = [
            row
            for row in function.references
            if row.get("kind") == "function"
            and isinstance(row.get("target"), int)
        ]
        return self._call_result(
            "get_callees",
            function,
            rows,
            limit,
            caller=False,
            linked_functions=function.callee_functions,
        )

    def get_call_path(
        self,
        source: int | str,
        target: int | str,
        max_depth: int = MAX_CALL_PATH_DEPTH,
    ) -> dict[str, Any]:
        source_address, target_address = _address(source), _address(target)
        depth = _bounded(max_depth, 0, MAX_CALL_PATH_DEPTH, "max_depth")
        source_function = self._find_function(source_address)
        target_function = self._find_function(target_address)
        request = {"source": _hex(source_address), "target": _hex(target_address), "max_depth": depth}
        if source_function is None or target_function is None:
            return self._response("get_call_path", "not_found", request,
                                  error="source or target has no known containing function")
        path = trace_call_path(self._call_graph, source_function.address,
                               target_function.address, max_depth=depth)
        result = path.to_dict()
        result["source"] = _hex(path.source)
        result["target"] = _hex(path.target)
        result["path"] = [_hex(value) for value in path.path]
        result["hops"] = [
            {**edge.to_dict(), "source": _hex(edge.source), "target": _hex(edge.target),
             "call_site": _hex(edge.call_site) if edge.call_site is not None else None}
            for edge in path.hops
        ]
        result["source_function"] = self._function_row(source_function)
        result["target_function"] = self._function_row(target_function)
        return self._response("get_call_path", "ok", request, result=result)

    def get_cfg(self, address: int | str) -> dict[str, Any]:
        function = self._find_function(_address(address))
        if function is None:
            return self._not_found("get_cfg", address)
        control_flow = _document(self._primary, "control_flow")
        blocks = [
            row
            for row in control_flow.get("basic_blocks", [])
            if isinstance(row, dict)
            and row.get("function_address") == function.address
        ]
        block_ids = {str(row.get("id", "")) for row in blocks}
        edges = [
            row
            for row in control_flow.get("edges", [])
            if isinstance(row, dict)
            and (
                str(row.get("source", "")) in block_ids
                or row.get("source_function") == function.address
            )
        ]
        return self._response(
            "get_cfg",
            "ok",
            {"address": _hex(function.address)},
            result={
                "function": self._function_row(function),
                "block_count": len(blocks),
                "edge_count": len(edges),
                "blocks_truncated": len(blocks) > MAX_CFG_BLOCKS,
                "edges_truncated": len(edges) > MAX_CFG_EDGES,
                "blocks": [
                    _cfg_block(row) for row in blocks[:MAX_CFG_BLOCKS]
                ],
                "edges": [
                    _cfg_edge(row) for row in edges[:MAX_CFG_EDGES]
                ],
            },
        )

    def get_stack_variables(self, address: int | str) -> dict[str, Any]:
        requested = _address(address)
        function = self._find_function(requested)
        if function is None:
            return self._not_found("get_stack_variables", requested)
        parameters = [dict(row) for row in function.parameters]
        locals_ = [dict(row) for row in function.locals]
        total_count = len(parameters) + len(locals_)
        visible_parameters = parameters[:MAX_STACK_VARIABLES]
        remaining = MAX_STACK_VARIABLES - len(visible_parameters)
        visible_locals = locals_[:remaining]
        return self._response(
            "get_stack_variables",
            "ok",
            {"address": _hex(requested)},
            result={
                "function": self._function_row(function),
                "stack_frame": dict(function.stack_frame),
                "parameter_count": len(parameters),
                "local_count": len(locals_),
                "returned_count": len(visible_parameters) + len(visible_locals),
                "parameters": visible_parameters,
                "locals": visible_locals,
                "source": "ghidra" if function.decompiler_backend else "unavailable",
                "truncated": (
                    function.rich_truncated
                    or total_count > MAX_STACK_VARIABLES
                ),
                "limitations": [
                    "자동 복원된 타입·이름·Stack offset은 Assembly와 호출 규약으로 검증해야 합니다."
                ],
            },
        )

    def get_data_flow(
        self,
        address: int | str,
        max_nodes: int = 256,
        direction: str = "both",
    ) -> dict[str, Any]:
        requested = _address(address)
        applied_limit = _bounded(
            max_nodes, 1, MAX_DATA_FLOW_NODES, "max_nodes"
        )
        if direction not in {"both", "backward", "forward"}:
            raise ValueError("direction must be both, backward or forward")
        function = self._find_function(requested)
        if function is None:
            return self._not_found("get_data_flow", requested)
        result = analyze_function_data_flow(
            function,
            address=requested,
            max_nodes=applied_limit,
            direction=direction,
        )
        return self._response(
            "get_data_flow",
            "ok",
            {"address": _hex(requested), "max_nodes": applied_limit, "direction": direction},
            result={
                "function": self._function_row(function),
                **result.to_dict(),
            },
        )

    def get_branch_constraints(
        self,
        address: int | str,
        max_nodes: int = 256,
    ) -> dict[str, Any]:
        requested = _address(address)
        applied_limit = _bounded(
            max_nodes, 1, MAX_DATA_FLOW_NODES, "max_nodes"
        )
        function = self._find_function(requested)
        if function is None:
            return self._not_found("get_branch_constraints", requested)
        data_flow = analyze_function_data_flow(
            function,
            address=requested,
            max_nodes=applied_limit,
        )
        return self._response(
            "get_branch_constraints",
            "ok",
            {"address": _hex(requested), "max_nodes": applied_limit},
            result={
                "function": self._function_row(function),
                "backend": data_flow.backend,
                "items": list(data_flow.branch_constraints),
                "count": len(data_flow.branch_constraints),
                "evaluated_condition_count": sum(row.get("static_outcome") in {"taken", "not-taken"} for row in data_flow.branch_constraints),
                "truncated": data_flow.truncated,
                "limitations": list(data_flow.limitations),
            },
        )

    def _find_function(self, address: int) -> ReverseFunction | None:
        direct = self._navigation.function_containing(address)
        return direct if isinstance(direct, ReverseFunction) else None

    def _reference_function_addresses(self, references) -> list[str]:
        values = []
        for row in references:
            function = self._navigation.function_containing(int(row.get("source", 0)))
            if function is not None:
                rendered = _hex(int(getattr(function, "address", 0)))
                if rendered not in values:
                    values.append(rendered)
        return values[:32]

    def _function_row(
        self,
        function: ReverseFunction,
        *,
        selected_instruction: int | None = None,
        reference_target: int | None = None,
        resolution: str | None = None,
    ) -> dict[str, Any]:
        return {
            "address": _hex(function.address),
            "end": _hex(function.end),
            "name": function.display_name,
            "role": function.role,
            "confidence": function.confidence,
            "review_score": function.review_score,
            "review_reasons": list(function.review_reasons),
            "instruction_count": len(function.instructions),
            "reference_count": len(function.references),
            "caller_count": function.callers,
            "callee_count": function.callees,
            "pseudocode_source": "ghidra" if function.decompiled_code else "twilight-static-approximation",
            "pcode_operation_count": len(function.pcode),
            "parameter_count": len(function.parameters),
            "local_count": len(function.locals),
            "rich_truncated": function.rich_truncated,
            "selected_instruction": _hex(selected_instruction) if selected_instruction is not None else None,
            "reference_target": _hex(reference_target) if reference_target is not None else None,
            "resolution": resolution,
        }

    def _xref_row(self, row: Mapping[str, Any]) -> dict[str, Any]:
        source = int(row["source"])
        target = int(row["target"])
        source_function = self._navigation.function_containing(source)
        target_function = self._navigation.function_containing(target)
        result = {
            "source": _hex(source),
            "target": _hex(target),
            "kind": str(row.get("kind", "")),
            "symbol": str(row.get("symbol", ""))[:512],
            "resolved": bool(row.get("resolved")),
            "source_function": _hex(int(getattr(source_function, "address", 0))) if source_function else None,
            "target_function": _hex(int(getattr(target_function, "address", 0))) if target_function else None,
        }
        symbol_address = row.get("symbol_address")
        symbol_offset = row.get("symbol_offset")
        if isinstance(symbol_address, int):
            result["symbol_address"] = _hex(symbol_address)
        if isinstance(symbol_offset, int):
            result["symbol_offset"] = symbol_offset
        if row.get("encoding"):
            result["encoding"] = str(row["encoding"])[:32]
        if row.get("forwarded_to"):
            result["forwarded_to"] = str(row["forwarded_to"])[:512]
        return result

    def _call_result(
        self,
        tool: str,
        function: ReverseFunction,
        rows: list[dict[str, Any]],
        limit: int,
        *,
        caller: bool,
        linked_functions: tuple[dict[str, Any], ...] = (),
    ) -> dict[str, Any]:
        applied_limit = _bounded(limit, 1, MAX_XREF_RESULTS, "limit")
        unique: dict[int, dict[str, Any]] = {}
        for row in rows:
            lookup = int(row["source"] if caller else row["target"])
            related = self._navigation.function_containing(lookup)
            key = int(getattr(related, "address", lookup))
            unique.setdefault(
                key,
                {
                    "function_address": _hex(key),
                    "function_name": str(getattr(related, "display_name", "")),
                    "xref": self._xref_row(row),
                },
            )
        for row in linked_functions:
            address = row.get("address")
            if not isinstance(address, int):
                continue
            related = self._functions.get(address)
            unique.setdefault(
                address,
                {
                    "function_address": _hex(address),
                    "function_name": str(
                        getattr(related, "display_name", "")
                        or row.get("name", "")
                    ),
                    "xref": None,
                    "link_source": "ghidra-function-link",
                },
            )
        values = [unique[key] for key in sorted(unique)]
        return self._response(
            tool,
            "ok",
            {"address": _hex(function.address), "limit": applied_limit},
            result={
                "function": self._function_row(function),
                "match_count": len(values),
                "returned_count": min(len(values), applied_limit),
                "truncated": len(values) > applied_limit,
                "items": values[:applied_limit],
            },
        )

    def _not_found(self, tool: str, address: int | str) -> dict[str, Any]:
        requested = _address(address)
        return self._response(
            tool,
            "not_found",
            {"address": _hex(requested)},
            error="function not found",
        )

    def _response(
        self,
        tool: str,
        status: str,
        request: Mapping[str, object],
        *,
        result: object | None = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        return {
            "document_type": "twilight-ctf-tool-result",
            "schema_version": CTF_TOOL_RESULT_SCHEMA_VERSION,
            "tool": tool,
            "status": status,
            "request": dict(request),
            "result": result,
            "error": error,
            "boundary": {
                "read_only": True,
                "target_executed": False,
                "network_used": False,
                "workspace_modified": False,
                "bounded": True,
            },
        }


def _tool(
    name: str,
    description: str,
    properties: Mapping[str, object],
    required: tuple[str, ...],
) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "input_schema": {
            "type": "object",
            "properties": dict(properties),
            "required": list(required),
            "additionalProperties": False,
        },
    }


def _document(primary: object, name: str) -> dict[str, Any]:
    value = primary.get(name) if isinstance(primary, Mapping) else getattr(primary, name, None)
    return value if isinstance(value, dict) else {}


def _rows(primary: object, name: str) -> list[dict[str, Any]]:
    value = primary.get(name) if isinstance(primary, Mapping) else getattr(primary, name, None)
    return [row for row in value if isinstance(row, dict)] if isinstance(value, (list, tuple)) else []


def _address(value: int | str) -> int:
    if isinstance(value, bool):
        raise ValueError("address must be an integer or 0x-prefixed hexadecimal string")
    if isinstance(value, int) and value >= 0:
        return value
    if isinstance(value, str) and value.lower().startswith("0x"):
        try:
            parsed = int(value, 16)
        except ValueError as exc:
            raise ValueError("address is not valid hexadecimal") from exc
        if parsed >= 0:
            return parsed
    raise ValueError("address must be a non-negative integer or 0x-prefixed hexadecimal string")


def _bounded(value: int, minimum: int, maximum: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _hex(value: int) -> str:
    return f"0x{int(value):x}"


def _request_snapshot(values: Mapping[str, object]) -> dict[str, object]:
    snapshot: dict[str, object] = {}
    for key, value in list(values.items())[:32]:
        safe_key = str(key)[:128]
        snapshot[safe_key] = (
            value
            if isinstance(value, (bool, int, float)) or value is None
            else str(value)[:512]
        )
    return snapshot


def _cfg_block(row: Mapping[str, object]) -> dict[str, object]:
    return {
        "id": str(row.get("id", ""))[:128],
        "start": _hex(row["start"]) if isinstance(row.get("start"), int) else None,
        "end": _hex(row["end"]) if isinstance(row.get("end"), int) else None,
        "instruction_count": _safe_int(row.get("instruction_count")),
        "terminator": str(row.get("terminator", ""))[:128],
        "function_address": (
            _hex(row["function_address"])
            if isinstance(row.get("function_address"), int)
            else None
        ),
    }


def _cfg_edge(row: Mapping[str, object]) -> dict[str, object]:
    return {
        "source": str(row.get("source", ""))[:128],
        "target": str(row.get("target", ""))[:128],
        "kind": str(row.get("kind", ""))[:64],
        "scope": str(row.get("scope", ""))[:64],
        "source_function": (
            _hex(row["source_function"])
            if isinstance(row.get("source_function"), int)
            else None
        ),
        "target_function": (
            _hex(row["target_function"])
            if isinstance(row.get("target_function"), int)
            else None
        ),
    }


def _safe_int(value: object) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0
