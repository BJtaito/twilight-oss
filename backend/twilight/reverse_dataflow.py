from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

from twilight.pcode_constants import ConstantEvaluation, evaluate_pcode_constant


MAX_DATA_FLOW_NODES = 512
MAX_BRANCH_CONSTRAINTS = 128
MAX_EXPRESSION_NODES = 64
MAX_EXPRESSION_DEPTH = 8
MAX_EXPRESSION_CHARS = 2048
_COMPARISONS = {
    "BOOL_AND": "&&",
    "BOOL_OR": "||",
    "BOOL_XOR": "^^",
    "INT_EQUAL": "==",
    "INT_NOTEQUAL": "!=",
    "INT_LESS": "<",
    "INT_LESSEQUAL": "<=",
    "INT_SLESS": "signed <",
    "INT_SLESSEQUAL": "signed <=",
    "FLOAT_EQUAL": "==",
    "FLOAT_NOTEQUAL": "!=",
    "FLOAT_LESS": "<",
    "FLOAT_LESSEQUAL": "<=",
}
_OPERATORS = {
    **_COMPARISONS,
    "INT_ADD": "+",
    "INT_SUB": "-",
    "INT_MULT": "*",
    "INT_DIV": "/",
    "INT_SDIV": "signed /",
    "INT_REM": "%",
    "INT_SREM": "signed %",
    "INT_AND": "&",
    "INT_OR": "|",
    "INT_XOR": "^",
    "INT_LEFT": "<<",
    "INT_RIGHT": ">>",
    "INT_SRIGHT": "signed >>",
}


@dataclass(frozen=True, slots=True)
class DataFlowResult:
    backend: str
    selected_address: int | None
    nodes: tuple[dict[str, Any], ...]
    edges: tuple[dict[str, Any], ...]
    branch_constraints: tuple[dict[str, Any], ...]
    truncated: bool
    limitations: tuple[str, ...]
    direction: str = "both"
    identity_status: str = "unavailable"
    ambiguous_variable_count: int = 0
    anchor_status: str = "unavailable"

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "selected_address": self.selected_address,
            "anchor_status": self.anchor_status,
            "nodes": list(self.nodes),
            "edges": list(self.edges),
            "branch_constraints": list(self.branch_constraints),
            "truncated": self.truncated,
            "limitations": list(self.limitations),
            "direction": self.direction,
            "identity_status": self.identity_status,
            "ambiguous_variable_count": self.ambiguous_variable_count,
            "constant_count": sum(
                row.get("constant", {}).get("status") == "constant" for row in self.nodes
            ),
            "unknown_value_count": sum(
                bool(row.get("output")) and row.get("constant", {}).get("status") == "unknown"
                for row in self.nodes
            ),
            "evaluated_condition_count": sum(
                row.get("static_outcome") in {"taken", "not-taken"}
                for row in self.branch_constraints
            ),
            "constant_boundary": {
                "literal_only": True, "memory_read": False, "solver_started": False,
                "target_executed": False, "path_feasibility_proven": False,
            },
        }


def analyze_function_data_flow(
    function: object,
    *,
    address: int | None = None,
    max_nodes: int = 256,
    direction: str = "both",
) -> DataFlowResult:
    if direction not in {"both", "backward", "forward"}:
        raise ValueError("direction must be both, backward or forward")
    limit = max(1, min(int(max_nodes), MAX_DATA_FLOW_NODES))
    pcode = tuple(
        row
        for row in (getattr(function, "pcode", ()) or ())
        if isinstance(row, dict)
    )
    if not pcode:
        return _assembly_fallback(
            function, address=address, limit=limit, direction=direction
        )

    producer, ambiguous = _definitions(pcode)
    consumers: dict[str, list[int]] = {}
    for index, row in enumerate(pcode):
        for value in _input_values(row):
            identifier = _var_id(value)
            parent = _producer(value, pcode, producer)
            if parent is not None:
                uses = consumers.setdefault(identifier, [])
                if not uses or uses[-1] != index:
                    uses.append(index)

    requested_address = int(address) if address is not None else None
    seeds = [] if requested_address is None else [
        index
        for index, row in enumerate(pcode)
        if _address(row.get("address")) == requested_address
    ]
    anchor_status = _anchor_status(address, matched=bool(seeds), has_evidence=True)
    if not seeds:
        seeds = [
            index
            for index, row in enumerate(pcode)
            if str(row.get("mnemonic") or "").upper()
            in {"CBRANCH", "BRANCHIND", "CALL", "CALLIND", "RETURN"}
        ][:16]
    if not seeds and pcode:
        seeds = [0]

    selected: set[int] = set()
    queue: deque[int] = deque(seeds)
    scheduled = set(seeds)

    def enqueue(index: int) -> None:
        if index not in scheduled:
            scheduled.add(index)
            queue.append(index)

    while queue and len(selected) < limit:
        index = queue.popleft()
        selected.add(index)
        row = pcode[index]
        if direction in {"both", "backward"}:
            for value in _input_values(row):
                parent = _producer(value, pcode, producer)
                if parent is not None:
                    enqueue(parent)
        output_id = _var_id(row.get("output"))
        if direction in {"both", "forward"} and output_id not in ambiguous:
            for consumer in consumers.get(output_id, ()):
                enqueue(consumer)

    ordered = sorted(selected)
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    for index in ordered:
        row = pcode[index]
        node_id = str(row.get("id") or f"pcode:{index}")
        output_id = _var_id(row.get("output"))
        nodes.append(
            {
                "id": node_id,
                "address": _address(row.get("address")) or 0,
                "mnemonic": str(row.get("mnemonic") or ""),
                "output": output_id,
                "inputs": _inputs(row),
                "summary": _operation_summary(row),
                "output_bits": _bits(row.get("output")),
                "constant": _constant_result(row.get("output"), pcode, producer, ambiguous).to_dict(),
                "storage": str((row.get("output") or {}).get("storage_id") or "")
                if isinstance(row.get("output"), dict) else "",
            }
        )
        linked: set[str] = set()
        for value in _input_values(row):
            identifier = _var_id(value)
            if identifier in linked:
                continue
            linked.add(identifier)
            parent = _producer(value, pcode, producer)
            if parent in selected:
                edges.append(
                    {
                        "source": str(pcode[parent].get("id") or f"pcode:{parent}"),
                        "target": node_id,
                        "variable": identifier,
                    }
                )

    branch_constraints = _branch_constraints(pcode, producer, ambiguous)
    branch_count = sum(
        str(row.get("mnemonic") or "").upper() == "CBRANCH"
        for row in pcode
    )
    return DataFlowResult(
        backend="ghidra-pcode",
        selected_address=address,
        nodes=tuple(nodes),
        edges=tuple(edges),
        branch_constraints=branch_constraints,
        truncated=(
            bool(queue)
            or branch_count > len(branch_constraints)
            or any(row["expression_truncated"] for row in branch_constraints)
            or any(row["constant"]["truncated"] for row in nodes)
            or any(row["constant_condition"]["truncated"] for row in branch_constraints)
            or bool(getattr(function, "rich_truncated", False))
        ),
        limitations=(
            "P-code slice는 함수 내부 자동 복원 결과이며 별칭·간접 메모리·외부 호출 효과를 완전히 증명하지 않습니다.",
            "표시된 Branch 식은 Solver 입력 후보이며 Assembly와 실행 결과로 검증해야 합니다.",
            "SSA ID가 없는 이전 기록은 모호한 중복 정의를 연결하지 않습니다.",
            "상수 계산은 함수 내부의 순수 정수 연산에 한정하며 메모리·입력값·실제 분기 도달 여부를 증명하지 않습니다.",
        ),
        direction=direction,
        identity_status=_identity_status(pcode),
        ambiguous_variable_count=len(ambiguous),
        anchor_status=anchor_status,
    )


def _definitions(
    pcode: tuple[dict[str, Any], ...],
) -> tuple[dict[str, int], set[str]]:
    producer: dict[str, int] = {}
    ambiguous: set[str] = set()
    signatures: dict[str, tuple[object, ...]] = {}
    operation_ids: dict[str, int] = {}
    duplicate_operations: set[str] = set()
    for index, row in enumerate(pcode):
        operation_id = str(row.get("id") or f"pcode:{index}")
        if operation_id in operation_ids:
            duplicate_operations.add(operation_id)
        operation_ids[operation_id] = index
        output = row.get("output")
        identifier = _var_id(output)
        if identifier:
            if identifier in producer or (isinstance(output, dict) and output.get("constant")):
                ambiguous.add(identifier)
            producer[identifier] = index
        for value in (*_input_values(row), output):
            if not isinstance(value, dict) or value.get("constant"):
                continue
            identifier = _var_id(value)
            if not identifier:
                continue
            signature = (
                value.get("space"), str(value.get("offset", "")),
                value.get("size"), value.get("input"), value.get("defining_op"),
            )
            if identifier in signatures and signatures[identifier] != signature:
                ambiguous.add(identifier)
            signatures[identifier] = signature
    for identifier, index in producer.items():
        row = pcode[index]
        output = row["output"]
        operation_id = str(row.get("id") or f"pcode:{index}")
        if operation_id in duplicate_operations or (
            "defining_op" in output and output["defining_op"] != operation_id
        ) or output.get("input"):
            ambiguous.add(identifier)
    return {key: value for key, value in producer.items() if key not in ambiguous}, ambiguous


def _producer(value: dict[str, Any], pcode, producer) -> int | None:
    if value.get("constant") or value.get("input"):
        return None
    index = producer.get(_var_id(value))
    if index is None:
        return None
    expected = str(pcode[index].get("id") or f"pcode:{index}")
    if "defining_op" in value and value["defining_op"] != expected:
        return None
    return index


def _identity_status(pcode) -> str:
    values = [
        value for row in pcode for value in (*_input_values(row), row.get("output"))
        if isinstance(value, dict) and not value.get("constant")
    ]
    if values and all(_var_id(value).startswith("ssa:") for value in values):
        return "ssa"
    return "legacy"


def _constant_result(value, pcode, producer, ambiguous):
    def definition(current):
        index = _producer(current, pcode, producer)
        return pcode[index] if index is not None else None

    return evaluate_pcode_constant(value, definition=definition, ambiguous=ambiguous)


def _branch_constraints(
    pcode: tuple[dict[str, Any], ...],
    producer: dict[str, int],
    ambiguous: set[str],
) -> tuple[dict[str, Any], ...]:
    rows: list[dict[str, Any]] = []
    for row in pcode:
        if str(row.get("mnemonic") or "").upper() != "CBRANCH":
            continue
        if len(rows) >= MAX_BRANCH_CONSTRAINTS:
            break
        inputs = _input_values(row)
        raw_inputs = row.get("inputs")
        valid_shape = (
            isinstance(raw_inputs, (list, tuple)) and len(raw_inputs) == 2
            and all(isinstance(value, dict) for value in raw_inputs)
        )
        condition = inputs[1] if len(inputs) > 1 else {}
        condition_id = _var_id(condition)
        target = inputs[0] if inputs else {}
        renderer = _Expression(pcode, producer, ambiguous)
        expression = renderer.value(condition)
        constant = (
            _constant_result(condition, pcode, producer, ambiguous)
            if valid_shape else ConstantEvaluation(
                _bits(condition), reason="CBRANCH requires exactly two typed inputs"
            )
        )
        outcome = "unknown"
        outcome_reason = constant.reason
        if valid_shape and _bits(condition) == 8 and constant.value is not None:
            outcome = "taken" if constant.value else "not-taken"
        elif not valid_shape:
            outcome_reason = "CBRANCH requires exactly two inputs"
        elif _bits(condition) != 8:
            outcome_reason = "CBRANCH requires an 8-bit condition"
        if not valid_shape:
            renderer.issues.add("CBRANCH requires a destination and condition")
        rows.append(
            {
                "address": _address(row.get("address")) or 0,
                "target": _constant_value(target),
                "condition_variable": condition_id,
                "condition_bits": _bits(condition),
                "expression": expression,
                "taken_when": "condition != 0",
                "not_taken_when": "condition == 0",
                "confidence": "incomplete" if renderer.issues else "decompiler-derived",
                "issues": sorted(renderer.issues),
                "expression_truncated": renderer.truncated,
                "constant_condition": constant.to_dict(),
                "static_outcome": outcome,
                "static_outcome_reason": outcome_reason,
                "path_feasibility_proven": False,
            }
        )
    return tuple(rows)


class _Expression:
    def __init__(self, pcode, producer, ambiguous):
        self.pcode = pcode
        self.producer = producer
        self.ambiguous = ambiguous
        self.remaining = MAX_EXPRESSION_NODES
        self.issues: set[str] = set()
        self.truncated = False

    def value(self, value, depth=0, visited=frozenset()) -> str:
        if self.remaining <= 0 or depth >= MAX_EXPRESSION_DEPTH:
            self.truncated = True
            self.issues.add("expression expansion budget reached")
            return "…"
        self.remaining -= 1
        identifier = _var_id(value)
        bits = _bits(value)
        if value.get("constant"):
            literal = _constant_value(value)
            return f"{literal}:{bits}" if bits else literal
        if identifier in self.ambiguous:
            self.issues.add("ambiguous variable definition")
            return self._bounded(f"ambiguous({identifier})")
        if identifier in visited:
            self.issues.add("loop-carried value requires path reasoning")
            return self._bounded(f"loop({identifier})")
        index = _producer(value, self.pcode, self.producer)
        if index is None:
            if value.get("defining_op"):
                self.issues.add("defining operation is missing or inconsistent")
            name = str(value.get("name") or identifier or "condition")
            return self._bounded(f"{name}:{bits}" if bits else name)
        row = self.pcode[index]
        mnemonic = str(row.get("mnemonic") or "").upper()
        inputs = _input_values(row)
        values = [self.value(item, depth + 1, visited | {identifier}) for item in inputs]
        output_bits = _bits(row.get("output"))
        if mnemonic in {"INT_ZEXT", "INT_SEXT", "CAST"} and values:
            expression = f"{mnemonic.lower()}_{_bits(inputs[0]) or '?'}_to_{output_bits or '?'}({values[0]})"
        elif mnemonic == "COPY" and values:
            expression = values[0]
        elif mnemonic == "BOOL_NEGATE" and values:
            expression = f"!({values[0]})"
        elif mnemonic in {"INT_NEGATE", "INT_2COMP"} and values:
            operator = "~" if mnemonic == "INT_NEGATE" else "-"
            expression = f"bv{output_bits or '?'}({operator}({values[0]}))"
        elif mnemonic == "PIECE" and len(values) == 2:
            expression = f"concat_{_bits(inputs[0]) or '?'}_{_bits(inputs[1]) or '?'}({values[0]}, {values[1]})"
        elif mnemonic == "SUBPIECE" and len(values) == 2:
            expression = f"subpiece_{output_bits or '?'}({values[0]}, byte_offset={values[1]})"
        elif mnemonic in {"INT_CARRY", "INT_SCARRY", "INT_SBORROW"} and len(values) == 2:
            expression = f"{mnemonic.lower()}_{_bits(inputs[0]) or '?'}({values[0]}, {values[1]})"
        elif mnemonic in {"POPCOUNT", "LZCOUNT"} and len(values) == 1:
            expression = f"{mnemonic.lower()}_{_bits(inputs[0]) or '?'}({values[0]})"
        elif mnemonic in {"INT_SLESS", "INT_SLESSEQUAL", "INT_LESS", "INT_LESSEQUAL"} and len(values) == 2:
            sign = "s" if mnemonic.startswith("INT_S") else "u"
            operator = "<=" if mnemonic.endswith("LESSEQUAL") else "<"
            operands = [f"{sign}{_bits(item) or '?'}({text})" for item, text in zip(inputs, values)]
            expression = f"({operands[0]} {operator} {operands[1]})"
        elif mnemonic in _OPERATORS and len(values) == 2:
            expression = f"({values[0]} {_OPERATORS[mnemonic]} {values[1]})"
            if mnemonic.startswith("INT_") and mnemonic not in _COMPARISONS:
                expression = f"bv{output_bits or '?'}{expression}"
        elif mnemonic == "MULTIEQUAL":
            self.issues.add("phi inputs depend on the predecessor path")
            expression = f"phi({', '.join(values)})"
        else:
            self.issues.add(f"{mnemonic or 'unknown'} semantics require review")
            expression = f"{mnemonic.lower() or 'unknown'}({', '.join(values)})"
        return self._bounded(expression)

    def _bounded(self, text: str) -> str:
        if len(text) > MAX_EXPRESSION_CHARS:
            self.truncated = True
            self.issues.add("expression text budget reached")
            return text[:MAX_EXPRESSION_CHARS - 1] + "…"
        return text


def _constant_value(value: object) -> str:
    if not isinstance(value, dict):
        return ""
    raw = value.get("offset")
    bits = _bits(value)
    parsed = _integer(raw)
    if parsed is not None and value.get("constant") and bits:
        return f"0x{parsed & ((1 << bits) - 1):x}"
    if isinstance(raw, int):
        return f"0x{raw:x}"
    if isinstance(raw, str):
        return raw
    return str(value.get("id") or "")


def _operation_summary(row: dict[str, Any]) -> str:
    mnemonic = str(row.get("mnemonic") or "")
    output = _var_id(row.get("output"))
    inputs = ", ".join(_inputs(row))
    if output:
        return f"{output} = {mnemonic}({inputs})"
    return f"{mnemonic}({inputs})"


def _inputs(row: dict[str, Any]) -> tuple[str, ...]:
    return tuple(
        identifier
        for value in _input_values(row)
        if (identifier := _var_id(value))
    )


def _var_id(value: object) -> str:
    if not isinstance(value, dict):
        return ""
    return str(value.get("id") or value.get("name") or "")


def _input_values(row) -> tuple[dict[str, Any], ...]:
    values = row.get("inputs", ())
    if not isinstance(values, (list, tuple)):
        return ()
    return tuple(value for value in values if isinstance(value, dict))


def _integer(value) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and len(value) <= 32:
        try:
            return int(value, 16 if value.lower().startswith("0x") else 10)
        except ValueError:
            pass
    return None


def _address(value) -> int | None:
    parsed = _integer(value)
    return parsed if parsed is not None and 0 <= parsed < 1 << 64 else None


def _anchor_status(address: int | None, *, matched: bool, has_evidence: bool) -> str:
    if not has_evidence:
        return "unavailable"
    if address is None:
        return "function-default"
    return "address-match" if matched else "address-unmapped"


def _bits(value) -> int | None:
    size = value.get("size") if isinstance(value, dict) else None
    return size * 8 if isinstance(size, int) and not isinstance(size, bool) and 0 < size <= 64 else None


def _assembly_fallback(
    function: object,
    *,
    address: int | None,
    limit: int,
    direction: str,
) -> DataFlowResult:
    instructions = tuple(
        row
        for row in (getattr(function, "instructions", ()) or ())
        if isinstance(row, dict)
    )
    requested_address = int(address) if address is not None else None
    center = None if requested_address is None else next(
        (
            index
            for index, row in enumerate(instructions)
            if _address(row.get("address")) == requested_address
        ),
        None,
    )
    start = max(0, center - limit // 2) if center is not None else 0
    selected = instructions[start : start + limit]
    nodes = tuple(
        {
            "id": f"asm:{_address(row.get('address')) or 0:x}",
            "address": _address(row.get("address")) or 0,
            "mnemonic": str(row.get("mnemonic") or ""),
            "output": "",
            "inputs": (),
            "summary": f"{row.get('mnemonic', '')} {row.get('operands', '')}".strip(),
        }
        for row in selected
    )
    edges = tuple(
        {
            "source": nodes[index - 1]["id"],
            "target": nodes[index]["id"],
            "variable": "sequential",
        }
        for index in range(1, len(nodes))
    )
    constraints: list[dict[str, Any]] = []
    last_compare = ""
    for row in selected:
        mnemonic = str(row.get("mnemonic") or "").casefold()
        operands = str(row.get("operands") or "")
        if mnemonic in {"cmp", "test"}:
            last_compare = f"{mnemonic} {operands}"
        elif mnemonic.startswith("j") and mnemonic not in {"jmp"}:
            constraints.append(
                {
                    "address": _address(row.get("address")) or 0,
                    "target": row.get("target_address"),
                    "condition_variable": "",
                    "expression": f"{mnemonic} after {last_compare or 'unknown comparison'}",
                    "confidence": "assembly-heuristic",
                }
            )
    return DataFlowResult(
        backend="assembly-heuristic",
        selected_address=address,
        nodes=nodes,
        edges=edges,
        branch_constraints=tuple(constraints),
        truncated=(
            len(instructions) > len(selected)
            or bool(getattr(function, "rich_truncated", False))
        ),
        limitations=(
            "Ghidra P-code가 없어 명령어 순서와 CMP/TEST 분기만 표시합니다.",
            "Register·Memory 정의/사용 관계를 확정하지 않습니다.",
        ),
        direction=direction,
        anchor_status=_anchor_status(address, matched=center is not None, has_evidence=bool(instructions)),
    )
