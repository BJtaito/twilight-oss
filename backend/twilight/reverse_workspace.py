from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Any, Mapping


@dataclass(frozen=True, slots=True)
class ReverseFunction:
    address: int
    end: int
    name: str
    display_name: str
    role: str
    confidence: str
    instructions: tuple[dict[str, Any], ...]
    references: tuple[dict[str, Any], ...]
    callers: int
    callees: int
    review_score: int
    review_reasons: tuple[str, ...]
    decompiler_backend: str
    decompiler_status: str
    decompiler_name: str
    signature: str
    decompiled_code: str
    decompiler_error: str
    low_value: bool
    parameters: tuple[dict[str, Any], ...]
    locals: tuple[dict[str, Any], ...]
    stack_frame: dict[str, Any]
    pcode: tuple[dict[str, Any], ...]
    decompiler_lines: tuple[dict[str, Any], ...]
    jump_tables: tuple[dict[str, Any], ...]
    caller_functions: tuple[dict[str, Any], ...]
    callee_functions: tuple[dict[str, Any], ...]
    rich_truncated: bool


@dataclass(frozen=True, slots=True)
class ReverseWorkspace:
    functions: tuple[ReverseFunction, ...]
    decoded_instruction_count: int
    decoded_function_count: int
    total_function_count: int
    decompiled_function_count: int
    rich_function_count: int
    pcode_operation_count: int
    decompilation_status: str
    decompilation_message: str
    truncated: bool
    limitations: tuple[str, ...]


def build_reverse_workspace(primary: object) -> ReverseWorkspace:
    """Build a function-oriented view over the bounded static PE evidence.

    This is deliberately a presentation index. It does not invent instructions or
    claim decompiler-level semantics when the bounded decoder did not cover a range.
    """

    disassembly = _document(primary, "disassembly")
    control_flow = _document(primary, "control_flow")
    cross_references = _document(primary, "cross_references")
    review_queue = _document(primary, "review_queue")
    decompilation = _document(primary, "decompilation")
    instructions = sorted(
        (item for item in disassembly.get("instructions", []) if isinstance(item, dict)),
        key=lambda item: int(item.get("address", 0)),
    )
    candidates = sorted(
        (
            item
            for item in control_flow.get("function_candidates", [])
            if isinstance(item, dict) and int(item.get("address", 0)) > 0
        ),
        key=lambda item: int(item.get("address", 0)),
    )
    decompiled_by_address = {
        int(item.get("address", 0)): item
        for item in decompilation.get("functions", [])
        if isinstance(item, dict) and int(item.get("address", 0)) > 0
    }
    candidate_addresses = {int(item.get("address", 0)) for item in candidates}
    for address, item in decompiled_by_address.items():
        if address in candidate_addresses:
            continue
        candidates.append(
            {
                "address": address,
                "end": int(item.get("end", address + 1)),
                "name": str(item.get("name") or f"sub_{address:x}"),
                "confidence": "high",
                "sources": ["ghidra-function"],
            }
        )
    candidates.sort(key=lambda item: int(item.get("address", 0)))
    if not candidates and instructions:
        start = int(disassembly.get("entry_point") or instructions[0].get("address", 0))
        candidates = [{"address": start, "name": f"sub_{start:x}", "confidence": "low"}]

    starts = [int(item.get("address", 0)) for item in candidates]
    instruction_groups: list[list[dict[str, Any]]] = [[] for _ in candidates]
    xref_groups: list[list[dict[str, Any]]] = [[] for _ in candidates]
    ends = [_function_end(candidates, index, instructions) for index in range(len(candidates))]
    for index, start in enumerate(starts):
        rich_end = decompiled_by_address.get(start, {}).get("end")
        if isinstance(rich_end, int) and rich_end > start:
            ends[index] = max(ends[index], rich_end)
            if index + 1 < len(starts):
                ends[index] = min(ends[index], starts[index + 1])

    for instruction in instructions:
        address = int(instruction.get("address", 0))
        index = bisect_right(starts, address) - 1
        if index >= 0 and address < ends[index]:
            instruction_groups[index].append(instruction)

    records = [
        item
        for item in cross_references.get("records", [])
        if isinstance(item, dict)
    ]
    callers_by_target: dict[int, set[int]] = {}
    callees_by_source: dict[int, set[int]] = {}
    for record in records:
        source = int(record.get("source", 0))
        index = bisect_right(starts, source) - 1
        if index < 0 or source >= ends[index]:
            continue
        xref_groups[index].append(record)
        if record.get("kind") == "function":
            target = int(record.get("target", 0))
            callers_by_target.setdefault(target, set()).add(starts[index])
            callees_by_source.setdefault(starts[index], set()).add(target)

    review_by_function: dict[int, list[dict[str, Any]]] = {}
    for item in review_queue.get("items", []):
        if not isinstance(item, dict) or item.get("function") is None:
            continue
        review_by_function.setdefault(int(item["function"]), []).append(item)

    entry_point = int(disassembly.get("entry_point", 0))
    candidate_names = {
        int(item.get("address", 0)): str(
            decompiled_by_address.get(int(item.get("address", 0)), {}).get("name")
            or item.get("name")
            or f"sub_{int(item.get('address', 0)):x}"
        )
        for item in candidates
    }
    functions: list[ReverseFunction] = []
    for index, candidate in enumerate(candidates):
        address = starts[index]
        decompiled = decompiled_by_address.get(address, {})
        function_instructions = _merge_instructions(
            instruction_groups[index],
            decompiled.get("instructions", ()),
        )
        references = _merge_references(
            xref_groups[index],
            decompiled.get("references", ()),
            candidate_names,
        )
        caller_functions = _function_links(decompiled.get("callers", ()))
        callee_functions = _function_links(decompiled.get("callees", ()))
        caller_addresses = set(callers_by_target.get(address, set()))
        caller_addresses.update(
            int(item["address"])
            for item in caller_functions
            if isinstance(item.get("address"), int)
        )
        callee_addresses = set(callees_by_source.get(address, set()))
        callee_addresses.update(
            int(item["address"])
            for item in callee_functions
            if isinstance(item.get("address"), int)
        )
        score, reasons = _review_priority(
            candidate,
            references,
            review_by_function.get(address, []),
            entry_point=entry_point,
            decoded=bool(function_instructions),
        )
        name = str(candidate.get("name") or f"sub_{address:x}")
        decompiler_name = str(decompiled.get("name") or "")
        recommended_name = str(candidate.get("recommended_name") or "")
        display_name = (
            decompiler_name
            if decompiler_name and not _looks_generated(decompiler_name)
            else recommended_name or decompiler_name or name
        )
        functions.append(
            ReverseFunction(
                address=address,
                end=ends[index],
                name=name,
                display_name=display_name,
                role=str(candidate.get("role") or ""),
                confidence=str(
                    candidate.get("role_confidence")
                    or candidate.get("confidence")
                    or "low"
                ),
                instructions=tuple(function_instructions),
                references=tuple(references),
                callers=len(caller_addresses),
                callees=len(callee_addresses),
                review_score=score,
                review_reasons=reasons,
                decompiler_backend=(
                    str(decompilation.get("backend") or "ghidra-headless")
                    if decompiled
                    else ""
                ),
                decompiler_status=str(decompiled.get("status") or "not_requested"),
                decompiler_name=decompiler_name,
                signature=str(decompiled.get("signature") or ""),
                decompiled_code=str(decompiled.get("code") or ""),
                decompiler_error=str(decompiled.get("error") or ""),
                low_value=_is_low_value_function(
                    name=name,
                    candidate=candidate,
                    instructions=function_instructions,
                    references=references,
                    callers=len(caller_addresses),
                    callees=len(callee_addresses),
                    review_score=score,
                    decompiled=bool(decompiled.get("code")),
                ),
                parameters=_dict_rows(decompiled.get("parameters", ())),
                locals=_dict_rows(decompiled.get("locals", ())),
                stack_frame=(
                    dict(decompiled.get("stack_frame", {}))
                    if isinstance(decompiled.get("stack_frame"), dict)
                    else {}
                ),
                pcode=_dict_rows(decompiled.get("pcode", ())),
                decompiler_lines=_dict_rows(
                    decompiled.get("decompiler_lines", ())
                ),
                jump_tables=_dict_rows(decompiled.get("jump_tables", ())),
                caller_functions=caller_functions,
                callee_functions=callee_functions,
                rich_truncated=bool(decompiled.get("rich_truncated")),
            )
        )
    functions.sort(key=lambda item: (-item.review_score, item.address))
    decoded_functions = sum(bool(item.instructions) for item in functions)
    return ReverseWorkspace(
        functions=tuple(functions),
        decoded_instruction_count=len(
            {
                int(row.get("address", 0))
                for function in functions
                for row in function.instructions
            }
        ),
        decoded_function_count=decoded_functions,
        total_function_count=len(functions),
        decompiled_function_count=sum(bool(item.decompiled_code) for item in functions),
        rich_function_count=sum(
            bool(
                item.parameters
                or item.locals
                or item.pcode
                or item.decompiler_lines
                or (item.instructions and item.decompiler_backend)
            )
            for item in functions
        ),
        pcode_operation_count=sum(len(item.pcode) for item in functions),
        decompilation_status=str(decompilation.get("status") or "not_requested"),
        decompilation_message=str(decompilation.get("message") or ""),
        truncated=bool(disassembly.get("truncated")),
        limitations=(
            "Ghidra 실제 C 의사코드가 없는 함수에만 Capstone 기반 정적 근사를 표시합니다.",
            "Ghidra 의사코드도 타입·변수명·간접 흐름을 잘못 복원할 수 있어 Assembly 검증이 필요합니다.",
            "P-code Data Flow와 Stack/Variable 표시는 자동 복원된 정적 모델이며 소스 수준 의미를 증명하지 않습니다.",
            "디코딩 범위 밖 함수는 .pdata 후보로 표시되지만 Assembly와 의사코드가 비어 있을 수 있습니다.",
        ),
    )


def _dict_rows(value: object) -> tuple[dict[str, Any], ...]:
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(dict(item) for item in value if isinstance(item, dict))


def _function_links(value: object) -> tuple[dict[str, Any], ...]:
    rows = _dict_rows(value)
    unique: dict[int, dict[str, Any]] = {}
    for row in rows:
        address = row.get("address")
        if isinstance(address, int) and address >= 0:
            unique.setdefault(address, row)
    return tuple(unique[address] for address in sorted(unique))


def _merge_instructions(
    static_rows: list[dict[str, Any]],
    ghidra_value: object,
) -> list[dict[str, Any]]:
    """Merge two disassemblers without presenting duplicate instructions."""

    merged: dict[int, dict[str, Any]] = {
        int(row.get("address", 0)): dict(row)
        for row in static_rows
        if isinstance(row.get("address"), int)
    }
    for row in _dict_rows(ghidra_value):
        address = row.get("address")
        if not isinstance(address, int):
            continue
        combined = dict(merged.get(address, {}))
        combined.update(row)
        combined["instruction_source"] = (
            "capstone+ghidra" if address in merged else "ghidra"
        )
        flows = tuple(
            item for item in row.get("flows", ()) if isinstance(item, int)
        )
        if not isinstance(combined.get("target_address"), int) and flows:
            combined["target_address"] = flows[0]
        if combined.get("target_address") is not None and not combined.get(
            "target_kind"
        ):
            combined["target_kind"] = (
                "indirect" if row.get("computed") else "direct"
            )
        merged[address] = combined
    return [merged[address] for address in sorted(merged)]


def _merge_references(
    static_rows: list[dict[str, Any]],
    ghidra_value: object,
    function_names: Mapping[int, str],
) -> list[dict[str, Any]]:
    merged: dict[tuple[int, int], dict[str, Any]] = {}
    for row in static_rows:
        source = row.get("source")
        target = row.get("target")
        if isinstance(source, int) and isinstance(target, int):
            merged[(source, target)] = dict(row)
    for raw in _dict_rows(ghidra_value):
        source = raw.get("source")
        target = raw.get("target")
        if not isinstance(source, int) or not isinstance(target, int):
            continue
        kind = (
            "function"
            if raw.get("call")
            else "data"
            if raw.get("data")
            else "branch"
            if raw.get("jump")
            else "reference"
        )
        key = (source, target)
        row = dict(raw)
        row["kind"] = str(merged.get(key, {}).get("kind") or kind)
        row["symbol"] = str(
            merged.get(key, {}).get("symbol")
            or function_names.get(target, "")
        )
        row["resolved"] = bool(
            merged.get(key, {}).get("resolved") or target in function_names
        )
        row["reference_source"] = (
            "static+ghidra" if key in merged else "ghidra"
        )
        combined = dict(merged.get(key, {}))
        combined.update(row)
        merged[key] = combined
    return [merged[key] for key in sorted(merged)]


def render_pseudocode(function: ReverseFunction) -> str:
    if function.decompiled_code:
        return (
            "/* TWILIGHT actual decompiler output: Ghidra Headless\n"
            " * 자동 복원된 타입·변수·제어 흐름은 반드시 Assembly와 함께 검증하세요.\n"
            f" * range: 0x{function.address:x} - 0x{function.end:x}\n"
            f" * signature: {function.signature or 'unavailable'}\n"
            " */\n"
            f"{function.decompiled_code.rstrip()}\n"
        )
    header = (
        "/* TWILIGHT static pseudocode approximation\n"
        " * 함수 의미·타입을 확정하지 않습니다. 반드시 Assembly와 함께 검증하세요.\n"
        f" * range: 0x{function.address:x} - 0x{function.end:x}\n"
        " */\n"
    )
    if not function.instructions:
        detail = f"; {function.decompiler_error}" if function.decompiler_error else ""
        return (
            header
            + f"void {function.display_name}(void) {{\n"
            + f"    /* decoded instructions unavailable{detail} */\n"
            + "}\n"
        )

    symbols = {
        int(item.get("source", 0)): str(item.get("symbol") or "")
        for item in function.references
        if item.get("resolved")
    }
    lines = [header, f"void {function.display_name}(void) {{"]
    last_condition = "condition"
    for item in function.instructions:
        address = int(item.get("address", 0))
        mnemonic = str(item.get("mnemonic", "")).lower()
        operands = str(item.get("operands", ""))
        target = item.get("target_address")
        statement, last_condition = _lift_instruction(
            mnemonic,
            operands,
            int(target) if isinstance(target, int) else None,
            symbols.get(address),
            last_condition,
        )
        if statement:
            lines.append(f"    {statement:<58} // 0x{address:x}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _document(primary: object, name: str) -> dict[str, Any]:
    if isinstance(primary, Mapping):
        value = primary.get(name)
    else:
        value = getattr(primary, name, None)
    return value if isinstance(value, dict) else {}


def _looks_generated(name: str) -> bool:
    lowered = name.casefold()
    return lowered.startswith(("fun_", "sub_", "thunk_fun_", "unnamed_"))


def _is_low_value_function(
    *,
    name: str,
    candidate: Mapping[str, Any],
    instructions: list[dict[str, Any]],
    references: list[dict[str, Any]],
    callers: int,
    callees: int,
    review_score: int,
    decompiled: bool,
) -> bool:
    """Classify padding and weak gap-decoding candidates for the default GUI view.

    Nothing is removed from Evidence.  The GUI can reveal these rows explicitly or
    through search, but they should not crowd out functions with actual analysis
    signals in the normal IDA-like workspace.
    """

    if (
        decompiled
        or candidate.get("role")
        or candidate.get("recommended_name")
        or review_score >= 10
        or references
        or callers
        or callees
    ):
        return False
    if not instructions:
        return True
    normalized_name = name.casefold()
    mnemonics = [str(item.get("mnemonic") or "").casefold() for item in instructions]
    padding = {"", "int3", "nop", "ud2", "invalid", "db"}
    if normalized_name.startswith("decoded_gap_"):
        return True
    if all(mnemonic in padding for mnemonic in mnemonics):
        return True
    meaningful = sum(mnemonic not in padding for mnemonic in mnemonics)
    return meaningful < 3


def _function_end(
    candidates: list[dict[str, Any]],
    index: int,
    instructions: list[dict[str, Any]],
) -> int:
    start = int(candidates[index].get("address", 0))
    explicit = candidates[index].get("end")
    if isinstance(explicit, int) and explicit > start:
        return explicit
    if index + 1 < len(candidates):
        return int(candidates[index + 1].get("address", start + 1))
    if instructions:
        last = instructions[-1]
        return max(start + 1, int(last.get("address", start)) + int(last.get("size", 1)))
    return start + 1


def _review_priority(
    candidate: dict[str, Any],
    references: list[dict[str, Any]],
    review_items: list[dict[str, Any]],
    *,
    entry_point: int,
    decoded: bool,
) -> tuple[int, tuple[str, ...]]:
    score = 0
    reasons: list[str] = []
    address = int(candidate.get("address", 0))
    sources = {str(item) for item in candidate.get("sources", [])}
    if address == entry_point or "entry-point" in sources:
        score += 50
        reasons.append("Entry Point")
    if "tls-callback" in sources:
        score += 45
        reasons.append("TLS Callback")
    if candidate.get("role"):
        score += 18
        reasons.append(f"역할 후보: {candidate['role']}")
    if review_items:
        points = min(40, max(int(item.get("score", 0)) for item in review_items))
        score += points
        reasons.append(f"Review Queue {len(review_items)}건")

    symbols = [str(item.get("symbol", "")) for item in references]
    compare_symbols = (
        "strcmp", "strncmp", "memcmp", "crypt", "scanf", "readfile",
        "getdlgitemtext", "getcommandline", "isdebuggerpresent",
    )
    matched = sorted(
        {symbol for symbol in symbols if any(needle in symbol.casefold() for needle in compare_symbols)}
    )
    if matched:
        score += min(30, 10 + len(matched) * 4)
        reasons.append("입력·비교·검증 API 참조")
    interesting = (
        "flag", "password", "correct", "wrong", "success", "failed",
        "input", "secret", "key", "xor", "debugger",
    )
    string_hits = sorted(
        {
            symbol[:80]
            for item, symbol in zip(references, symbols)
            if item.get("kind") == "string"
            and any(needle in symbol.casefold() for needle in interesting)
        }
    )
    if string_hits:
        score += min(30, 12 + len(string_hits) * 4)
        reasons.append("CTF 검증 문자열 후보")
    if decoded:
        score += 2
    return score, tuple(reasons or ("일반 함수 후보",))


def _lift_instruction(
    mnemonic: str,
    operands: str,
    target: int | None,
    symbol: str | None,
    last_condition: str,
) -> tuple[str, str]:
    left, right = _split_operands(operands)
    if mnemonic in {"cmp", "test"}:
        condition = f"{left} compared_with {right}" if mnemonic == "cmp" else f"({left} & {right})"
        return f"/* {condition} */", condition
    if mnemonic in {"je", "jz", "jne", "jnz", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle"}:
        relation = {
            "je": "equal", "jz": "zero", "jne": "not_equal", "jnz": "not_zero",
            "ja": "above", "jae": "above_or_equal", "jb": "below", "jbe": "below_or_equal",
            "jg": "greater", "jge": "greater_or_equal", "jl": "less", "jle": "less_or_equal",
        }[mnemonic]
        destination = f"loc_{target:x}" if target is not None else operands
        return f"if ({relation}({last_condition})) goto {destination};", last_condition
    if mnemonic.startswith("j") or mnemonic.startswith("loop"):
        destination = f"loc_{target:x}" if target is not None else operands
        return f"goto {destination}; /* {mnemonic} */", last_condition
    if mnemonic.startswith("call"):
        if symbol:
            call_name = symbol.replace("!", "_")
        elif target is not None:
            call_name = f"sub_{target:x}"
        else:
            call_name = f"indirect_call({operands})"
            return f"{call_name};", last_condition
        return f"{call_name}();", last_condition
    if mnemonic.startswith("ret"):
        return "return;", last_condition
    if mnemonic == "mov" and right:
        return f"{left} = {right};", last_condition
    if mnemonic == "lea" and right:
        return f"{left} = address_of({right});", last_condition
    if mnemonic == "xor" and left and left == right:
        return f"{left} = 0;", last_condition
    operators = {"add": "+=", "sub": "-=", "and": "&=", "or": "|=", "xor": "^=", "imul": "*=", "shl": "<<=", "shr": ">>="}
    if mnemonic in operators and right:
        return f"{left} {operators[mnemonic]} {right};", last_condition
    if mnemonic in {"inc", "dec"}:
        return f"{left}{'++' if mnemonic == 'inc' else '--'};", last_condition
    if mnemonic == "push":
        return f"push({left});", last_condition
    if mnemonic == "pop":
        return f"{left} = pop();", last_condition
    if mnemonic in {"nop", "endbr64"}:
        return "", last_condition
    rendered = f"{mnemonic} {operands}".strip()
    return f"/* {rendered} */", last_condition


def _split_operands(operands: str) -> tuple[str, str]:
    depth = 0
    for index, character in enumerate(operands):
        if character in "[({":
            depth += 1
        elif character in "])}":
            depth = max(0, depth - 1)
        elif character == "," and depth == 0:
            return operands[:index].strip(), operands[index + 1 :].strip()
    return operands.strip(), ""
