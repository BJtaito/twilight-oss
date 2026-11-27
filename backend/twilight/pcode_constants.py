"""Bounded folding of literal-only, fixed-width P-code integer expressions.

No memory, target, solver, or dynamically compiled code is consulted. Operation
sizes follow Ghidra's P-Code Operation Reference; unknown is a first-class result.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Mapping


MAX_CONSTANT_BITS = 512
MAX_CONSTANT_NODES = 64
MAX_CONSTANT_DEPTH = 8
_UNARY = {"COPY", "CAST", "INT_ZEXT", "INT_SEXT", "INT_NEGATE", "INT_2COMP",
          "BOOL_NEGATE", "POPCOUNT", "LZCOUNT"}
_ARITHMETIC = {"INT_ADD", "INT_SUB", "INT_MULT", "INT_AND", "INT_OR", "INT_XOR",
               "INT_DIV", "INT_REM", "INT_SDIV", "INT_SREM"}
_COMPARISONS = {"INT_EQUAL", "INT_NOTEQUAL", "INT_LESS", "INT_LESSEQUAL",
                "INT_SLESS", "INT_SLESSEQUAL", "INT_CARRY", "INT_SCARRY", "INT_SBORROW"}
_SHIFTS = {"INT_LEFT", "INT_RIGHT", "INT_SRIGHT"}
_BOOLEANS = {"BOOL_AND", "BOOL_OR", "BOOL_XOR"}
_SUPPORTED = _UNARY | _ARITHMETIC | _COMPARISONS | _SHIFTS | _BOOLEANS | {"PIECE", "SUBPIECE"}


@dataclass(frozen=True, slots=True)
class ConstantEvaluation:
    bits: int | None
    value: int | None = None
    reason: str = ""
    truncated: bool = False

    def to_dict(self) -> dict[str, object]:
        known = self.value is not None and self.bits is not None
        return {
            "status": "constant" if known else "unknown",
            "bits": self.bits,
            "hex": f"0x{self.value:0{self.bits // 4}x}" if known else None,
            # Decimal strings preserve all bits in JSON consumers using IEEE-754.
            "unsigned_decimal": str(self.value) if known else None,
            "signed_decimal": str(_signed(self.value, self.bits)) if known else None,
            "reason": self.reason,
            "truncated": self.truncated,
        }


def evaluate_pcode_constant(
    value: object,
    *,
    definition: Callable[[dict], Mapping | None],
    ambiguous: set[str] | frozenset[str] = frozenset(),
) -> ConstantEvaluation:
    remaining = [MAX_CONSTANT_NODES]

    def visit(current, depth=0, active=frozenset()):
        bits = value_bits(current)
        if remaining[0] <= 0 or depth >= MAX_CONSTANT_DEPTH:
            return ConstantEvaluation(bits, reason="constant expansion budget reached", truncated=True)
        remaining[0] -= 1
        if not isinstance(current, dict):
            return ConstantEvaluation(bits, reason="operation has no value output")
        if bits is None:
            return ConstantEvaluation(None, reason="missing or unsupported value width")
        if current.get("constant") is not None and not isinstance(current["constant"], bool):
            return ConstantEvaluation(bits, reason="invalid constant flag")
        if current.get("input") is not None and not isinstance(current["input"], bool):
            return ConstantEvaluation(bits, reason="invalid input flag")
        identifier = str(current.get("id") or current.get("name") or "")
        if identifier in ambiguous:
            return ConstantEvaluation(bits, reason="ambiguous variable definition")
        if current.get("constant") is True:
            if current.get("input") is True or current.get("defining_op") is not None:
                return ConstantEvaluation(bits, reason="literal constant has inconsistent definition metadata")
            integer = _integer(current.get("offset"))
            if integer is None:
                return ConstantEvaluation(bits, reason="invalid integer constant")
            return ConstantEvaluation(bits, integer & ((1 << bits) - 1))
        if current.get("input") is True:
            return ConstantEvaluation(bits, reason="function input is not a literal constant")
        if identifier in active:
            return ConstantEvaluation(bits, reason="cyclic value requires path reasoning")
        row = definition(current)
        if not isinstance(row, Mapping):
            return ConstantEvaluation(bits, reason="definition is missing or inconsistent")
        mnemonic = str(row.get("mnemonic") or "").upper()[:64]
        if mnemonic not in _SUPPORTED:
            return ConstantEvaluation(bits, reason=f"unsupported constant operation: {mnemonic}")
        inputs = row.get("inputs")
        arity = 1 if mnemonic in _UNARY else 2
        if (not isinstance(inputs, (list, tuple)) or len(inputs) != arity
                or not all(isinstance(item, dict) for item in inputs)
                or value_bits(row.get("output")) != bits):
            return ConstantEvaluation(bits, reason="invalid operation shape or output width")
        values = [visit(item, depth + 1, active | {identifier}) for item in inputs]
        unknown = next((item for item in values if item.value is None), None)
        if unknown is not None:
            return ConstantEvaluation(bits, reason=unknown.reason,
                                      truncated=any(item.truncated for item in values))
        result = _apply(mnemonic, bits, values, inputs)
        if isinstance(result, str):
            return ConstantEvaluation(bits, reason=result)
        return ConstantEvaluation(bits, result & ((1 << bits) - 1))

    return visit(value)


def value_bits(value: object) -> int | None:
    size = value.get("size") if isinstance(value, Mapping) else None
    if isinstance(size, int) and not isinstance(size, bool) and 0 < size <= MAX_CONSTANT_BITS // 8:
        return size * 8
    return None


def _integer(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value.bit_length() <= MAX_CONSTANT_BITS * 2 else None
    if isinstance(value, str) and len(value) <= 160:
        try:
            return int(value, 16 if value.lower().startswith(("0x", "-0x")) else 10)
        except ValueError:
            pass
    return None


def _signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def _apply(op: str, bits: int, values: list[ConstantEvaluation], inputs) -> int | str:
    a, width = values[0].value, values[0].bits
    b = values[1].value if len(values) > 1 else None
    other_width = values[1].bits if len(values) > 1 else None
    invalid = "operand widths do not match the P-code operation"
    if op in {"COPY", "CAST", "INT_NEGATE", "INT_2COMP"}:
        if width != bits:
            return invalid
        return ~a if op == "INT_NEGATE" else -a if op == "INT_2COMP" else a
    if op in {"INT_ZEXT", "INT_SEXT"}:
        if bits <= width:
            return invalid
        return _signed(a, width) if op == "INT_SEXT" else a
    if op == "PIECE":
        return (a << other_width) | b if width + other_width == bits else invalid
    if op == "SUBPIECE":
        if inputs[1].get("constant") is not True or b * 8 + bits > width:
            return "SUBPIECE requires a literal byte offset and a fully contained result"
        return a >> (b * 8)
    if op in {"POPCOUNT", "LZCOUNT"}:
        count = a.bit_count() if op == "POPCOUNT" else width - a.bit_length()
        return count if count.bit_length() <= bits else "bit count does not fit output width"
    if op in _BOOLEANS or op == "BOOL_NEGATE":
        if bits != 8 or width != 8 or (b is not None and other_width != 8):
            return invalid
        if a not in {0, 1} or (b is not None and b not in {0, 1}):
            return "boolean operands are not canonical 0/1 values"
        return int(not a) if op == "BOOL_NEGATE" else (a & b) if op == "BOOL_AND" else (a | b) if op == "BOOL_OR" else (a ^ b)
    if op in _SHIFTS:
        if width != bits:
            return invalid
        if b >= bits:
            return -1 if op == "INT_SRIGHT" and _signed(a, width) < 0 else 0
        return a << b if op == "INT_LEFT" else _signed(a, width) >> b if op == "INT_SRIGHT" else a >> b
    if op in _COMPARISONS:
        if bits != 8 or width != other_width:
            return invalid
        sa, sb = _signed(a, width), _signed(b, width)
        if op == "INT_EQUAL":
            return int(a == b)
        if op == "INT_NOTEQUAL":
            return int(a != b)
        if op == "INT_LESS":
            return int(a < b)
        if op == "INT_LESSEQUAL":
            return int(a <= b)
        if op == "INT_SLESS":
            return int(sa < sb)
        if op == "INT_SLESSEQUAL":
            return int(sa <= sb)
        if op == "INT_CARRY":
            return int(a + b >= 1 << width)
        total = sa - sb if op == "INT_SBORROW" else sa + sb
        return int(not -(1 << (width - 1)) <= total < 1 << (width - 1))
    if op in _ARITHMETIC:
        if width != bits or other_width != bits:
            return invalid
        if op == "INT_ADD":
            return a + b
        if op == "INT_SUB":
            return a - b
        if op == "INT_MULT":
            return a * b
        if op == "INT_AND":
            return a & b
        if op == "INT_OR":
            return a | b
        if op == "INT_XOR":
            return a ^ b
        if b == 0:
            return "division by zero is not folded"
        if op in {"INT_DIV", "INT_REM"}:
            return a // b if op == "INT_DIV" else a % b
        sa, sb = _signed(a, bits), _signed(b, bits)
        if sa == -(1 << (bits - 1)) and sb == -1:
            return "signed division overflow is not folded"
        quotient = abs(sa) // abs(sb)
        if (sa < 0) != (sb < 0):
            quotient = -quotient
        return quotient if op == "INT_SDIV" else sa - quotient * sb
    return f"unsupported constant operation: {op}"
