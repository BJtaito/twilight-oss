from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Any, Iterable


@dataclass(frozen=True, slots=True)
class CrossReference:
    source: int
    target: int
    kind: str
    symbol: str
    resolved: bool
    symbol_address: int | None = None
    symbol_offset: int | None = None
    encoding: str | None = None
    forwarded_to: str | None = None

    def to_dict(self) -> dict[str, Any]:
        result = {
            "source": self.source,
            "target": self.target,
            "kind": self.kind,
            "symbol": self.symbol,
            "resolved": self.resolved,
        }
        if self.symbol_address is not None:
            result["symbol_address"] = self.symbol_address
        if self.symbol_offset is not None:
            result["symbol_offset"] = self.symbol_offset
        if self.encoding:
            result["encoding"] = self.encoding
        if self.forwarded_to:
            result["forwarded_to"] = self.forwarded_to
        return result


@dataclass(frozen=True, slots=True)
class CrossReferenceResult:
    records: tuple[CrossReference, ...]
    truncated: bool
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "records": [item.to_dict() for item in self.records],
            "truncated": self.truncated,
            "limitations": list(self.limitations),
        }


def build_cross_references(
    disassembly: dict[str, Any] | None,
    imports: Iterable[Any],
    control_flow: dict[str, Any] | None,
    exports: Iterable[Any] = (),
    strings: Iterable[Any] = (),
    *,
    max_records: int = 10_000,
) -> CrossReferenceResult:
    if not 1 <= max_records <= 100_000:
        raise ValueError("max_records must be from 1 to 100000")
    image_base = int(disassembly.get("image_base", 0)) if isinstance(disassembly, dict) else 0
    import_slots: dict[int, str] = {}
    for item in imports:
        value = item if isinstance(item, dict) else item.to_dict()
        address = image_base + int(value.get("iat_rva", 0))
        name = value.get("name") or f"ordinal-{value.get('ordinal', '?')}"
        import_slots[address] = f"{value.get('dll', '?')}!{name}"

    functions = {
        int(item.get("address", 0))
        for item in (control_flow or {}).get("function_candidates", [])
        if isinstance(item, dict)
    }
    export_symbols: dict[int, tuple[str, str | None]] = {}
    for item in exports:
        value = item if isinstance(item, dict) else item.to_dict()
        export_symbols[int(value.get("address", 0))] = (
            str(value.get("name") or f"ordinal-{value.get('ordinal', '?')}"),
            str(value.get("forwarded_to"))[:1024]
            if value.get("forwarded_to")
            else None,
        )
    string_symbols: dict[int, tuple[str, str]] = {}
    string_spans: list[tuple[int, int, str, str]] = []
    for item in strings:
        value = item if isinstance(item, dict) else item.to_dict()
        address = int(value.get("address", 0))
        symbol = str(value.get("value", ""))
        encoding = str(value.get("encoding") or "ascii").casefold()
        string_symbols[address] = (symbol, encoding)
        width = _string_width(symbol, encoding)
        if width:
            string_spans.append((address, address + width, symbol, encoding))
    string_spans = _unambiguous_spans(string_spans)
    string_starts = [item[0] for item in string_spans]
    records: list[CrossReference] = []
    seen: set[tuple[int, int, str]] = set()
    instructions = disassembly.get("instructions", []) if isinstance(disassembly, dict) else []
    for instruction in instructions:
        source = int(instruction.get("address", 0))
        targets = list(instruction.get("referenced_addresses", []))
        if instruction.get("target_address") is not None:
            targets.append(instruction["target_address"])
        for raw_target in targets[:16]:
            target = int(raw_target)
            symbol_address = None
            symbol_offset = None
            encoding = None
            forwarded_to = None
            if target in import_slots:
                kind, symbol, resolved = "import", import_slots[target], True
            elif target in export_symbols:
                symbol, forwarded_to = export_symbols[target]
                kind, resolved = "export", True
                symbol_address, symbol_offset = target, 0
            elif target in string_symbols:
                symbol, encoding = string_symbols[target]
                kind, resolved = "string", True
                symbol_address, symbol_offset = target, 0
            elif (match := _interior_string(
                target,
                string_spans,
                string_starts,
            )) is not None:
                symbol_address, _, symbol, encoding = match
                symbol_offset = target - symbol_address
                kind, resolved = "string", True
            elif target in functions:
                kind, symbol, resolved = "function", f"sub_{target:x}", True
            else:
                kind, symbol, resolved = "address", f"0x{target:x}", False
            key = (source, target, kind)
            if key in seen:
                continue
            seen.add(key)
            records.append(CrossReference(
                source,
                target,
                kind,
                symbol,
                resolved,
                symbol_address,
                symbol_offset,
                encoding,
                forwarded_to,
            ))
            if len(records) >= max_records:
                return CrossReferenceResult(tuple(records), True, _LIMITATIONS)
    return CrossReferenceResult(tuple(records), False, _LIMITATIONS)


def _string_width(value: str, encoding: str) -> int:
    try:
        if encoding == "ascii":
            return len(value.encode("ascii"))
        if encoding == "utf-16le":
            return len(value.encode("utf-16le"))
    except UnicodeError:
        return 0
    return 0


def _unambiguous_spans(
    spans: list[tuple[int, int, str, str]],
) -> list[tuple[int, int, str, str]]:
    """Keep only isolated spans so interior matches never guess across overlaps."""

    ordered = sorted(spans, key=lambda item: (item[0], item[1], item[3], item[2]))
    result: list[tuple[int, int, str, str]] = []
    group: list[tuple[int, int, str, str]] = []
    group_end = 0
    for span in ordered:
        if group and span[0] < group_end:
            group.append(span)
            group_end = max(group_end, span[1])
            continue
        if len(group) == 1:
            result.append(group[0])
        group = [span]
        group_end = span[1]
    if len(group) == 1:
        result.append(group[0])
    return result


def _interior_string(
    target: int,
    spans: list[tuple[int, int, str, str]],
    starts: list[int],
) -> tuple[int, int, str, str] | None:
    index = bisect_right(starts, target) - 1
    if index < 0:
        return None
    span = spans[index]
    offset = target - span[0]
    if not 0 < offset < span[1] - span[0]:
        return None
    if span[3] == "utf-16le" and offset % 2:
        return None
    return span


_LIMITATIONS = (
    "정적 명시 주소와 RIP-relative 참조만 색인하며 런타임 계산 주소는 포함하지 않습니다.",
    "문자열 내부 주소는 겹치지 않는 ASCII 또는 UTF-16LE 범위와 정렬이 확인될 때만 해석합니다.",
    "패킹·난독화·점프 테이블·동적 API 해석 결과는 별도 동적 분석이 필요합니다.",
)
