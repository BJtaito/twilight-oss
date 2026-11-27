from __future__ import annotations

from bisect import bisect_right
from dataclasses import asdict, dataclass
from typing import Any


_RISK_SCORE = {"high": 3, "medium": 2, "low": 1}


@dataclass(frozen=True, slots=True)
class ReviewItem:
    source: int
    target: int
    symbol_address: int
    symbol_offset: int
    encoding: str
    function: int | None
    block_id: str | None
    category: str
    risk: str
    score: int
    value: str
    reason: str
    uncertainty: str


@dataclass(frozen=True, slots=True)
class ReviewQueueResult:
    items: tuple[ReviewItem, ...]
    truncated: bool
    limitations: tuple[str, ...]
    total_items: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_version": "2.0",
            "items": [asdict(item) for item in self.items],
            "total_items": self.total_items,
            "rendered_items": len(self.items),
            "truncated": self.truncated,
            "limitations": list(self.limitations),
        }


def build_review_queue(
    cross_references: dict[str, Any] | None,
    string_analysis: dict[str, Any] | None,
    control_flow: dict[str, Any] | None,
    *,
    max_items: int = 5_000,
) -> ReviewQueueResult:
    if not 1 <= max_items <= 50_000:
        raise ValueError("max_items must be from 1 to 50000")
    insights = {
        int(item.get("address", 0)): item
        for item in (string_analysis or {}).get("insights", [])
        if isinstance(item, dict)
    }
    function_ranges = _function_ranges(control_flow)
    function_starts = [item[0] for item in function_ranges]
    blocks = sorted(
        (
            item
            for item in (control_flow or {}).get("basic_blocks", [])
            if isinstance(item, dict)
        ),
        key=lambda item: (
            int(item.get("start", 0)),
            int(item.get("end", 0)),
            str(item.get("id") or ""),
        ),
    )
    block_starts = [int(item.get("start", 0)) for item in blocks]
    queue: list[ReviewItem] = []
    seen: set[tuple[int, int, int]] = set()
    for xref in (cross_references or {}).get("records", []):
        if not isinstance(xref, dict) or xref.get("kind") != "string":
            continue
        source = int(xref.get("source", 0))
        target = int(xref.get("target", 0))
        symbol_address = (
            int(xref["symbol_address"])
            if isinstance(xref.get("symbol_address"), int)
            else target
        )
        symbol_offset = (
            int(xref["symbol_offset"])
            if isinstance(xref.get("symbol_offset"), int)
            and int(xref["symbol_offset"]) >= 0
            else max(0, target - symbol_address)
        )
        insight = insights.get(symbol_address) or insights.get(target)
        key = (source, target, symbol_address)
        if insight is None or key in seen:
            continue
        seen.add(key)
        risk = str(insight.get("risk", "low")).casefold()
        base = _RISK_SCORE.get(risk, 1)
        block = _block_for_address(source, blocks, block_starts)
        function = (
            int(block["function_address"])
            if block is not None
            and isinstance(block.get("function_address"), int)
            else _function_for_address(source, function_ranges, function_starts)
        )
        score = base * 10 + (2 if function is not None else 0) + (1 if block else 0)
        queue.append(
            ReviewItem(
                source=source,
                target=target,
                symbol_address=symbol_address,
                symbol_offset=symbol_offset,
                encoding=str(xref.get("encoding") or "")[:32],
                function=function,
                block_id=str(block.get("id")) if block else None,
                category=str(insight.get("category", "string")),
                risk=risk,
                score=score,
                value=str(insight.get("value", "")),
                reason=str(insight.get("interpretation", "")),
                uncertainty=str(insight.get("uncertainty", "")),
            )
        )
    queue.sort(key=lambda item: (-item.score, item.source, item.target))
    total_items = len(queue)
    return ReviewQueueResult(
        tuple(queue[:max_items]),
        total_items > max_items,
        _LIMITATIONS,
        total_items,
    )


def _function_ranges(
    control_flow: dict[str, Any] | None,
) -> list[tuple[int, int | None]]:
    candidates = sorted(
        (
            item
            for item in (control_flow or {}).get("function_candidates", [])
            if isinstance(item, dict)
        ),
        key=lambda item: int(item.get("address", 0)),
    )
    result: list[tuple[int, int | None]] = []
    for index, item in enumerate(candidates):
        start = int(item.get("address", 0))
        explicit_end = item.get("end")
        end = int(explicit_end) if isinstance(explicit_end, int) else None
        if end is None or end <= start:
            end = (
                int(candidates[index + 1].get("address", 0))
                if index + 1 < len(candidates)
                else None
            )
        result.append((start, end))
    return result


def _function_for_address(
    address: int,
    ranges: list[tuple[int, int | None]],
    starts: list[int],
) -> int | None:
    index = bisect_right(starts, address) - 1
    if index < 0:
        return None
    start, end = ranges[index]
    return start if end is None or address < end else None


def _block_for_address(
    address: int,
    blocks: list[dict[str, Any]],
    starts: list[int],
) -> dict[str, Any] | None:
    index = bisect_right(starts, address) - 1
    if index < 0:
        return None
    block = blocks[index]
    return (
        block
        if int(block.get("start", 0))
        <= address
        < int(block.get("end", -1))
        else None
    )


_LIMITATIONS = (
    "Review Queue 점수는 조사 순서 제안이며 악성도·취약점 심각도 점수가 아닙니다.",
    "함수 경계와 문자열 참조는 제한된 정적 디스어셈블 결과에 의존합니다.",
    "문자열 내부 XREF는 XREF Evidence가 보존한 비모호 Symbol 주소만 사용합니다.",
)
