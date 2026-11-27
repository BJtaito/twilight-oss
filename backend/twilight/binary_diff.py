from __future__ import annotations

from dataclasses import asdict, dataclass
from difflib import SequenceMatcher
import hashlib
import re
from typing import Any, Mapping

from twilight.reverse_workspace import build_reverse_workspace


MAX_DIFF_FUNCTIONS = 5_000
MAX_DIFF_CANDIDATES_PER_FUNCTION = 256
_NUMBER = re.compile(r"(?<![A-Za-z_])(?:0x[0-9a-fA-F]+|\b\d+\b)")


@dataclass(frozen=True, slots=True)
class FunctionDiff:
    status: str
    before_address: int | None
    after_address: int | None
    before_name: str
    after_name: str
    similarity: float
    instruction_delta: int
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class BinaryDiffResult:
    status: str
    before_function_count: int
    after_function_count: int
    matched_count: int
    changed_count: int
    added_count: int
    removed_count: int
    functions: tuple[FunctionDiff, ...]
    truncated: bool
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "before_function_count": self.before_function_count,
            "after_function_count": self.after_function_count,
            "matched_count": self.matched_count,
            "changed_count": self.changed_count,
            "added_count": self.added_count,
            "removed_count": self.removed_count,
            "functions": [row.to_dict() for row in self.functions],
            "truncated": self.truncated,
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True, slots=True)
class _Fingerprint:
    function: object
    address: int
    name: str
    exact_digest: str
    mnemonic_sequence: tuple[str, ...]
    semantic_tokens: frozenset[str]


def compare_reverse_analyses(before: object, after: object) -> BinaryDiffResult:
    before_workspace = build_reverse_workspace(_primary(before))
    after_workspace = build_reverse_workspace(_primary(after))
    before_all = tuple(before_workspace.functions)
    after_all = tuple(after_workspace.functions)
    before_rows = tuple(map(_fingerprint, before_all[:MAX_DIFF_FUNCTIONS]))
    after_rows = tuple(map(_fingerprint, after_all[:MAX_DIFF_FUNCTIONS]))
    truncated = len(before_all) > len(before_rows) or len(after_all) > len(after_rows)

    unmatched_before = set(range(len(before_rows)))
    unmatched_after = set(range(len(after_rows)))
    matches: list[tuple[int, int, float, tuple[str, ...]]] = []

    exact_after: dict[str, list[int]] = {}
    for index, row in enumerate(after_rows):
        exact_after.setdefault(row.exact_digest, []).append(index)
    for before_index, row in enumerate(before_rows):
        candidates = [
            index
            for index in exact_after.get(row.exact_digest, ())
            if index in unmatched_after
        ]
        if not candidates:
            continue
        after_index = min(
            candidates,
            key=lambda index: abs(after_rows[index].address - row.address),
        )
        unmatched_before.discard(before_index)
        unmatched_after.discard(after_index)
        matches.append((before_index, after_index, 1.0, ("exact-fingerprint",)))

    after_by_name: dict[str, list[int]] = {}
    for index in unmatched_after:
        name = _stable_name(after_rows[index].name)
        if name:
            after_by_name.setdefault(name, []).append(index)
    for before_index in tuple(sorted(unmatched_before)):
        name = _stable_name(before_rows[before_index].name)
        candidates = [
            index for index in after_by_name.get(name, ()) if index in unmatched_after
        ]
        if not candidates:
            continue
        scored = [
            (_similarity(before_rows[before_index], after_rows[index]), index)
            for index in candidates[:MAX_DIFF_CANDIDATES_PER_FUNCTION]
        ]
        similarity, after_index = max(scored)
        if similarity < 0.45:
            continue
        unmatched_before.discard(before_index)
        unmatched_after.discard(after_index)
        matches.append(
            (before_index, after_index, similarity, ("stable-symbol-name",))
        )

    buckets: dict[tuple[str, int], list[int]] = {}
    for index in unmatched_after:
        row = after_rows[index]
        key = (
            row.mnemonic_sequence[0] if row.mnemonic_sequence else "",
            len(row.mnemonic_sequence) // 8,
        )
        buckets.setdefault(key, []).append(index)
    for before_index in tuple(sorted(unmatched_before)):
        row = before_rows[before_index]
        key = (
            row.mnemonic_sequence[0] if row.mnemonic_sequence else "",
            len(row.mnemonic_sequence) // 8,
        )
        candidates = [
            index for index in buckets.get(key, ()) if index in unmatched_after
        ][:MAX_DIFF_CANDIDATES_PER_FUNCTION]
        if not candidates:
            continue
        scored = [(_similarity(row, after_rows[index]), index) for index in candidates]
        similarity, after_index = max(scored)
        if similarity < 0.72:
            continue
        unmatched_before.discard(before_index)
        unmatched_after.discard(after_index)
        matches.append(
            (before_index, after_index, similarity, ("structural-similarity",))
        )

    output: list[FunctionDiff] = []
    for before_index, after_index, similarity, reasons in matches:
        before_row, after_row = before_rows[before_index], after_rows[after_index]
        status = "unchanged" if similarity >= 0.999 else "changed"
        output.append(
            FunctionDiff(
                status=status,
                before_address=before_row.address,
                after_address=after_row.address,
                before_name=before_row.name,
                after_name=after_row.name,
                similarity=round(similarity, 4),
                instruction_delta=(
                    len(after_row.mnemonic_sequence)
                    - len(before_row.mnemonic_sequence)
                ),
                reasons=reasons,
            )
        )
    for index in unmatched_before:
        row = before_rows[index]
        output.append(
            FunctionDiff(
                "removed",
                row.address,
                None,
                row.name,
                "",
                0.0,
                -len(row.mnemonic_sequence),
                ("no-bounded-match",),
            )
        )
    for index in unmatched_after:
        row = after_rows[index]
        output.append(
            FunctionDiff(
                "added",
                None,
                row.address,
                "",
                row.name,
                0.0,
                len(row.mnemonic_sequence),
                ("no-bounded-match",),
            )
        )
    priority = {"changed": 0, "added": 1, "removed": 2, "unchanged": 3}
    output.sort(
        key=lambda row: (
            priority.get(row.status, 9),
            row.after_address if row.after_address is not None else row.before_address or 0,
        )
    )
    return BinaryDiffResult(
        status="completed",
        before_function_count=len(before_all),
        after_function_count=len(after_all),
        matched_count=len(matches),
        changed_count=sum(row.status == "changed" for row in output),
        added_count=len(unmatched_after),
        removed_count=len(unmatched_before),
        functions=tuple(output),
        truncated=truncated,
        limitations=(
            "함수 Diff는 정규화된 명령어·XREF·역할 토큰의 유사도이며 소스 수준 동일성을 증명하지 않습니다.",
            "난독화·인라이닝·함수 분할/병합은 Added/Removed 또는 낮은 유사도로 나타날 수 있습니다.",
            f"각 분석은 최대 {MAX_DIFF_FUNCTIONS:,}개 함수까지만 비교합니다.",
        ),
    )


def _fingerprint(function: object) -> _Fingerprint:
    instructions = tuple(getattr(function, "instructions", ()) or ())
    mnemonic_sequence = tuple(
        str(row.get("mnemonic") or "").casefold()
        for row in instructions
        if isinstance(row, Mapping)
    )
    normalized_instructions = [
        (
            str(row.get("mnemonic") or "").casefold(),
            _NUMBER.sub("#", str(row.get("operands") or "").casefold()),
        )
        for row in instructions
        if isinstance(row, Mapping)
    ]
    semantic_tokens = {
        str(getattr(function, "role", "") or "").casefold(),
        str(getattr(function, "signature", "") or "").casefold(),
    }
    for reference in getattr(function, "references", ()) or ():
        if isinstance(reference, Mapping):
            semantic_tokens.add(str(reference.get("kind") or "").casefold())
            semantic_tokens.add(str(reference.get("symbol") or "").casefold())
    semantic_tokens.discard("")
    payload = repr((normalized_instructions, sorted(semantic_tokens))).encode()
    return _Fingerprint(
        function=function,
        address=int(getattr(function, "address", 0)),
        name=str(
            getattr(function, "display_name", "")
            or getattr(function, "name", "")
        ),
        exact_digest=hashlib.sha256(payload).hexdigest(),
        mnemonic_sequence=mnemonic_sequence,
        semantic_tokens=frozenset(semantic_tokens),
    )


def _similarity(before: _Fingerprint, after: _Fingerprint) -> float:
    sequence = SequenceMatcher(
        None, before.mnemonic_sequence, after.mnemonic_sequence, autojunk=False
    ).ratio()
    union = before.semantic_tokens | after.semantic_tokens
    semantic = (
        len(before.semantic_tokens & after.semantic_tokens) / len(union)
        if union
        else 1.0
    )
    size_ratio = (
        min(len(before.mnemonic_sequence), len(after.mnemonic_sequence))
        / max(1, len(before.mnemonic_sequence), len(after.mnemonic_sequence))
    )
    return sequence * 0.65 + semantic * 0.2 + size_ratio * 0.15


def _stable_name(value: str) -> str:
    normalized = str(value).casefold()
    if normalized.startswith(("sub_", "fun_", "unnamed_", "decoded_gap_")):
        return ""
    return normalized


def _primary(value: object) -> object:
    if isinstance(value, Mapping):
        primary = value.get("primary")
        return primary if isinstance(primary, Mapping) else value
    return getattr(value, "primary", value)
