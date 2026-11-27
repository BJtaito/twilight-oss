from __future__ import annotations

from bisect import bisect_right
from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class FunctionRole:
    address: int
    end: int
    role: str
    recommended_name: str
    confidence: str
    score: int
    evidence: tuple[str, ...]
    uncertainty: str


@dataclass(frozen=True, slots=True)
class FunctionRoleResult:
    roles: tuple[FunctionRole, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "roles": [asdict(item) for item in self.roles],
            "limitations": list(self.limitations),
        }


def analyze_function_roles(
    control_flow: dict[str, Any] | None,
    cross_references: dict[str, Any] | None,
    string_analysis: dict[str, Any] | None,
) -> FunctionRoleResult:
    functions = [
        item for item in (control_flow or {}).get("function_candidates", [])
        if isinstance(item, dict) and item.get("end") is not None
    ]
    insights = {
        int(item.get("address", 0)): item
        for item in (string_analysis or {}).get("insights", [])
        if isinstance(item, dict)
    }
    xrefs = [
        item for item in (cross_references or {}).get("records", [])
        if isinstance(item, dict)
    ]
    functions.sort(key=lambda item: int(item.get("address", 0)))
    starts = [int(item.get("address", 0)) for item in functions]
    grouped: list[list[dict[str, Any]]] = [[] for _ in functions]
    for xref in xrefs:
        source = int(xref.get("source", 0))
        index = bisect_right(starts, source) - 1
        if index >= 0 and source < int(functions[index].get("end", 0)):
            grouped[index].append(xref)

    roles: list[FunctionRole] = []
    for index, function in enumerate(functions):
        start, end = int(function.get("address", 0)), int(function.get("end", 0))
        scores: dict[str, int] = {}
        evidence: dict[str, set[str]] = {}
        for xref in grouped[index]:
            if xref.get("kind") == "import":
                role = _api_role(str(xref.get("symbol", "")))
                if role:
                    _add(scores, evidence, role, 3, f"API {xref.get('symbol', '')}")
            elif xref.get("kind") == "string":
                insight = insights.get(int(xref.get("target", 0)))
                if insight:
                    role = _string_role(str(insight.get("category", "")))
                    if role:
                        _add(scores, evidence, role, 1, f"String {insight.get('category', '')}: {insight.get('value', '')[:120]}")
        if not scores:
            continue
        role = sorted(scores, key=lambda value: (-scores[value], value))[0]
        score = scores[role]
        confidence = "high" if score >= 6 else "medium" if score >= 3 else "low"
        roles.append(
            FunctionRole(
                start, end, role, f"{role}_candidate_{start:x}", confidence, score,
                tuple(sorted(evidence[role])),
                "정적 API·문자열 상관관계 기반 추천이며 원래 함수명이나 런타임 행위를 확정하지 않습니다.",
            )
        )
    return FunctionRoleResult(tuple(roles), _LIMITATIONS)


def apply_function_roles(
    control_flow: dict[str, Any], result: FunctionRoleResult
) -> None:
    by_address = {item.address: item for item in result.roles}
    for function in control_flow.get("function_candidates", []):
        role = by_address.get(int(function.get("address", 0)))
        if role is None:
            continue
        function.update(
            role=role.role,
            recommended_name=role.recommended_name,
            role_confidence=role.confidence,
            role_score=role.score,
            role_evidence=list(role.evidence),
        )


def _add(scores: dict[str, int], evidence: dict[str, set[str]], role: str, score: int, fact: str) -> None:
    scores[role] = scores.get(role, 0) + score
    evidence.setdefault(role, set()).add(fact)


def _api_role(symbol: str) -> str | None:
    name = symbol.rsplit("!", 1)[-1].casefold()
    groups = (
        ("network_activity", ("winhttp", "internet", "wsastartup", "socket", "connect", "send", "recv", "dnsquery")),
        ("registry_access", ("regopen", "regcreate", "regset", "regquery", "regdelete")),
        ("process_execution", ("createprocess", "winexec", "shellexecute", "createthread", "loadlibrary")),
        ("file_activity", ("createfile", "readfile", "writefile", "deletefile", "movefile", "copyfile")),
        ("cryptography", ("bcrypt", "crypt", "ncrypt")),
        ("anti_debug_check", ("isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess")),
    )
    return next((role for role, needles in groups if any(needle in name for needle in needles)), None)


def _string_role(category: str) -> str | None:
    return {
        "url": "network_activity", "ip-address": "network_activity",
        "registry": "registry_access", "file-path": "file_activity",
        "command-line": "process_execution", "powershell": "process_execution",
        "credential-term": "credential_handling", "key-material": "cryptography",
    }.get(category)


_LIMITATIONS = (
    "역할 추천은 .pdata 범위 안의 정적 XREF만 사용하며 원래 개발자 함수명을 복원하지 않습니다.",
    "Wrapper·간접 호출·런타임 API 해석·난독화로 인해 역할이 누락되거나 잘못 추천될 수 있습니다.",
)
