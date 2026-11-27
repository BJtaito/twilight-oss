from __future__ import annotations

from collections import defaultdict
from typing import Any, Mapping

from twilight.case_correlation import (
    MAX_ANALYSES,
    build_case_correlation,
    snapshot_indicator_map,
)


SCHEMA_VERSION = "1.0"
MAX_CHANGE_ROWS = 2_000
MAX_PIVOT_ROWS = 500

_TYPES = ("sha256", "domains", "ips", "files", "registry", "attack_techniques")
_LABELS = {
    "sha256": "SHA-256",
    "domains": "Domain",
    "ips": "Public IP",
    "files": "File",
    "registry": "Registry",
    "attack_techniques": "ATT&CK candidate",
}
_PIVOT_ACTIONS = {
    "sha256": "동일 Digest의 파일·서명·실행 이력을 대조하세요.",
    "domains": "DNS·TLS·HTTP 원본과 등록·평판 정보를 별도로 확인하세요.",
    "ips": "Flow 원본, ASN·소유 정보와 같은 시간대의 통신을 확인하세요.",
    "files": "경로만으로 동일 파일을 단정하지 말고 해시와 생성 Process를 확인하세요.",
    "registry": "값 데이터, 변경 Process와 변경 전 상태를 확인하세요.",
    "attack_techniques": "다른 구체 근거와 원본 Event를 먼저 확인하세요.",
}


def build_case_progression(
    document: Mapping[str, Any],
    *,
    correlation: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a read-only, addition-order investigation progression for one case."""

    raw_analyses = document.get("analyses")
    if not isinstance(raw_analyses, list):
        raise ValueError("invalid investigation case document")
    snapshots = [
        row for row in raw_analyses if isinstance(row, Mapping)
    ][:MAX_ANALYSES]
    correlation_document = (
        correlation
        if isinstance(correlation, Mapping)
        else build_case_correlation(document)
    )
    edges = _rows(correlation_document.get("edges"))
    edges_by_target: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for edge in edges:
        target_id = _text(edge.get("target_analysis_id"))
        if target_id:
            edges_by_target[target_id].append(edge)

    steps: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []
    previous_map = _empty_indicator_map()
    first_seen: dict[tuple[str, str], str] = {}
    previous_analysis_id = ""
    total_added = total_not_reobserved = total_repeated = 0

    for index, snapshot in enumerate(snapshots):
        analysis_id = _text(snapshot.get("analysis_id"), f"analysis-{index + 1}")
        current_map = snapshot_indicator_map(snapshot)
        state_counts = {"added": 0, "not_reobserved": 0, "repeated": 0}
        state_values: dict[str, list[str]] = {
            "added": [],
            "not_reobserved": [],
            "repeated": [],
        }

        for indicator_type in _TYPES:
            before = previous_map[indicator_type]
            current = current_map[indicator_type]
            for value in sorted(set(current) - set(before)):
                first_seen.setdefault((indicator_type, value), analysis_id)
                _append_change(
                    changes,
                    sequence=index + 1,
                    analysis_id=analysis_id,
                    compared_with=previous_analysis_id,
                    state="added",
                    indicator_type=indicator_type,
                    value=value,
                    sources=current[value],
                    first_seen_analysis_id=first_seen[(indicator_type, value)],
                )
                state_counts["added"] += 1
                state_values["added"].append(f"{_LABELS[indicator_type]} {value}")
            for value in sorted(set(before) - set(current)):
                _append_change(
                    changes,
                    sequence=index + 1,
                    analysis_id=analysis_id,
                    compared_with=previous_analysis_id,
                    state="not_reobserved",
                    indicator_type=indicator_type,
                    value=value,
                    sources=before[value],
                    first_seen_analysis_id=first_seen.get(
                        (indicator_type, value), previous_analysis_id
                    ),
                )
                state_counts["not_reobserved"] += 1
                state_values["not_reobserved"].append(
                    f"{_LABELS[indicator_type]} {value}"
                )
            for value in sorted(set(before) & set(current)):
                first_seen.setdefault((indicator_type, value), previous_analysis_id)
                _append_change(
                    changes,
                    sequence=index + 1,
                    analysis_id=analysis_id,
                    compared_with=previous_analysis_id,
                    state="repeated",
                    indicator_type=indicator_type,
                    value=value,
                    sources=current[value],
                    first_seen_analysis_id=first_seen[(indicator_type, value)],
                )
                state_counts["repeated"] += 1
                state_values["repeated"].append(
                    f"{_LABELS[indicator_type]} {value}"
                )

        new_links = sorted(
            edges_by_target.get(analysis_id, []),
            key=lambda row: (
                -_integer(row.get("score")),
                _text(row.get("source_analysis_id")),
            ),
        )
        current_risk = _max_risk(snapshot)
        previous_risk = _max_risk(snapshots[index - 1]) if index else 0
        target = snapshot.get("target")
        target = target if isinstance(target, Mapping) else {}
        steps.append(
            {
                "sequence": index + 1,
                "analysis_id": analysis_id,
                "compared_with": previous_analysis_id or None,
                "added_at": _text(snapshot.get("added_at")),
                "target_name": _text(target.get("name")),
                "target_path": _text(target.get("path")),
                "max_risk": current_risk,
                "risk_delta": current_risk - previous_risk if index else 0,
                "counts": {
                    **state_counts,
                    "new_links": len(new_links),
                },
                "previews": {
                    state: values[:3] for state, values in state_values.items()
                },
                "new_links": [
                    {
                        "id": _text(row.get("id")),
                        "source_analysis_id": _text(
                            row.get("source_analysis_id")
                        ),
                        "target_analysis_id": analysis_id,
                        "score": _integer(row.get("score")),
                        "strength": _text(row.get("strength"), "unknown"),
                        "reason": _text(row.get("reason")),
                    }
                    for row in new_links
                ],
                "summary": _step_summary(
                    index + 1,
                    state_counts,
                    len(new_links),
                ),
                "causal": False,
            }
        )
        total_added += state_counts["added"]
        total_not_reobserved += state_counts["not_reobserved"]
        total_repeated += state_counts["repeated"]
        previous_map = current_map
        previous_analysis_id = analysis_id

    truncated = (
        total_added + total_not_reobserved + total_repeated > len(changes)
    )
    pivots = _pivot_rows(correlation_document)
    limitations = [
        "단계 순서는 실제 공격 발생 시각이 아니라 사건 파일에 분석이 추가된 순서입니다.",
        "신규 관찰은 악성 확정이 아니며 재관찰되지 않은 값은 제거·해결 증거가 아닙니다.",
        "단계 사이 변화와 새 Evidence Link는 시간적·기술적 인과관계를 확정하지 않습니다.",
        "Pivot Queue는 수동 검증 순서이며 외부 평판 또는 위협 인텔리전스 판정이 아닙니다.",
    ]
    if len(raw_analyses) > MAX_ANALYSES:
        limitations.append(
            f"처리량을 제한하기 위해 사건 저장 순서의 처음 {MAX_ANALYSES}개 분석만 평가했습니다."
        )
    if truncated:
        limitations.append(
            f"세부 변화 행은 처음 {MAX_CHANGE_ROWS}개까지만 표시합니다."
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "model": "case-investigation-progression",
        "ordering": "case-addition-order",
        "comparison_basis": "previous-analysis",
        "summary": (
            f"분석 {len(steps)}단계의 근거 변화와 새 연결을 사건 추가 순서로 정리했습니다. "
            f"수동 확인 Pivot {len(pivots)}개입니다."
        ),
        "counts": {
            "steps": len(steps),
            "added": total_added,
            "not_reobserved": total_not_reobserved,
            "repeated": total_repeated,
            "new_links": sum(row["counts"]["new_links"] for row in steps),
            "changes": len(changes),
            "pivots": len(pivots),
        },
        "steps": steps,
        "changes": changes[:MAX_CHANGE_ROWS],
        "pivots": pivots,
        "limitations": limitations,
    }


def _append_change(
    rows: list[dict[str, Any]],
    *,
    sequence: int,
    analysis_id: str,
    compared_with: str,
    state: str,
    indicator_type: str,
    value: str,
    sources: tuple[str, ...],
    first_seen_analysis_id: str,
) -> None:
    if len(rows) >= MAX_CHANGE_ROWS:
        return
    rows.append(
        {
            "sequence": sequence,
            "analysis_id": analysis_id,
            "compared_with": compared_with or None,
            "state": state,
            "type": indicator_type,
            "type_label": _LABELS[indicator_type],
            "value": value,
            "sources": list(sources),
            "first_seen_analysis_id": first_seen_analysis_id,
            "causal": False,
        }
    )


def _pivot_rows(correlation: Mapping[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for indicator in _rows(correlation.get("shared_indicators")):
        indicator_type = _text(indicator.get("type"))
        if indicator_type not in _TYPES:
            continue
        standalone = bool(indicator.get("standalone_link_allowed"))
        weight = _integer(indicator.get("weight"))
        analysis_count = _integer(indicator.get("analysis_count"))
        priority = (
            "high"
            if weight >= 70
            else "medium"
            if weight >= 30
            else "supporting"
        )
        rows.append(
            {
                "priority": priority,
                "score": weight,
                "type": indicator_type,
                "type_label": _LABELS[indicator_type],
                "value": _text(indicator.get("value")),
                "analysis_count": analysis_count,
                "analysis_ids": _texts(indicator.get("analysis_ids")),
                "sources": _texts(indicator.get("sources")),
                "standalone_link_allowed": standalone,
                "next_check": _PIVOT_ACTIONS[indicator_type],
                "boundary": (
                    "다른 구체 근거의 보조 후보"
                    if not standalone
                    else "수동 확인 전 동일 행위자·악성·인과 미확정"
                ),
            }
        )
    rows.sort(
        key=lambda row: (
            -row["score"],
            -row["analysis_count"],
            row["type"],
            row["value"],
        )
    )
    return rows[:MAX_PIVOT_ROWS]


def _empty_indicator_map() -> dict[str, dict[str, tuple[str, ...]]]:
    return {indicator_type: {} for indicator_type in _TYPES}


def _max_risk(snapshot: Mapping[str, Any]) -> int:
    risk = 0
    for flow in _rows(snapshot.get("network_evidence")):
        risk = max(risk, max(0, min(100, _integer(flow.get("risk_score")))))
    return risk


def _step_summary(
    sequence: int,
    counts: Mapping[str, int],
    new_link_count: int,
) -> str:
    return (
        f"{sequence}단계: 신규 {counts['added']}개, 재관찰되지 않음 "
        f"{counts['not_reobserved']}개, 반복 {counts['repeated']}개, "
        f"새 근거 연결 {new_link_count}건"
    )


def _rows(value: object) -> list[Mapping[str, Any]]:
    if not isinstance(value, (list, tuple)):
        return []
    return [row for row in value if isinstance(row, Mapping)]


def _texts(value: object) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return [row for row in value if isinstance(row, str)]


def _text(value: object, default: str = "") -> str:
    return value if isinstance(value, str) else default


def _integer(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0
