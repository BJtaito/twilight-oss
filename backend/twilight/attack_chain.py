from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping


MAX_CHAIN_STEPS = 500
MAX_EVIDENCE_INDEXES = 32

_PHASE_LABELS = {
    "reconnaissance": "정찰",
    "resource-development": "자원 준비",
    "initial-access": "초기 접근",
    "execution": "실행",
    "persistence": "지속성",
    "privilege-escalation": "권한 상승",
    "defense-evasion": "방어 회피",
    "credential-access": "자격 증명 접근",
    "discovery": "탐색",
    "lateral-movement": "측면 이동",
    "collection": "수집",
    "command-and-control": "명령 제어",
    "exfiltration": "유출",
    "impact": "영향",
    "unclassified": "미분류",
}


def build_attack_chain(
    document: Mapping[str, Any], behavior: Mapping[str, Any]
) -> dict[str, Any]:
    """Build an evidence-first chronological view without claiming causality."""

    events = _rows(document.get("events"), 10_000)
    findings = _rows(behavior.get("findings"), MAX_CHAIN_STEPS)
    process_rows = _rows(behavior.get("process_tree"), 2_000)
    processes = {
        str(row.get("key")): row
        for row in process_rows
        if str(row.get("key", ""))
    }
    steps: list[dict[str, Any]] = []
    for finding_index, finding in enumerate(findings):
        indexes = _event_indexes(finding.get("evidence_event_indexes"), len(events))
        primary_index = indexes[0] if indexes else -1
        event = events[primary_index] if primary_index >= 0 else {}
        process_key = _text(finding.get("process_key"), 256)
        process = processes.get(process_key, {})
        timestamp = _text(event.get("timestamp"), 128)
        phases = _phases(finding.get("tactic"))
        steps.append(
            {
                "id": f"chain-{finding_index + 1:04d}",
                "finding_id": _text(finding.get("id"), 128),
                "timestamp": timestamp,
                "phases": phases,
                "phase_labels": [_PHASE_LABELS[phase] for phase in phases],
                "severity": _text(finding.get("severity"), 32) or "info",
                "confidence": _text(finding.get("confidence"), 32) or "low",
                "title": _text(finding.get("title"), 1024),
                "reason": _text(finding.get("reason"), 4096),
                "technique_id": _text(finding.get("technique_id"), 64),
                "technique_name": _text(finding.get("technique_name"), 512),
                "process_key": process_key,
                "process": (
                    _text(finding.get("process"), 512)
                    or _text(process.get("name"), 512)
                ),
                "pid": _integer(finding.get("pid") or process.get("pid")),
                "parent_process_key": _text(process.get("parent_key"), 256),
                "target": _text(finding.get("target"), 4096),
                "source": _text(finding.get("source"), 64) or "unknown",
                "event_id": _integer(finding.get("event_id")),
                "record_id": _integer(finding.get("record_id")),
                "evidence_event_indexes": indexes,
                "observed_action": _text(event.get("action"), 256),
                "observed_category": _text(event.get("category"), 128),
                "_sort": _sort_key(timestamp, primary_index, finding_index),
            }
        )

    steps.sort(key=lambda row: row["_sort"])
    for sequence, step in enumerate(steps, 1):
        step["sequence"] = sequence
        step.pop("_sort", None)

    edges = []
    for previous, current in zip(steps, steps[1:]):
        relation, confidence = _relation(previous, current)
        edges.append(
            {
                "source_step_id": previous["id"],
                "target_step_id": current["id"],
                "relation": relation,
                "confidence": confidence,
                "causal": False,
            }
        )

    phase_rows = []
    for phase, label in _PHASE_LABELS.items():
        matching = [step for step in steps if phase in step["phases"]]
        if matching:
            phase_rows.append(
                {
                    "phase": phase,
                    "label": label,
                    "step_count": len(matching),
                    "first_seen": matching[0]["timestamp"],
                    "step_ids": [step["id"] for step in matching],
                    "technique_ids": sorted(
                        {
                            step["technique_id"]
                            for step in matching
                            if step["technique_id"]
                        }
                    ),
                }
            )

    techniques = sorted(
        {step["technique_id"] for step in steps if step["technique_id"]}
    )
    limitations = [
        "단계는 근거 Event의 관찰 시각으로 정렬했으며 공격자의 실제 의도나 인과관계를 확정하지 않습니다.",
        "인접 단계 연결은 동일 Process·Parent/Child 계보 또는 단순 시간 인접성을 설명할 뿐 인과 Edge가 아닙니다.",
        "수집되지 않은 Event, 동일 시각 Event의 정확한 순서와 Sandbox 밖 행위는 이 흐름에 나타나지 않을 수 있습니다.",
    ]
    if behavior.get("confidence") not in {"high", "medium"}:
        limitations.append(
            "행위 분석 신뢰도가 낮아 이 흐름은 불완전한 Snapshot일 가능성이 큽니다."
        )
    summary = (
        f"직접 근거 {len(steps)}개를 관찰 시각순으로 정리했고 "
        f"ATT&CK 후보 {len(techniques)}개가 {len(phase_rows)}개 단계에 걸쳐 나타났습니다."
        if steps
        else "현재 규칙에 연결된 직접 근거가 없어 공격 흐름 단계를 만들지 않았습니다."
    )
    return {
        "schema_version": "1.0",
        "model": "evidence-chronology",
        "verdict": "review_required" if steps else "no_rule_match",
        "confidence": _text(behavior.get("confidence"), 32) or "none",
        "summary": summary,
        "step_count": len(steps),
        "phase_count": len(phase_rows),
        "technique_count": len(techniques),
        "technique_ids": techniques,
        "steps": steps,
        "edges": edges,
        "phases": phase_rows,
        "limitations": limitations,
    }


def _event_indexes(value: object, event_count: int) -> list[int]:
    if not isinstance(value, (list, tuple)):
        return []
    indexes: list[int] = []
    for item in value[:MAX_EVIDENCE_INDEXES]:
        index = _integer(item, -1)
        if 0 <= index < event_count and index not in indexes:
            indexes.append(index)
    return indexes


def _phases(value: object) -> list[str]:
    phases = []
    for raw in _text(value, 512).split(" / "):
        phase = raw.strip().casefold().replace("_", "-").replace(" ", "-")
        if phase in _PHASE_LABELS and phase not in phases:
            phases.append(phase)
    return phases or ["unclassified"]


def _sort_key(timestamp: str, event_index: int, finding_index: int) -> tuple:
    if timestamp:
        try:
            return (0, 0, float(timestamp), event_index, finding_index)
        except ValueError:
            try:
                normalized = timestamp[:-1] + "+00:00" if timestamp.endswith("Z") else timestamp
                return (0, 1, datetime.fromisoformat(normalized).timestamp(), event_index, finding_index)
            except (OverflowError, ValueError):
                return (0, 2, timestamp, event_index, finding_index)
    return (1, 0, event_index, event_index, finding_index)


def _relation(previous: Mapping[str, Any], current: Mapping[str, Any]) -> tuple[str, str]:
    previous_key = _text(previous.get("process_key"), 256)
    current_key = _text(current.get("process_key"), 256)
    if previous_key and previous_key == current_key:
        return "same_process_chronology", "high"
    if previous_key and current.get("parent_process_key") == previous_key:
        return "child_process_chronology", "medium"
    if current_key and previous.get("parent_process_key") == current_key:
        return "parent_process_chronology", "medium"
    return "time_adjacent_only", "low"


def _rows(value: object, limit: int) -> list[dict[str, Any]]:
    if not isinstance(value, (list, tuple)):
        return []
    return [dict(item) for item in value[:limit] if isinstance(item, Mapping)]


def _text(value: object, limit: int) -> str:
    return value[:limit] if isinstance(value, str) else ""


def _integer(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return default
    return default
