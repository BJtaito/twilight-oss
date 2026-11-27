from __future__ import annotations

from pathlib import PureWindowsPath
from typing import Any, Mapping


MAX_ROWS = 10_000
MAX_DIFF_ITEMS = 500
MAX_PREVIEW_ITEMS = 20

_SEVERITY_ORDER = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
    "informational": 1,
    "unknown": 0,
}

_CATEGORY_LABELS = {
    "static_findings": "정적 Finding",
    "dynamic_findings": "동적 행위",
    "attack_techniques": "ATT&CK 후보",
    "domains": "Domain",
    "files": "파일",
    "registry": "Registry",
}


def extract_target_sha256(document: Mapping[str, Any]) -> str:
    """Return the Quick Triage target digest from a result or history document."""

    direct = _sha256(document.get("target_sha256"))
    if direct:
        return direct
    result = document.get("result")
    if isinstance(result, Mapping):
        direct = extract_target_sha256(result)
        if direct:
            return direct
    primary = _primary(document)
    for row in _rows(primary.get("evidence")):
        if str(row.get("id", "")).casefold() == "file.sha256":
            digest = _sha256(row.get("value"))
            if digest:
                return digest
    dynamic = primary.get("dynamic_analysis")
    if isinstance(dynamic, Mapping):
        direct = _sha256(dynamic.get("target_sha256"))
        if direct:
            return direct
        manifest = dynamic.get("manifest")
        if isinstance(manifest, Mapping):
            return _sha256(manifest.get("target_sha256"))
    return ""


def no_baseline_comparison(
    current_result: Mapping[str, Any], target_sha256: str
) -> dict[str, Any]:
    analysis_id = str(_primary(current_result).get("analysis_id", ""))
    if not target_sha256:
        return {
            "schema_version": "1.0",
            "model": "same-sha256-history-diff",
            "status": "unavailable",
            "confidence": "none",
            "target_sha256": "",
            "summary": "파일 SHA-256이 없어 이전 실행과 자동 비교하지 않았습니다.",
            "baseline": None,
            "current": {"analysis_id": analysis_id},
            "collection_compatibility": _empty_compatibility(),
            "counts": _empty_counts(),
            "categories": _empty_categories(),
            "priority": [],
            "limitations": [
                "동일 대상 자동 비교는 Quick Triage가 계산한 파일 SHA-256이 필요합니다."
            ],
        }
    return {
        "schema_version": "1.0",
        "model": "same-sha256-history-diff",
        "status": "no_baseline",
        "confidence": "none",
        "target_sha256": target_sha256,
        "summary": "같은 SHA-256의 이전 완료 이력이 없어 이번 실행을 첫 기준선으로 저장했습니다.",
        "baseline": None,
        "current": {"analysis_id": analysis_id},
        "collection_compatibility": _empty_compatibility(),
        "counts": _empty_counts(),
        "categories": _empty_categories(),
        "priority": [],
        "limitations": [
            "다음에 같은 파일을 다시 분석하면 이 실행과의 관찰 차이를 계산합니다."
        ],
    }


def build_history_comparison(
    baseline_history: Mapping[str, Any],
    current_result: Mapping[str, Any],
    *,
    target_sha256: str,
) -> dict[str, Any]:
    """Compare bounded, normalized observations for the same target digest."""

    baseline_result = baseline_history.get("result")
    if not isinstance(baseline_result, Mapping):
        raise ValueError("baseline history does not contain a completed result")
    baseline_sha256 = extract_target_sha256(baseline_history)
    current_sha256 = extract_target_sha256(current_result) or _sha256(target_sha256)
    if not baseline_sha256 or baseline_sha256 != current_sha256:
        raise ValueError("history comparison requires the same SHA-256 target")

    before = _snapshot(baseline_result)
    after = _snapshot(current_result)
    categories: dict[str, dict[str, Any]] = {}
    priority: list[dict[str, Any]] = []
    total_added = total_removed = total_persistent = 0
    for category, label in _CATEGORY_LABELS.items():
        old_rows = before[category]
        new_rows = after[category]
        added_keys = sorted(set(new_rows) - set(old_rows))[:MAX_DIFF_ITEMS]
        removed_keys = sorted(set(old_rows) - set(new_rows))[:MAX_DIFF_ITEMS]
        persistent_keys = sorted(set(old_rows) & set(new_rows))[:MAX_DIFF_ITEMS]
        added = [new_rows[key] for key in added_keys]
        removed = [old_rows[key] for key in removed_keys]
        persistent = [new_rows[key] for key in persistent_keys]
        categories[category] = {
            "label": label,
            "added_count": len(set(new_rows) - set(old_rows)),
            "not_reobserved_count": len(set(old_rows) - set(new_rows)),
            "persistent_count": len(set(old_rows) & set(new_rows)),
            "added": added[:MAX_PREVIEW_ITEMS],
            "not_reobserved": removed[:MAX_PREVIEW_ITEMS],
            "persistent": persistent[:MAX_PREVIEW_ITEMS],
            "truncated": any(
                len(rows) > MAX_PREVIEW_ITEMS for rows in (added, removed, persistent)
            ),
        }
        total_added += categories[category]["added_count"]
        total_removed += categories[category]["not_reobserved_count"]
        total_persistent += categories[category]["persistent_count"]
        for observation in added:
            priority.append(
                {
                    "category": category,
                    "category_label": label,
                    "severity": observation["severity"],
                    "label": observation["label"],
                    "source": observation["source"],
                    "state": "added",
                    "reason": "같은 SHA-256의 직전 완료 이력에는 없고 이번 실행에서 관찰됐습니다.",
                }
            )

    priority.sort(
        key=lambda row: (
            -_SEVERITY_ORDER.get(str(row.get("severity", "unknown")), 0),
            str(row.get("category", "")),
            str(row.get("label", "")).casefold(),
        )
    )
    baseline_profile = _collection_profile(baseline_result)
    current_profile = _collection_profile(current_result)
    compatibility = _compare_profiles(baseline_profile, current_profile)
    confidence = compatibility["confidence"]
    limitations = [
        "신규 관찰은 이번 실행에서 새로 보였다는 뜻이며 악성·침해를 확정하지 않습니다.",
        "이번 실행에서 재관찰되지 않은 항목은 수집 누락·분기·타이밍 차이일 수 있어 제거 또는 해결을 뜻하지 않습니다.",
        "PID, ProcessGuid와 Event 시각은 실행마다 달라질 수 있어 규칙·Process 이름·대상을 중심으로 정규화했습니다.",
    ]
    if compatibility["differences"]:
        limitations.append(
            "수집기 또는 분석 범위가 달라 결과 차이 일부는 실제 행위 변화가 아니라 관찰 범위 변화일 수 있습니다."
        )
    high_added = sum(
        _SEVERITY_ORDER.get(str(row.get("severity", "unknown")), 0) >= 4
        for row in priority
    )
    summary = (
        f"같은 SHA-256의 직전 완료 이력과 비교해 신규 관찰 {total_added}개, "
        f"재관찰되지 않음 {total_removed}개, 반복 관찰 {total_persistent}개를 분리했습니다."
    )
    if high_added:
        summary += f" 이 중 높은 우선순위 신규 관찰은 {high_added}개입니다."
    return {
        "schema_version": "1.0",
        "model": "same-sha256-history-diff",
        "status": "compared",
        "confidence": confidence,
        "target_sha256": current_sha256,
        "summary": summary,
        "baseline": {
            "history_id": str(baseline_history.get("id", "")),
            "created_at": str(baseline_history.get("created_at", "")),
            "analysis_id": str(_primary(baseline_result).get("analysis_id", "")),
        },
        "current": {"analysis_id": str(_primary(current_result).get("analysis_id", ""))},
        "collection_compatibility": compatibility,
        "counts": {
            "added": total_added,
            "not_reobserved": total_removed,
            "persistent": total_persistent,
            "high_priority_added": high_added,
        },
        "categories": categories,
        "priority": priority[:MAX_DIFF_ITEMS],
        "limitations": limitations,
    }


def _snapshot(document: Mapping[str, Any]) -> dict[str, dict[str, dict[str, str]]]:
    primary = _primary(document)
    result = {key: {} for key in _CATEGORY_LABELS}
    for row in _rows(primary.get("findings")):
        identity = _identity(row.get("id") or row.get("title"))
        if identity:
            _put(
                result["static_findings"],
                identity,
                row.get("title") or row.get("id"),
                row.get("severity"),
                "quick-triage",
            )

    dynamic = primary.get("dynamic_analysis")
    dynamic = dynamic if isinstance(dynamic, Mapping) else {}
    behavior = dynamic.get("behavior_analysis")
    behavior = behavior if isinstance(behavior, Mapping) else {}
    dynamic_findings = _rows(behavior.get("findings"))
    anti_debug = dynamic.get("dynamic_anti_debugging")
    anti_debug = anti_debug if isinstance(anti_debug, Mapping) else {}
    target_severity: dict[str, str] = {}
    for row in dynamic_findings:
        rule = _identity(row.get("rule_id") or row.get("id") or row.get("title"))
        process = _process_name(row.get("process"))
        target = _identity(row.get("target"))
        identity = "|".join(value for value in (rule, process, target) if value)
        if identity:
            label = " · ".join(
                value
                for value in (
                    _text(row.get("title")),
                    _text(row.get("process")),
                    _text(row.get("target")),
                )
                if value
            )
            _put(
                result["dynamic_findings"], identity, label, row.get("severity"),
                _text(row.get("source")) or "dynamic",
            )
        technique = _identity(row.get("technique_id"))
        if technique:
            technique_label = " ".join(
                value
                for value in (
                    _text(row.get("technique_id")),
                    _text(row.get("technique_name")),
                )
                if value
            )
            _put(
                result["attack_techniques"], technique, technique_label,
                row.get("severity"), "dynamic-rules",
            )
        if target:
            previous = target_severity.get(target, "unknown")
            severity = _severity(row.get("severity"))
            if _SEVERITY_ORDER[severity] > _SEVERITY_ORDER.get(previous, 0):
                target_severity[target] = severity

    for row in _rows(anti_debug.get("findings")):
        family = _identity(row.get("family") or row.get("id"))
        if not family:
            continue
        label = " · ".join(
            value
            for value in (
                _text(row.get("technique_name")),
                _text(row.get("family")),
                f"관찰 {_text(row.get('observation_count'))}건",
            )
            if value
        )
        _put(
            result["dynamic_findings"],
            f"anti-debug|{family}",
            label,
            row.get("confidence"),
            "guest-anti-debug-observer",
        )
        technique = _identity(row.get("technique_id"))
        if technique:
            _put(
                result["attack_techniques"],
                technique,
                " ".join(
                    value
                    for value in (
                        _text(row.get("technique_id")),
                        _text(row.get("technique_name")),
                    )
                    if value
                ),
                row.get("confidence"),
                "guest-anti-debug-observer",
            )

    for technique in behavior.get("technique_counts", {}) if isinstance(behavior.get("technique_counts"), Mapping) else {}:
        identity = _identity(technique)
        if identity:
            _put(result["attack_techniques"], identity, technique, "medium", "dynamic-rules")

    for row in _rows(dynamic.get("events")):
        category = _identity(row.get("category"))
        action = _identity(row.get("action"))
        target = _text(row.get("target"))
        target_identity = _identity(target)
        severity = target_severity.get(target_identity, "low")
        source = _text(row.get("source")) or "dynamic"
        if category == "dns" or action == "dns_query":
            domain = target.strip().strip(".")
            if domain:
                _put(result["domains"], _identity(domain), domain, severity, source)
        if category == "file" and target_identity:
            _put(result["files"], target_identity, target, severity, source)
        if category == "registry" and target_identity:
            _put(result["registry"], target_identity, target, severity, source)

    for row in _rows(dynamic.get("file_changes")):
        value = _observation_value(row)
        if value:
            identity = _identity(value)
            _put(result["files"], identity, value, target_severity.get(identity, "low"), "snapshot")
    for row in _rows(dynamic.get("registry_changes")):
        value = _observation_value(row)
        if value:
            identity = _identity(value)
            _put(result["registry"], identity, value, target_severity.get(identity, "low"), "snapshot")

    for flow in _rows(document.get("network_evidence")):
        for domain in flow.get("domains", []) if isinstance(flow.get("domains"), (list, tuple)) else []:
            value = _text(domain).strip().strip(".")
            if value:
                _put(
                    result["domains"], _identity(value), value,
                    flow.get("risk_level"), "network-correlation",
                )
    return result


def _collection_profile(document: Mapping[str, Any]) -> dict[str, Any]:
    primary = _primary(document)
    dynamic = primary.get("dynamic_analysis")
    dynamic = dynamic if isinstance(dynamic, Mapping) else {}
    sysmon = dynamic.get("sysmon")
    sysmon = sysmon if isinstance(sysmon, Mapping) else {}
    etw = dynamic.get("etw")
    etw = etw if isinstance(etw, Mapping) else {}
    anti_debug = dynamic.get("dynamic_anti_debugging")
    anti_debug = anti_debug if isinstance(anti_debug, Mapping) else {}
    vm_profile = dynamic.get("profile")
    vm_profile = vm_profile if isinstance(vm_profile, Mapping) else {}
    plugins = _rows(document.get("plugin_results"))
    event_sources = sorted(
        {
            _text(row.get("source")) or "unknown"
            for row in _rows(dynamic.get("events"))
        }
    )
    return {
        "scanner_backend": _text(primary.get("scanner_backend")) or "unknown",
        "dynamic_status": _text(dynamic.get("status")) or "not_requested",
        "dynamic_backend": _text(dynamic.get("backend")) or "not_requested",
        "sysmon_status": _text(sysmon.get("status")) or "not_requested",
        "etw_status": _text(etw.get("status")) or "not_requested",
        "anti_debug_observer_status": (
            _text(anti_debug.get("status")) or "not_requested"
        ),
        "anti_debug_observer": _text(anti_debug.get("observer")),
        "vm_profile_digest": _text(vm_profile.get("adapter_sha256")),
        "vm_agent_digest": _text(vm_profile.get("agent_sha256")),
        "event_sources": event_sources,
        "plugin_ids": sorted(
            _text(row.get("plugin_id"))
            for row in plugins
            if _text(row.get("plugin_id"))
        ),
    }


def _compare_profiles(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    differences = []
    labels = {
        "scanner_backend": "Quick Triage backend",
        "dynamic_status": "동적 수집 상태",
        "dynamic_backend": "동적 수집 Backend",
        "sysmon_status": "Sysmon 상태",
        "etw_status": "VM Agent ETW 상태",
        "anti_debug_observer_status": "동적 Anti-Debug Observer 상태",
        "anti_debug_observer": "동적 Anti-Debug Observer",
        "vm_profile_digest": "VM Adapter SHA-256",
        "vm_agent_digest": "VM Agent SHA-256",
        "event_sources": "Event 출처",
        "plugin_ids": "Plugin 구성",
    }
    for key, label in labels.items():
        if before.get(key) != after.get(key):
            differences.append(
                {
                    "field": key,
                    "label": label,
                    "baseline": before.get(key),
                    "current": after.get(key),
                }
            )
    severe_fields = {
        "dynamic_status",
        "dynamic_backend",
        "sysmon_status",
        "etw_status",
        "vm_profile_digest",
        "vm_agent_digest",
        "event_sources",
    }
    confidence = (
        "low"
        if any(row["field"] in severe_fields for row in differences)
        else "medium"
        if differences
        else "high"
    )
    return {
        "comparable": not any(row["field"] in severe_fields for row in differences),
        "confidence": confidence,
        "baseline_profile": before,
        "current_profile": after,
        "differences": differences,
    }


def _put(
    destination: dict[str, dict[str, str]],
    identity: str,
    label: object,
    severity: object,
    source: object,
) -> None:
    if not identity or len(destination) >= MAX_DIFF_ITEMS:
        return
    candidate = {
        "identity": identity[:4096],
        "label": _text(label)[:4096] or identity[:4096],
        "severity": _severity(severity),
        "source": _text(source)[:128] or "unknown",
    }
    current = destination.get(identity)
    if current is None or _SEVERITY_ORDER[candidate["severity"]] > _SEVERITY_ORDER[current["severity"]]:
        destination[identity] = candidate


def _primary(document: Mapping[str, Any]) -> Mapping[str, Any]:
    primary = document.get("primary")
    return primary if isinstance(primary, Mapping) else document


def _rows(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, (list, tuple)):
        return []
    return [dict(item) for item in value[:MAX_ROWS] if isinstance(item, Mapping)]


def _observation_value(row: Mapping[str, Any]) -> str:
    for key in ("path", "target", "name", "key", "value", "full_name"):
        value = _text(row.get(key))
        if value:
            return value
    return _text(row)


def _process_name(value: object) -> str:
    text = _text(value).replace("/", "\\")
    return PureWindowsPath(text).name.casefold() if text else ""


def _identity(value: object) -> str:
    return " ".join(_text(value).replace("/", "\\").casefold().split())[:4096]


def _text(value: object) -> str:
    return value if isinstance(value, str) else "" if value is None else str(value)


def _sha256(value: object) -> str:
    text = _text(value).strip().casefold()
    if len(text) == 64 and all(character in "0123456789abcdef" for character in text):
        return text
    return ""


def _severity(value: object) -> str:
    text = _text(value).casefold()
    return text if text in _SEVERITY_ORDER else "unknown"


def _empty_counts() -> dict[str, int]:
    return {"added": 0, "not_reobserved": 0, "persistent": 0, "high_priority_added": 0}


def _empty_categories() -> dict[str, dict[str, Any]]:
    return {
        key: {
            "label": label,
            "added_count": 0,
            "not_reobserved_count": 0,
            "persistent_count": 0,
            "added": [],
            "not_reobserved": [],
            "persistent": [],
            "truncated": False,
        }
        for key, label in _CATEGORY_LABELS.items()
    }


def _empty_compatibility() -> dict[str, Any]:
    return {
        "comparable": False,
        "confidence": "none",
        "baseline_profile": None,
        "current_profile": None,
        "differences": [],
    }
