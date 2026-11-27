from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any

from twilight.case_correlation import (
    build_analysis_indicators,
    build_case_correlation,
)
from twilight.case_progression import build_case_progression
from twilight.case_integrity import capture_analysis_artifacts
from twilight.evidence_schema import require_compatible_document
from twilight.pipeline import IntegratedAnalysisResult

CASE_SCHEMA_VERSION = "1.0"
DASHBOARD_SCHEMA_VERSION = "1.2"


@dataclass(frozen=True, slots=True)
class CaseComparison:
    common_domains: tuple[str, ...]
    new_domains: tuple[str, ...]
    removed_domains: tuple[str, ...]
    common_alerts: tuple[str, ...]
    new_alerts: tuple[str, ...]
    removed_alerts: tuple[str, ...]
    previous_max_risk: int
    current_max_risk: int

    def to_dict(self) -> dict[str, Any]:
        return {"common_domains": list(self.common_domains), "new_domains": list(self.new_domains),
                "removed_domains": list(self.removed_domains), "common_alerts": list(self.common_alerts),
                "new_alerts": list(self.new_alerts), "removed_alerts": list(self.removed_alerts),
                "previous_max_risk": self.previous_max_risk, "current_max_risk": self.current_max_risk,
                "risk_delta": self.current_max_risk - self.previous_max_risk}


def add_analysis_to_case(destination: str | Path, result: IntegratedAnalysisResult,
                         *, case_name: str | None = None) -> dict[str, Any]:
    """Atomically add one evidence snapshot without copying the source capture."""
    path = _case_path(destination)
    document = load_case(path) if path.exists() else _new_case(case_name or path.stem)
    if document.get("schema_version") != CASE_SCHEMA_VERSION:
        raise ValueError("unsupported investigation case schema")
    snapshot = _snapshot(result)
    if any(item.get("analysis_id") == snapshot["analysis_id"] for item in document["analyses"]):
        raise ValueError(f"analysis already exists in case: {snapshot['analysis_id']}")
    previous = document["analyses"][-1] if document["analyses"] else None
    snapshot["comparison_to_previous"] = compare_snapshots(previous, snapshot).to_dict() if previous else None
    document["analyses"].append(snapshot)
    document["updated_at"] = _now()
    _write_atomic(path, document)
    return document


def load_case(source: str | Path) -> dict[str, Any]:
    data = json.loads(_case_path(source).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("analyses"), list):
        raise ValueError("invalid investigation case document")
    require_compatible_document(
        data,
        expected_families=("investigation-case",),
    )
    return data


def compare_snapshots(previous: dict[str, Any] | None, current: dict[str, Any]) -> CaseComparison:
    before_domains, before_alerts, before_risk = _observations(previous or {})
    after_domains, after_alerts, after_risk = _observations(current)
    return CaseComparison(tuple(sorted(before_domains & after_domains)), tuple(sorted(after_domains - before_domains)),
                          tuple(sorted(before_domains - after_domains)), tuple(sorted(before_alerts & after_alerts)),
                          tuple(sorted(after_alerts - before_alerts)), tuple(sorted(before_alerts - after_alerts)),
                          before_risk, after_risk)


def case_summary(document: dict[str, Any]) -> dict[str, Any]:
    domains: set[str] = set()
    alerts: set[str] = set()
    max_risk = 0
    analyses = document.get("analyses", [])
    for item in analyses:
        item_domains, item_alerts, item_risk = _observations(item)
        domains.update(item_domains); alerts.update(item_alerts); max_risk = max(max_risk, item_risk)
    return {"name": document.get("name", ""), "analysis_count": len(analyses),
            "domains": sorted(domains), "alerts": sorted(alerts), "max_risk": max_risk}


def build_case_dashboard(document: dict[str, Any]) -> dict[str, Any]:
    """Build a deterministic, read-only comparison view for a case document."""
    if not isinstance(document, dict) or not isinstance(document.get("analyses"), list):
        raise ValueError("invalid investigation case document")
    if document.get("schema_version") != CASE_SCHEMA_VERSION:
        raise ValueError("unsupported investigation case schema")

    snapshots = document["analyses"]
    correlation = build_case_correlation(document)
    progression = build_case_progression(document, correlation=correlation)
    correlation_nodes = {
        row["analysis_id"]: row
        for row in correlation["nodes"]
        if isinstance(row, dict) and isinstance(row.get("analysis_id"), str)
    }
    link_rows: dict[str, list[dict[str, Any]]] = {}
    for edge in correlation["edges"]:
        if not isinstance(edge, dict):
            continue
        for analysis_id in (
            edge.get("source_analysis_id"), edge.get("target_analysis_id")
        ):
            if isinstance(analysis_id, str):
                link_rows.setdefault(analysis_id, []).append(edge)
    analysis_rows: list[dict[str, Any]] = []
    domain_occurrences: dict[str, list[tuple[int, str]]] = {}
    alert_occurrences: dict[str, list[tuple[int, str]]] = {}
    case_max_risk = 0

    for index, snapshot in enumerate(snapshots):
        if not isinstance(snapshot, dict):
            raise ValueError("invalid investigation case analysis snapshot")
        analysis_id = _safe_text(snapshot.get("analysis_id"), f"analysis-{index + 1}")
        domains, alerts, max_risk = _observations(snapshot)
        raw_flows = snapshot.get("network_evidence", [])
        flows = [flow for flow in raw_flows if isinstance(flow, dict)] if isinstance(raw_flows, list) else []
        previous = snapshots[index - 1] if index else None
        comparison = compare_snapshots(previous if isinstance(previous, dict) else None, snapshot)
        target = snapshot.get("target") if isinstance(snapshot.get("target"), dict) else {}
        risk_levels = {"high": 0, "medium": 0, "low": 0, "informational": 0}
        for flow in flows:
            risk_levels[_risk_level(flow)] += 1

        for value in domains:
            domain_occurrences.setdefault(value, []).append((index, analysis_id))
        for value in alerts:
            alert_occurrences.setdefault(value, []).append((index, analysis_id))

        case_max_risk = max(case_max_risk, max_risk)
        analysis_rows.append(
            {
                "sequence": index + 1,
                "analysis_id": analysis_id,
                "added_at": _safe_text(snapshot.get("added_at")),
                "target_name": _safe_text(target.get("name")),
                "target_path": _safe_text(target.get("path")),
                "target_sha256": _safe_text(target.get("sha256")),
                "flow_count": len(flows),
                "risk_levels": risk_levels,
                "max_risk": max_risk,
                "risk_delta": comparison.current_max_risk - comparison.previous_max_risk if index else 0,
                "domain_count": len(domains),
                "alert_count": len(alerts),
                "new_domains": list(comparison.new_domains),
                "removed_domains": list(comparison.removed_domains),
                "new_alerts": list(comparison.new_alerts),
                "removed_alerts": list(comparison.removed_alerts),
                "indicator_count": correlation_nodes.get(analysis_id, {}).get(
                    "indicator_count", 0
                ),
                "correlation_count": len(link_rows.get(analysis_id, [])),
                "max_correlation_score": max(
                    (
                        int(row.get("score", 0))
                        for row in link_rows.get(analysis_id, [])
                    ),
                    default=0,
                ),
            }
        )

    latest = analysis_rows[-1] if analysis_rows else None
    analysis_count = len(analysis_rows)
    return {
        "schema_version": DASHBOARD_SCHEMA_VERSION,
        "case": {
            "name": _safe_text(document.get("name")),
            "created_at": _safe_text(document.get("created_at")),
            "updated_at": _safe_text(document.get("updated_at")),
        },
        "summary": {
            "analysis_count": analysis_count,
            "max_risk": case_max_risk,
            "latest_max_risk": latest["max_risk"] if latest else 0,
            "latest_risk_delta": latest["risk_delta"] if latest else 0,
            "unique_domain_count": len(domain_occurrences),
            "unique_alert_count": len(alert_occurrences),
            "recurring_domain_count": sum(len(rows) > 1 for rows in domain_occurrences.values()),
            "recurring_alert_count": sum(len(rows) > 1 for rows in alert_occurrences.values()),
            "correlation_link_count": correlation["counts"]["links"],
            "strong_correlation_count": correlation["counts"]["strong_links"],
            "shared_indicator_count": correlation["counts"]["shared_indicators"],
            "progression_change_count": progression["counts"]["changes"],
            "progression_link_count": progression["counts"]["new_links"],
            "pivot_count": progression["counts"]["pivots"],
        },
        "analyses": analysis_rows,
        "domains": _observation_rows(domain_occurrences, analysis_count),
        "alerts": _observation_rows(alert_occurrences, analysis_count),
        "correlation": correlation,
        "progression": progression,
    }


def _snapshot(result: IntegratedAnalysisResult) -> dict[str, Any]:
    primary = result.primary
    target = Path(primary.target_path)
    added_at = _now()
    artifacts = capture_analysis_artifacts(
        result.to_dict(),
        recorded_at=added_at,
    )
    target_artifact = next(
        (row for row in artifacts if row.get("kind") == "target"),
        {},
    )
    target_sha256 = target_artifact.get("recorded_sha256")
    if not target_sha256 and target.is_file():
        target_sha256 = _sha256(target)
    return {"analysis_id": primary.analysis_id, "added_at": added_at,
            "target": {"path": primary.target_path, "name": primary.target_name,
                       "sha256": target_sha256,
                       "size_bytes": target_artifact.get("recorded_size_bytes")},
            "result_schema_version": result.schema_version, "summary": result.summary,
            "analysis_policy": primary.analysis_policy,
            "network_evidence": [item.to_dict() for item in result.network_evidence],
            "indicators": build_analysis_indicators(result.to_dict()),
            "artifacts": artifacts}


def _observations(snapshot: dict[str, Any]) -> tuple[set[str], set[str], int]:
    domains: set[str] = set(); alerts: set[str] = set(); risk = 0
    raw_flows = snapshot.get("network_evidence", [])
    flows = raw_flows if isinstance(raw_flows, list) else []
    for flow in flows:
        if isinstance(flow, dict):
            raw_domains = flow.get("domains", [])
            raw_alerts = flow.get("alerts", [])
            if isinstance(raw_domains, list):
                domains.update(str(value) for value in raw_domains if value)
            if isinstance(raw_alerts, list):
                alerts.update(str(value) for value in raw_alerts if value)
            value = flow.get("risk_score", 0)
            risk = max(risk, _risk_score(value))
    return domains, alerts, risk


def _observation_rows(
    occurrences: dict[str, list[tuple[int, str]]], analysis_count: int
) -> list[dict[str, Any]]:
    rows = []
    latest_index = analysis_count - 1
    for value, sightings in occurrences.items():
        indices = [index for index, _analysis_id in sightings]
        seen_count = len(sightings)
        if analysis_count > 1 and seen_count == analysis_count:
            state = "persistent"
        elif seen_count > 1:
            state = "recurring"
        elif indices and indices[0] == latest_index:
            state = "new"
        else:
            state = "historical"
        rows.append(
            {
                "value": value,
                "seen_count": seen_count,
                "first_analysis_id": sightings[0][1],
                "last_analysis_id": sightings[-1][1],
                "present_in_latest": latest_index in indices,
                "state": state,
                "analysis_ids": [analysis_id for _index, analysis_id in sightings],
            }
        )
    return sorted(rows, key=lambda row: (-row["seen_count"], row["value"]))


def _risk_score(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(0, min(value, 100))


def _risk_level(flow: dict[str, Any]) -> str:
    level = str(flow.get("risk_level", "")).lower()
    if level in {"high", "medium", "low", "informational"}:
        return level
    score = _risk_score(flow.get("risk_score", 0))
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    if score > 0:
        return "low"
    return "informational"


def _safe_text(value: object, default: str = "") -> str:
    return value if isinstance(value, str) else default


def _new_case(name: str) -> dict[str, Any]:
    now = _now()
    return {"schema_version": CASE_SCHEMA_VERSION, "name": name, "created_at": now,
            "updated_at": now, "analyses": []}


def _case_path(value: str | Path) -> Path:
    path = Path(value)
    return path if path.suffix.lower() == ".json" else path.with_suffix(".twilight-case.json")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_atomic(path: Path, document: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(document, ensure_ascii=False, indent=2), encoding="utf-8")
    temporary.replace(path)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
