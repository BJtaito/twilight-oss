from __future__ import annotations

import copy
from datetime import datetime, timezone
import hashlib
import html
import json
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from twilight.case_integrity import build_case_integrity
from twilight.investigation_case import build_case_dashboard


CASE_HANDOFF_SCHEMA_VERSION = "1.0"
CASE_HANDOFF_DOCUMENT_TYPE = "twilight-case-handoff-report"


def build_case_handoff_document(
    document: dict[str, Any],
    *,
    source_path: str | Path | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Build a portable case handoff without altering the stored case evidence."""

    timestamp = generated_at or _now()
    dashboard = build_case_dashboard(document)
    source = _source_metadata(source_path, document)
    integrity = build_case_integrity(
        document,
        source_path=source_path,
        verified_at=timestamp,
    )
    summary = dashboard["summary"]
    integrity_counts = integrity["counts"]
    return {
        "schema_version": CASE_HANDOFF_SCHEMA_VERSION,
        "document_type": CASE_HANDOFF_DOCUMENT_TYPE,
        "generated_at": timestamp,
        "source_case": source,
        "scope": {
            "analysis_count": summary["analysis_count"],
            "max_network_risk": summary["max_risk"],
            "evidence_link_count": summary["correlation_link_count"],
            "strong_evidence_link_count": summary["strong_correlation_count"],
            "shared_indicator_count": summary["shared_indicator_count"],
            "progression_change_count": summary["progression_change_count"],
            "pivot_count": summary["pivot_count"],
            "integrity_reference_count": integrity_counts["total"],
            "integrity_verified_count": integrity_counts["verified"],
            "integrity_changed_count": integrity_counts["changed"],
            "integrity_missing_count": integrity_counts["missing"],
            "integrity_unverifiable_count": integrity_counts["unverifiable"],
        },
        "disclaimer": (
            "사건 추가 순서, 위험 점수, 공통 지표, Evidence Link와 Pivot은 수동 조사 "
            "우선순위입니다. 악성·침해·동일 행위자·발생 시각 또는 인과관계를 확정하지 "
            "않습니다."
        ),
        "integrity_notice": (
            "source_case.sha256은 사건 JSON 원본 바이트를 식별합니다. Case Integrity는 "
            "보고서 생성 시점의 로컬 참조 파일을 기록된 SHA-256과 다시 비교합니다. "
            "정상 결과도 파일의 안전성·진위·연속 보관 또는 악성 여부를 증명하지 않습니다."
        ),
        "dashboard": dashboard,
        "integrity": integrity,
        "case_evidence": copy.deepcopy(document),
    }


def render_case_handoff_report(
    document: dict[str, Any],
    *,
    source_path: str | Path | None = None,
    generated_at: str | None = None,
) -> str:
    """Render a self-contained and script-free multi-analysis case report."""

    report = build_case_handoff_document(
        document, source_path=source_path, generated_at=generated_at
    )
    dashboard = report["dashboard"]
    case = dashboard["case"]
    summary = dashboard["summary"]
    source = report["source_case"]
    correlation = dashboard["correlation"]
    progression = dashboard["progression"]
    integrity = report["integrity"]
    integrity_counts = integrity["counts"]

    sections = [
        "<!doctype html><html lang='ko'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<meta http-equiv='Content-Security-Policy' "
        "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">",
        f"<title>TWILIGHT Case Handoff — {_e(case.get('name') or 'Unnamed case')}</title>",
        "<style>" + _CSS + "</style></head><body><main>",
        "<header><p class='eyebrow'>TWILIGHT · CASE HANDOFF</p>",
        f"<h1>{_e(case.get('name') or 'Unnamed case')}</h1>",
        "<p>여러 분석의 저장 Evidence와 읽기 전용 사건 조사 View를 한 문서로 정리했습니다.</p>",
        f"<div class='meta'>Generated {_e(report['generated_at'])} UTC · "
        f"Case schema {_e(source.get('schema_version'))} · "
        f"Handoff schema {_e(report['schema_version'])}</div></header>",
        "<section><h2>사건 개요</h2><div class='cards'>",
        _card("분석", summary["analysis_count"]),
        _card(
            "최대 Network Risk",
            f"{summary['max_risk']}/100",
            _risk_level(summary["max_risk"]),
        ),
        _card(
            "Evidence Links",
            summary["correlation_link_count"],
            "high" if summary["strong_correlation_count"] else "",
        ),
        _card("Pivot", summary["pivot_count"]),
        _card("Integrity 정상", integrity_counts["verified"]),
        _card(
            "변경·누락",
            integrity_counts["changed"] + integrity_counts["missing"],
            "high"
            if integrity_counts["changed"] or integrity_counts["missing"]
            else "",
        ),
        "</div>",
        f"<p class='notice'>{_e(report['disclaimer'])}</p></section>",
        _source_section(source, report["integrity_notice"]),
        _integrity_section(integrity),
        _analysis_section(dashboard["analyses"]),
        _evidence_link_section(correlation.get("edges")),
        _shared_indicator_section(correlation.get("shared_indicators")),
        _progression_section(progression.get("steps")),
        _pivot_section(progression.get("pivots")),
        _change_section(progression.get("changes")),
        _observation_section("Domain 관찰", dashboard.get("domains")),
        _observation_section("Alert 관찰", dashboard.get("alerts")),
        "<section><h2>해석 경계와 인계 메모</h2>",
        "<ul><li>Progression은 사건 파일에 분석이 추가된 순서이며 실제 Event 시각이 아닙니다.</li>",
        "<li>재관찰되지 않은 값은 제거·해결 증거가 아니며 수집 범위나 실행 분기가 다를 수 있습니다.</li>",
        "<li>공통 지표와 ATT&amp;CK 후보는 동일 악성코드·행위자 또는 인과관계를 확정하지 않습니다.</li>",
        "<li>Case Integrity 정상은 현재 바이트 일치이며 파일의 안전성·진위 또는 연속 보관을 확정하지 않습니다.</li>",
        "<li>HTML은 조사 요약입니다. 전체 저장 스냅샷과 계산 View는 JSON Case Handoff에 보존됩니다.</li></ul>",
        "<p class='footer'>TWILIGHT가 로컬에서 생성했습니다. 외부 자산과 실행 가능한 Script를 포함하지 않습니다.</p>",
        "</section></main></body></html>",
    ]
    return "".join(sections)


def write_case_handoff_report(
    document: dict[str, Any],
    destination: str | Path,
    *,
    source_path: str | Path | None = None,
) -> Path:
    path = Path(destination)
    if path.suffix.lower() not in {".html", ".htm"}:
        path = path.with_suffix(".html")
    return _write_atomic(
        path,
        render_case_handoff_report(document, source_path=source_path),
    )


def write_case_handoff_json(
    document: dict[str, Any],
    destination: str | Path,
    *,
    source_path: str | Path | None = None,
) -> Path:
    path = Path(destination)
    if path.suffix.lower() != ".json":
        path = path.with_suffix(".json")
    payload = json.dumps(
        build_case_handoff_document(document, source_path=source_path),
        ensure_ascii=False,
        indent=2,
    )
    return _write_atomic(path, payload)


def _source_metadata(
    source_path: str | Path | None, document: Mapping[str, Any]
) -> dict[str, Any]:
    path_text = ""
    digest = None
    byte_count = None
    if source_path is not None:
        path = Path(source_path)
        if not path.is_file() and path.suffix.lower() != ".json":
            path = path.with_suffix(".twilight-case.json")
        if not path.is_file():
            raise FileNotFoundError(f"case source does not exist: {path}")
        payload = path.read_bytes()
        try:
            source_document = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"case source is not valid UTF-8 JSON: {path}") from exc
        if source_document != document:
            raise ValueError(
                "case source changed after it was loaded; reopen the case before export"
            )
        path_text = str(path)
        digest = hashlib.sha256(payload).hexdigest()
        byte_count = len(payload)
    return {
        "path": path_text,
        "name": Path(path_text).name if path_text else "",
        "sha256": digest,
        "size_bytes": byte_count,
        "schema_version": document.get("schema_version"),
        "hash_scope": "exact-case-json-bytes" if digest else "unavailable",
    }


def _source_section(source: Mapping[str, Any], integrity_notice: str) -> str:
    rows = (
        ("Source case", source.get("path") or "in-memory document"),
        ("SHA-256", source.get("sha256") or "unavailable"),
        ("Size", source.get("size_bytes") if source.get("size_bytes") is not None else "-"),
        ("Hash scope", source.get("hash_scope")),
    )
    return (
        "<section><h2>출처와 무결성 범위</h2>"
        + _table(("Field", "Value"), rows)
        + f"<p class='notice'>{_e(integrity_notice)}</p></section>"
    )


def _integrity_section(value: object) -> str:
    integrity = value if isinstance(value, Mapping) else {}
    counts = integrity.get("counts")
    counts = counts if isinstance(counts, Mapping) else {}
    rows = [
        (
            row.get("status_label"),
            row.get("analysis_id"),
            row.get("kind"),
            row.get("source"),
            row.get("path"),
            row.get("recorded_sha256") or "-",
            row.get("current_sha256") or "-",
            row.get("recorded_size_bytes")
            if row.get("recorded_size_bytes") is not None
            else "-",
            row.get("current_size_bytes")
            if row.get("current_size_bytes") is not None
            else "-",
            row.get("reason"),
        )
        for row in _rows(integrity.get("artifacts"))
    ]
    summary = (
        f"정상 {counts.get('verified', 0)} · 변경 {counts.get('changed', 0)} · "
        f"누락 {counts.get('missing', 0)} · 확인 불가 {counts.get('unverifiable', 0)}"
    )
    return (
        "<section><h2>Case Integrity</h2>"
        f"<p>{_e(summary)}</p>"
        "<p class='notice'>현재 경로의 바이트를 사건에 기록된 SHA-256과 비교한 시점 관찰입니다. "
        "파일을 실행·복사하지 않으며 정상 결과도 안전성·진위·연속 보관을 보증하지 않습니다.</p>"
        + _table(
            (
                "Status",
                "Analysis",
                "Kind",
                "Source",
                "Path",
                "Recorded SHA-256",
                "Current SHA-256",
                "Recorded size",
                "Current size",
                "Reason",
            ),
            rows,
            "검증할 로컬 파일 참조가 없습니다.",
        )
        + "</section>"
    )


def _analysis_section(value: object) -> str:
    rows = []
    for row in _rows(value):
        levels = row.get("risk_levels")
        levels = levels if isinstance(levels, Mapping) else {}
        rows.append(
            (
                row.get("sequence"),
                row.get("analysis_id"),
                row.get("target_name") or row.get("target_path"),
                row.get("target_sha256") or "-",
                row.get("added_at"),
                row.get("max_risk"),
                _signed(row.get("risk_delta")),
                row.get("flow_count"),
                f"{levels.get('high', 0)}/{levels.get('medium', 0)}",
                row.get("indicator_count"),
                row.get("correlation_count"),
            )
        )
    return (
        "<section><h2>분석 인벤토리</h2>"
        + _table(
            (
                "#",
                "Analysis",
                "Target",
                "SHA-256",
                "Added",
                "Max risk",
                "Δ risk",
                "Flows",
                "High/Medium",
                "Indicators",
                "Links",
            ),
            rows,
            "사건에 저장된 분석이 없습니다.",
        )
        + "</section>"
    )


def _evidence_link_section(value: object) -> str:
    rows = [
        (
            row.get("strength"),
            row.get("score"),
            row.get("source_analysis_id"),
            row.get("target_analysis_id"),
            row.get("shared_count"),
            row.get("reason"),
        )
        for row in _rows(value)
    ]
    return (
        "<section><h2>Evidence Links</h2>"
        + _table(
            ("Strength", "Score", "From", "To", "Shared", "Exact reason"),
            rows,
            "구체 근거로 연결된 분석 쌍이 없습니다.",
        )
        + "</section>"
    )


def _shared_indicator_section(value: object) -> str:
    rows = [
        (
            row.get("type_label"),
            row.get("value"),
            row.get("weight"),
            row.get("analysis_count"),
            _join(row.get("analysis_ids")),
            _join(row.get("sources")),
            "yes" if row.get("standalone_link_allowed") else "support only",
        )
        for row in _rows(value)
    ]
    return (
        "<section><h2>Shared Indicators</h2>"
        + _table(
            (
                "Type",
                "Indicator",
                "Weight",
                "Seen",
                "Analyses",
                "Sources",
                "Standalone link",
            ),
            rows,
            "두 분석 이상에서 반복된 정규화 지표가 없습니다.",
        )
        + "</section>"
    )


def _progression_section(value: object) -> str:
    rows = []
    for row in _rows(value):
        counts = row.get("counts")
        counts = counts if isinstance(counts, Mapping) else {}
        rows.append(
            (
                row.get("sequence"),
                row.get("analysis_id"),
                row.get("added_at"),
                _signed(row.get("risk_delta")),
                counts.get("added", 0),
                counts.get("not_reobserved", 0),
                counts.get("repeated", 0),
                counts.get("new_links", 0),
                row.get("summary"),
            )
        )
    return (
        "<section><h2>Progression</h2>"
        "<p class='notice'>아래 순서는 사건 추가 순서이며 실제 공격 발생 시각이나 인과관계가 아닙니다.</p>"
        + _table(
            (
                "#",
                "Analysis",
                "Added",
                "Δ risk",
                "New",
                "Not reobserved",
                "Repeated",
                "New links",
                "Summary",
            ),
            rows,
            "Progression 단계가 없습니다.",
        )
        + "</section>"
    )


def _pivot_section(value: object) -> str:
    rows = [
        (
            row.get("priority"),
            row.get("score"),
            row.get("type_label"),
            row.get("value"),
            row.get("analysis_count"),
            _join(row.get("analysis_ids")),
            _join(row.get("sources")),
            row.get("next_check"),
            row.get("boundary"),
        )
        for row in _rows(value)
    ]
    return (
        "<section><h2>Pivot Queue</h2>"
        + _table(
            (
                "Priority",
                "Score",
                "Type",
                "Indicator",
                "Seen",
                "Analyses",
                "Sources",
                "Next check",
                "Boundary",
            ),
            rows,
            "수동 확인용 공통 Pivot이 없습니다.",
        )
        + "</section>"
    )


def _change_section(value: object) -> str:
    rows = [
        (
            row.get("sequence"),
            row.get("analysis_id"),
            row.get("state"),
            row.get("type_label"),
            row.get("value"),
            _join(row.get("sources")),
            row.get("first_seen_analysis_id"),
            row.get("compared_with") or "-",
        )
        for row in _rows(value, limit=2_000)
    ]
    return (
        "<section><h2>Indicator Changes</h2>"
        + _table(
            (
                "#",
                "Analysis",
                "State",
                "Type",
                "Indicator",
                "Sources",
                "First seen",
                "Compared with",
            ),
            rows,
            "비교 가능한 지표 변화가 없습니다.",
        )
        + "</section>"
    )


def _observation_section(title: str, value: object) -> str:
    rows = [
        (
            row.get("value"),
            row.get("seen_count"),
            row.get("first_analysis_id"),
            row.get("last_analysis_id"),
            "yes" if row.get("present_in_latest") else "no",
            row.get("state"),
            _join(row.get("analysis_ids")),
        )
        for row in _rows(value)
    ]
    return (
        f"<section><h2>{_e(title)}</h2>"
        + _table(
            ("Value", "Seen", "First", "Last", "Latest", "State", "Analyses"),
            rows,
            "저장된 관찰값이 없습니다.",
        )
        + "</section>"
    )


def _table(
    headers: Sequence[object],
    rows: Iterable[Sequence[object]],
    empty_message: str = "표시할 항목이 없습니다.",
) -> str:
    materialized = list(rows)
    if not materialized:
        return f"<p class='muted'>{_e(empty_message)}</p>"
    head = "".join(f"<th>{_e(value)}</th>" for value in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{_e(value)}</td>" for value in row) + "</tr>"
        for row in materialized
    )
    return (
        "<div class='table-wrap'><table><thead><tr>"
        + head
        + "</tr></thead><tbody>"
        + body
        + "</tbody></table></div>"
    )


def _rows(value: object, *, limit: int = 10_000) -> list[dict[str, Any]]:
    if not isinstance(value, (list, tuple)):
        return []
    return [
        dict(item)
        for item in value[:limit]
        if isinstance(item, Mapping)
    ]


def _join(value: object) -> str:
    if not isinstance(value, (list, tuple)):
        return ""
    return ", ".join(str(item) for item in value)


def _signed(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, int):
        return "0"
    return f"{value:+d}"


def _risk_level(value: object) -> str:
    score = value if isinstance(value, int) and not isinstance(value, bool) else 0
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    if score > 0:
        return "low"
    return ""


def _card(label: str, value: object, level: str = "") -> str:
    return (
        f"<div class='card {_e(level)}'><strong>{_e(value)}</strong>"
        f"<span>{_e(label)}</span></div>"
    )


def _e(value: object) -> str:
    return html.escape("-" if value is None else str(value), quote=True)


def _write_atomic(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    temporary.replace(path)
    return path


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


_CSS = """
:root{color-scheme:light;--ink:#172033;--muted:#667085;--line:#dfe4ec;--panel:#f7f9fc;--accent:#405cf5}
*{box-sizing:border-box}body{margin:0;background:#eef2f7;color:var(--ink);font:14px/1.55 system-ui,-apple-system,Segoe UI,sans-serif}main{max-width:1440px;margin:auto;padding:40px 24px}header,section{background:white;border:1px solid var(--line);border-radius:14px;padding:24px;margin-bottom:18px}h1{font-size:30px;margin:.15em 0}h2{font-size:20px;margin:0 0 16px}.eyebrow{color:var(--accent);font-weight:700;letter-spacing:.12em}.meta,.muted,.footer{color:var(--muted)}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px}.card{background:var(--panel);border-left:4px solid #98a2b3;border-radius:8px;padding:14px}.card strong{display:block;font-size:24px}.card span{color:var(--muted)}.card.high{border-color:#d92d20}.card.medium{border-color:#f79009}.card.low{border-color:#0ba5ec}.notice{padding:12px;background:#fff7e8;border-radius:8px}.table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:12px}th,td{border-bottom:1px solid var(--line);padding:9px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:var(--panel);white-space:nowrap}ul{margin-top:6px}@media(max-width:700px){.cards{grid-template-columns:repeat(2,1fr)}main{padding:16px}}@media print{body{background:white}main{max-width:none;padding:0}header,section{border:0;border-radius:0;padding:12px 0;margin:0 0 14px}.notice{border:1px solid #e5b65c}@page{size:A4 landscape;margin:12mm}}
"""
