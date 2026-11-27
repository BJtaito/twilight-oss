from __future__ import annotations

from datetime import datetime, timezone
import html
import json
from pathlib import Path
from typing import Iterable, Mapping

from twilight.models import AnalysisResult
from twilight.pipeline import IntegratedAnalysisResult


AnalysisDocument = AnalysisResult | IntegratedAnalysisResult


def build_investigation_document(result: AnalysisDocument) -> dict:
    """Return a portable evidence document without altering the analysis model."""

    primary, flows, plugins, _summary = _parts(result)
    dynamic = primary.dynamic_analysis if isinstance(primary.dynamic_analysis, dict) else {}
    behavior = dynamic.get("behavior_analysis")
    behavior = behavior if isinstance(behavior, dict) else {}
    chain = behavior.get("attack_chain")
    chain = chain if isinstance(chain, dict) else {}
    anti_debug = dynamic.get("dynamic_anti_debugging")
    anti_debug = anti_debug if isinstance(anti_debug, dict) else {}
    comparison = (
        primary.history_comparison
        if isinstance(primary.history_comparison, dict)
        else {}
    )
    comparison_priority = _rows(comparison.get("priority"))
    har = primary.har_analysis if isinstance(primary.har_analysis, dict) else {}
    openapi = (
        primary.openapi_analysis
        if isinstance(primary.openapi_analysis, dict)
        else {}
    )
    graphql = (
        primary.graphql_analysis
        if isinstance(primary.graphql_analysis, dict)
        else {}
    )
    pe_metadata = (
        primary.pe_metadata
        if isinstance(primary.pe_metadata, dict)
        else {}
    )
    pe_counts = pe_metadata.get("counts")
    pe_counts = pe_counts if isinstance(pe_counts, dict) else {}
    authenticode_verification = (
        primary.authenticode_verification
        if isinstance(primary.authenticode_verification, dict)
        else {}
    )
    authenticode_verdict = authenticode_verification.get("verdict")
    authenticode_verdict = (
        authenticode_verdict
        if isinstance(authenticode_verdict, dict)
        else {}
    )
    api_hash = (
        primary.api_hash_analysis
        if isinstance(primary.api_hash_analysis, dict)
        else {}
    )
    api_hash_dictionary = api_hash.get("dictionary")
    api_hash_dictionary = (
        api_hash_dictionary
        if isinstance(api_hash_dictionary, dict)
        else {}
    )
    return {
        "schema_version": "1.0",
        "document_type": "twilight-investigation-report",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "analysis_id": primary.analysis_id,
        "target": {
            "path": primary.target_path,
            "name": primary.target_name,
            "family": primary.classification.family,
            "kind": primary.classification.kind,
        },
        "scope": {
            "static_finding_count": len(primary.findings),
            "dynamic_event_count": len(_rows(dynamic.get("events"))),
            "dynamic_file_io_count": len(_rows(dynamic.get("file_io"))),
            "dynamic_thread_event_count": len(
                _rows(dynamic.get("thread_events"))
            ),
            "dynamic_handle_event_count": len(
                _rows(dynamic.get("handle_events"))
            ),
            "dynamic_anti_debug_observation_count": _integer(
                anti_debug.get("observation_count")
            ),
            "dynamic_anti_debug_finding_count": len(
                _rows(anti_debug.get("findings"))
            ),
            "dynamic_anti_debug_raw_sha256": anti_debug.get(
                "raw_sha256", ""
            ),
            "dynamic_chain_step_count": len(_rows(chain.get("steps"))),
            "plugin_result_count": len(plugins),
            "network_flow_count": len(flows),
            "history_comparison_status": comparison.get("status", "unavailable"),
            "history_comparison_priority_count": len(comparison_priority),
            "pe_resource_count": pe_counts.get("resources", 0),
            "pe_debug_entry_count": pe_counts.get("debug_entries", 0),
            "pe_rich_entry_count": pe_counts.get("rich_entries", 0),
            "pe_certificate_count": pe_counts.get("certificates", 0),
            "pe_metadata_review_candidate_count": pe_counts.get(
                "review_candidates",
                0,
            ),
            "authenticode_offline_status": authenticode_verdict.get(
                "status",
                "not-requested",
            ),
            "authenticode_revocation_checked": authenticode_verdict.get(
                "revocation_checked",
                False,
            ),
            "api_hash_match_count": api_hash.get("match_count", 0),
            "api_hash_dictionary_sha256": api_hash_dictionary.get(
                "sha256",
                "",
            ),
            "har_entry_count": har.get("entry_count", 0),
            "har_review_candidate_count": len(_rows(har.get("review_candidates"))),
            "openapi_operation_count": openapi.get("operation_count", 0),
            "openapi_review_candidate_count": len(
                _rows(openapi.get("review_candidates"))
            ),
            "graphql_type_count": graphql.get("type_count", 0),
            "graphql_field_count": graphql.get("field_count", 0),
            "graphql_operation_count": graphql.get("operation_count", 0),
            "graphql_review_candidate_count": len(
                _rows(graphql.get("review_candidates"))
            ),
        },
        "disclaimer": (
            "점수, 규칙, ATT&CK 연결과 시간순 단계는 수동 조사 후보이며 "
            "침해·악성·인과관계를 확정하지 않습니다."
        ),
        "analysis": result.to_dict(),
    }


def render_investigation_report(result: AnalysisDocument) -> str:
    """Render a self-contained, script-free investigation report."""

    primary, flows, plugins, integrated_summary = _parts(result)
    dynamic = primary.dynamic_analysis if isinstance(primary.dynamic_analysis, dict) else {}
    behavior = dynamic.get("behavior_analysis")
    behavior = behavior if isinstance(behavior, dict) else {}
    chain = behavior.get("attack_chain")
    chain = chain if isinstance(chain, dict) else {}
    comparison = (
        primary.history_comparison
        if isinstance(primary.history_comparison, dict)
        else {}
    )
    generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    counts = {
        level: sum(flow.risk_level == level for flow in flows)
        for level in ("high", "medium", "low", "informational")
    }
    dynamic_score = _integer(behavior.get("risk_score"))
    sections = [
        "<!doctype html><html lang='ko'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">",
        f"<title>TWILIGHT Investigation Report — {_e(primary.target_name)}</title>",
        "<style>" + _CSS + "</style></head><body><main>",
        "<header><p class='eyebrow'>TWILIGHT · EVIDENCE-LED INVESTIGATION</p>",
        f"<h1>{_e(primary.target_name)}</h1><p>{_e(integrated_summary or primary.summary)}</p>",
        f"<div class='meta'>Analysis {_e(primary.analysis_id)} · {_e(generated)} UTC · Schema {_e(result.schema_version)}</div></header>",
        "<section><h2>조사 개요</h2><div class='cards'>",
        _card("정적 Finding", len(primary.findings)),
        _card("동적 우선순위", f"{dynamic_score}/100", _risk_level(dynamic_score)),
        _card("행위 근거", len(_rows(behavior.get("findings")))),
        _card("Network Flow", len(flows), "high" if counts["high"] else ""),
        "</div><p class='notice'>점수, 규칙, ATT&amp;CK 연결은 수동 조사 우선순위이며 침해나 악성을 확정하지 않습니다.</p></section>",
        _comparison_section(comparison),
        _target_section(primary),
        _static_section(primary),
        _code_flow_section(primary),
        _api_hash_section(primary),
        _pe_metadata_section(primary),
        _authenticode_section(primary),
        _har_section(primary),
        _openapi_section(primary),
        _graphql_section(primary),
        _dynamic_section(dynamic, behavior, chain),
        _network_section(flows, counts),
        _plugin_section(plugins),
        "<section><h2>분석 한계</h2>",
        _list(None, primary.limitations),
        "<p class='footer'>TWILIGHT가 로컬에서 생성했습니다. 외부 자산과 실행 가능한 Script를 포함하지 않습니다.</p></section>",
        "</main></body></html>",
    ]
    return "".join(sections)


def write_investigation_report(result: AnalysisDocument, destination: str | Path) -> Path:
    path = Path(destination)
    if path.suffix.lower() not in {".html", ".htm"}:
        path = path.with_suffix(".html")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(render_investigation_report(result), encoding="utf-8")
    temporary.replace(path)
    return path


def write_investigation_json(result: AnalysisDocument, destination: str | Path) -> Path:
    path = Path(destination)
    if path.suffix.lower() != ".json":
        path = path.with_suffix(".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(build_investigation_document(result), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    temporary.replace(path)
    return path


def render_network_report(result: AnalysisDocument) -> str:
    """Compatibility alias for the former network-only report API."""

    return render_investigation_report(result)


def write_network_report(result: AnalysisDocument, destination: str | Path) -> Path:
    """Compatibility alias for callers using the former report API."""

    return write_investigation_report(result, destination)


def _parts(result: AnalysisDocument):
    if isinstance(result, IntegratedAnalysisResult):
        return (
            result.primary,
            tuple(result.network_evidence),
            tuple(result.plugin_results),
            result.summary,
        )
    return result, (), (), ""


def _target_section(primary: AnalysisResult) -> str:
    details = primary.classification.details or {}
    detail_text = ", ".join(f"{key}={value}" for key, value in sorted(details.items()))
    rows = (
        ("Target path", primary.target_path),
        ("Family / kind", f"{primary.classification.family} / {primary.classification.kind}"),
        ("Architecture", primary.classification.architecture or "-"),
        ("Scanner", primary.scanner_backend),
        ("Started", primary.started_at),
        ("Finished", primary.finished_at),
        ("Classification details", detail_text or "-"),
    )
    return (
        "<section><h2>대상과 분석 범위</h2><div class='table-wrap'><table><tbody>"
        + "".join(f"<tr><th>{_e(label)}</th><td>{_e(value)}</td></tr>" for label, value in rows)
        + "</tbody></table></div></section>"
    )


def _static_section(primary: AnalysisResult) -> str:
    rows = []
    for finding in primary.findings:
        rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    getattr(finding.severity, "value", finding.severity),
                    getattr(finding.confidence, "value", finding.confidence),
                    finding.title,
                    finding.fact,
                    finding.interpretation,
                    finding.uncertainty,
                )
            )
            + "</tr>"
        )
    finding_table = (
        "<p class='muted'>정적 Finding이 없습니다.</p>"
        if not rows
        else "<div class='table-wrap'><table><thead><tr><th>Severity</th><th>Confidence</th><th>Title</th><th>Fact</th><th>Interpretation</th><th>Uncertainty</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></div>"
    )
    facts = [f"{item.label}: {item.value}" for item in primary.evidence]
    return (
        "<section><h2>정적 Quick Triage</h2>"
        + _list("확인된 사실", facts)
        + finding_table
        + "</section>"
    )


def _pe_metadata_section(primary: AnalysisResult) -> str:
    document = (
        primary.pe_metadata
        if isinstance(primary.pe_metadata, Mapping)
        else {}
    )
    if not document:
        return ""
    resources = _rows(document.get("resources"), 2_000)
    debug_entries = _rows(document.get("debug_entries"), 500)
    certificates = _rows(document.get("certificates"), 500)
    candidates = _rows(document.get("review_candidates"), 500)
    rich_header = document.get("rich_header")
    rich_header = rich_header if isinstance(rich_header, Mapping) else {}
    rich_entries = _rows(rich_header.get("entries"), 1_000)
    authenticode = document.get("authenticode")
    authenticode = authenticode if isinstance(authenticode, Mapping) else {}
    counts = document.get("counts")
    counts = counts if isinstance(counts, Mapping) else {}
    resource_rows = []
    for row in resources:
        resource_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("index", ""),
                    row.get("path", ""),
                    row.get("type_name", ""),
                    row.get("language_id", ""),
                    f"0x{_integer(row.get('data_rva')):x}",
                    row.get("size", 0),
                    row.get("code_page", 0),
                    row.get("content_kind", ""),
                    row.get("sha256", ""),
                )
            )
            + "</tr>"
        )

    debug_rows = []
    for row in debug_entries:
        debug_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("index", ""),
                    row.get("type_name", ""),
                    row.get("timestamp_utc", ""),
                    row.get("major_version", 0),
                    row.get("minor_version", 0),
                    row.get("data_size", 0),
                    row.get("codeview_signature", ""),
                    row.get("pdb_file_name", ""),
                    "yes" if row.get("pdb_path_redacted") else "no",
                    row.get("pdb_guid", ""),
                    row.get("pdb_age", ""),
                    row.get("data_sha256", ""),
                )
            )
            + "</tr>"
        )

    rich_rows = []
    for row in rich_entries:
        rich_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("index", ""),
                    row.get("product_id", ""),
                    row.get("build_number", ""),
                    row.get("use_count", ""),
                )
            )
            + "</tr>"
        )

    certificate_rows = []
    for row in certificates:
        certificate_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("index", ""),
                    f"0x{_integer(row.get('file_offset')):x}",
                    row.get("length", 0),
                    row.get("revision", ""),
                    row.get("certificate_type", ""),
                    row.get("payload_size", 0),
                    row.get("payload_sha256", ""),
                )
            )
            + "</tr>"
        )

    candidate_rows = []
    for row in candidates:
        locations = []
        for key, label in (
            ("resource_indexes", "resource"),
            ("debug_indexes", "debug"),
            ("certificate_indexes", "certificate"),
        ):
            indexes = row.get(key)
            if isinstance(indexes, (list, tuple)) and indexes:
                locations.append(
                    label + ":" + ",".join(str(value) for value in indexes)
                )
        candidate_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("severity", ""),
                    row.get("confidence", ""),
                    row.get("title", ""),
                    " · ".join(locations),
                    row.get("fact", ""),
                    row.get("interpretation", ""),
                    row.get("uncertainty", ""),
                    row.get("id", ""),
                )
            )
            + "</tr>"
        )

    return (
        "<section><h2>PE 출처·리소스 구조 분석</h2>"
        "<p class='notice'>대상을 실행하거나 네트워크에 연결하지 않았습니다. "
        "Resource·Debug·Certificate Payload 원문과 PDB Directory는 보존하지 않았으며, "
        "인증서 존재를 서명 유효성이나 안전성으로 해석하지 않습니다.</p>"
        "<div class='cards'>"
        + _card("Resource", counts.get("resources", len(resources)))
        + _card("Debug", counts.get("debug_entries", len(debug_entries)))
        + _card("Rich", counts.get("rich_entries", len(rich_entries)))
        + _card("Certificate", counts.get("certificates", len(certificates)))
        + _card(
            "Authenticode 구조",
            authenticode.get("status", "unknown"),
        )
        + _card(
            "검토 후보",
            counts.get("review_candidates", len(candidates)),
            "high"
            if any(row.get("severity") == "high" for row in candidates)
            else "",
        )
        + "</div>"
        + (
            "<h3>Resource Tree</h3><div class='table-wrap'><table><thead><tr>"
            "<th>#</th><th>Path</th><th>Type</th><th>Language</th><th>RVA</th>"
            "<th>Size</th><th>Code page</th><th>Marker</th><th>SHA-256</th>"
            "</tr></thead><tbody>"
            + "".join(resource_rows)
            + "</tbody></table></div>"
            if resource_rows
            else "<p class='muted'>해석 가능한 Resource가 없습니다.</p>"
        )
        + (
            "<h3>Debug Directory</h3><div class='table-wrap'><table><thead><tr>"
            "<th>#</th><th>Type</th><th>Timestamp UTC</th><th>Major</th><th>Minor</th>"
            "<th>Size</th><th>CodeView</th><th>PDB file</th><th>Path redacted</th>"
            "<th>GUID</th><th>Age</th><th>SHA-256</th></tr></thead><tbody>"
            + "".join(debug_rows)
            + "</tbody></table></div>"
            if debug_rows
            else "<p class='muted'>해석 가능한 Debug Entry가 없습니다.</p>"
        )
        + (
            "<h3>Rich Header</h3><p class='muted'>"
            f"Present {_e('yes' if rich_header.get('present') else 'no')} · "
            f"Decoded {_e('yes' if rich_header.get('decoded') else 'no')} · "
            f"XOR key {_e(rich_header.get('xor_key', ''))}</p>"
            "<div class='table-wrap'><table><thead><tr><th>#</th><th>Product ID</th>"
            "<th>Build</th><th>Uses</th></tr></thead><tbody>"
            + "".join(rich_rows)
            + "</tbody></table></div>"
            if rich_rows
            else "<p class='muted'>해석 가능한 Rich Entry가 없습니다.</p>"
        )
        + (
            "<h3>Certificate Table</h3><div class='table-wrap'><table><thead><tr>"
            "<th>#</th><th>File offset</th><th>Length</th><th>Revision</th>"
            "<th>Type</th><th>Payload size</th><th>Payload SHA-256</th>"
            "</tr></thead><tbody>"
            + "".join(certificate_rows)
            + "</tbody></table></div>"
            if certificate_rows
            else "<p class='muted'>WIN_CERTIFICATE Entry가 없습니다.</p>"
        )
        + (
            "<p class='muted'>구조 상태 "
            f"{_e(authenticode.get('status', 'unknown'))} · "
            f"Trust 검증 {_e('yes' if authenticode.get('trust_verified') else 'no')} · "
            "Certificate를 제외한 구조 비교 SHA-256 "
            f"{_e(authenticode.get('unsigned_content_sha256', ''))}</p>"
        )
        + (
            "<h3>수동 검토 후보</h3><div class='table-wrap'><table><thead><tr>"
            "<th>Severity</th><th>Confidence</th><th>Title</th><th>Locations</th>"
            "<th>Fact</th><th>Interpretation</th><th>Uncertainty</th><th>ID</th>"
            "</tr></thead><tbody>"
            + "".join(candidate_rows)
            + "</tbody></table></div>"
            if candidate_rows
            else "<p class='muted'>PE 메타데이터 구조 기반 검토 후보가 없습니다.</p>"
        )
        + _list(
            "PE 메타데이터 경고",
            document.get("warnings", [])
            if isinstance(document.get("warnings"), (list, tuple))
            else [],
        )
        + _list(
            "PE 출처·리소스 분석 한계",
            document.get("limitations", [])
            if isinstance(document.get("limitations"), (list, tuple))
            else [],
        )
        + "</section>"
    )


def _code_flow_section(primary: AnalysisResult) -> str:
    document = (
        primary.control_flow
        if isinstance(primary.control_flow, Mapping)
        else {}
    )
    if not document:
        return ""
    all_graphs = _rows(document.get("function_graphs"), 100_000)
    graphs = all_graphs[:500]
    blocks = _rows(document.get("basic_blocks"), 100_000)
    edges = _rows(document.get("edges"), 100_000)
    cross_edges = sum(
        row.get("scope") == "cross-function"
        for row in edges
    )
    table_rows = []
    for row in graphs:
        address = _integer(row.get("address"))
        end = _integer(row.get("end"))
        table_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("name", f"sub_{address:x}"),
                    f"0x{address:x}–0x{end:x}",
                    row.get("boundary", ""),
                    row.get("confidence", ""),
                    row.get("block_count", 0),
                    row.get("instruction_count", 0),
                    row.get("internal_edge_count", 0),
                    row.get("outbound_edge_count", 0),
                    row.get("inbound_edge_count", 0),
                )
            )
            + "</tr>"
        )
    default_function = document.get("default_function")
    default_text = (
        f"0x{default_function:x}"
        if isinstance(default_function, int)
        else "legacy/global decoded scope"
    )
    return (
        "<section><h2>함수별 Code Flow</h2>"
        "<p class='notice'>함수 범위와 교차 Edge는 제한된 정적 조사 후보입니다. "
        "Jump Table·Indirect Flow·Tail Call·실제 도달 가능성을 확정하지 않습니다. "
        "GUI의 대규모 Graph 화면 상한은 이 보고서와 원본 JSON의 전체 CFG를 줄이지 않습니다.</p>"
        "<div class='cards'>"
        + _card("Graph model", document.get("graph_model_version", "legacy"))
        + _card("함수 CFG", len(all_graphs))
        + _card("Basic Block", len(blocks))
        + _card("교차 함수 Edge", cross_edges)
        + "</div>"
        f"<p class='muted'>기본 함수: {_e(default_text)} · 전체 Edge {len(edges)}개</p>"
        + (
            "<p class='muted'>함수 CFG 범위가 없습니다.</p>"
            if not table_rows
            else (
                "<div class='table-wrap'><table><thead><tr>"
                "<th>Function</th><th>Range</th><th>Boundary</th><th>Confidence</th>"
                "<th>Blocks</th><th>Instructions</th><th>Internal</th>"
                "<th>Outbound</th><th>Inbound</th></tr></thead><tbody>"
                + "".join(table_rows)
                + "</tbody></table></div>"
            )
        )
        + (
            f"<p class='muted'>보고서 표는 앞 500개만 표시하며 {len(all_graphs) - 500}개를 생략했습니다. "
            "원본 JSON에는 전체 함수 CFG가 유지됩니다.</p>"
            if len(all_graphs) > 500
            else ""
        )
        + "</section>"
    )


def _api_hash_section(primary: AnalysisResult) -> str:
    document = (
        primary.api_hash_analysis
        if isinstance(primary.api_hash_analysis, Mapping)
        else {}
    )
    if not document:
        return ""
    dictionary = document.get("dictionary")
    dictionary = dictionary if isinstance(dictionary, Mapping) else {}
    all_matches = _rows(document.get("matches"), 50_000)
    matches = all_matches[:500]
    table_rows = []
    for row in matches:
        candidates = row.get("candidates")
        candidates = (
            candidates
            if isinstance(candidates, (list, tuple))
            else []
        )
        evidence = row.get("evidence")
        evidence = (
            evidence
            if isinstance(evidence, (list, tuple))
            else []
        )
        table_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    f"0x{_integer(row.get('address')):x}",
                    f"0x{_integer(row.get('function_address')):x}",
                    row.get("immediate_hex", ""),
                    row.get("algorithm", ""),
                    row.get("confidence", ""),
                    " · ".join(str(value) for value in candidates),
                    " · ".join(str(value) for value in evidence),
                    row.get("instruction", ""),
                )
            )
            + "</tr>"
        )
    digest = str(dictionary.get("sha256", ""))
    return (
        "<section><h2>API Hash 사전 대조</h2>"
        "<p class='notice'>함수별 Hash Loop·Resolver 근거가 있는 32-bit 상수만 "
        "고정 내장 사전과 대조합니다. Hash 충돌·변형·Seed·DLL 결합 때문에 "
        "일치 후보는 원래 API나 실제 호출을 확정하지 않습니다.</p>"
        "<div class='cards'>"
        + _card("Model", document.get("model_version", "-"))
        + _card("API names", dictionary.get("api_name_count", 0))
        + _card("Algorithms", dictionary.get("algorithm_count", 0))
        + _card("Matches", document.get("match_count", len(all_matches)))
        + "</div>"
        f"<p class='muted'>관찰 상수 {_integer(document.get('observed_constant_count'))}개 · "
        f"사전 SHA-256 {_e(digest)}</p>"
        + (
            "<p class='muted'>사전 일치 후보가 없습니다.</p>"
            if not table_rows
            else (
                "<div class='table-wrap'><table><thead><tr>"
                "<th>Address</th><th>Function</th><th>Constant</th>"
                "<th>Algorithm</th><th>Confidence</th><th>API candidates</th>"
                "<th>Evidence</th><th>Instruction</th>"
                "</tr></thead><tbody>"
                + "".join(table_rows)
                + "</tbody></table></div>"
            )
        )
        + (
            f"<p class='muted'>보고서 표는 앞 500개만 표시하며 "
            f"{len(all_matches) - 500}개를 생략했습니다. 원본 JSON에는 저장 상한 안의 "
            "전체 후보가 유지됩니다.</p>"
            if len(all_matches) > 500
            else ""
        )
        + "</section>"
    )


def _authenticode_section(primary: AnalysisResult) -> str:
    document = (
        primary.authenticode_verification
        if isinstance(primary.authenticode_verification, Mapping)
        else {}
    )
    if not document:
        return ""
    target = document.get("target")
    target = target if isinstance(target, Mapping) else {}
    policy = document.get("policy")
    policy = policy if isinstance(policy, Mapping) else {}
    adapter = document.get("adapter")
    adapter = adapter if isinstance(adapter, Mapping) else {}
    verdict = document.get("verdict")
    verdict = verdict if isinstance(verdict, Mapping) else {}
    limitations = document.get("limitations")
    limitations = limitations if isinstance(limitations, (list, tuple)) else []
    return (
        "<section><h2>오프라인 Authenticode 신뢰 검증</h2>"
        "<p class='notice'>검증은 바이트 동일한 임시 Snapshot과 현재 Windows Trust Store를 "
        "사용했습니다. 대상은 실행하지 않았고 외부 네트워크·OCSP·CRL 조회를 하지 "
        "않았습니다. trusted-offline은 폐기되지 않았거나 안전하다는 뜻이 아닙니다.</p>"
        "<div class='cards'>"
        + _card(
            "상태",
            verdict.get("status", "unknown"),
            "high"
            if verdict.get("status") in {"invalid-signature", "untrusted"}
            else "",
        )
        + _card(
            "Trusted",
            "yes" if verdict.get("trusted") is True else "no",
        )
        + _card(
            "Signature",
            _tri_state(verdict.get("signature_valid")),
        )
        + _card(
            "Chain",
            _tri_state(verdict.get("chain_trusted")),
        )
        + _card("Revocation", "not checked")
        + "</div>"
        "<dl>"
        f"<dt>Target SHA-256</dt><dd>{_e(target.get('sha256', ''))}</dd>"
        f"<dt>Adapter</dt><dd>{_e(adapter.get('name', ''))} · "
        f"{_e(adapter.get('status_code', ''))}</dd>"
        f"<dt>Policy SHA-256</dt><dd>{_e(policy.get('policy_digest', ''))}</dd>"
        f"<dt>Policy</dt><dd>{_e(policy.get('network_access', 'cache-only'))} · "
        f"revocation {_e(policy.get('revocation_mode', 'not-checked'))}</dd>"
        "</dl>"
        + _list("Authenticode 검증 한계", limitations)
        + "</section>"
    )


def _har_section(primary: AnalysisResult) -> str:
    har = primary.har_analysis if isinstance(primary.har_analysis, Mapping) else {}
    if not har:
        return ""
    entries = _rows(har.get("entries"), 1_000)
    redirects = _rows(har.get("redirects"), 1_000)
    candidates = _rows(har.get("review_candidates"), 500)
    counts = har.get("counts")
    counts = counts if isinstance(counts, Mapping) else {}
    entry_rows = []
    for row in entries:
        entry_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("index", ""),
                    row.get("method", ""),
                    row.get("url", ""),
                    row.get("status", ""),
                    row.get("mime_type", ""),
                    row.get("duration_ms", ""),
                    ", ".join(row.get("sensitive_request_markers", []))
                    if isinstance(row.get("sensitive_request_markers"), (list, tuple))
                    else "",
                    ", ".join(row.get("missing_security_headers", []))
                    if isinstance(row.get("missing_security_headers"), (list, tuple))
                    else "",
                )
            )
            + "</tr>"
        )
    candidate_rows = []
    for row in candidates:
        indexes = row.get("entry_indexes")
        indexes = indexes if isinstance(indexes, (list, tuple)) else []
        candidate_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("severity", ""),
                    row.get("confidence", ""),
                    row.get("title", ""),
                    ", ".join(str(value) for value in indexes),
                    row.get("fact", ""),
                    row.get("uncertainty", ""),
                )
            )
            + "</tr>"
        )
    return (
        "<section><h2>오프라인 HAR 분석</h2>"
        "<p class='notice'>HAR 요청을 재전송하지 않았으며 Body·Header·Cookie·Query 값은 결과에 보존하지 않았습니다.</p>"
        "<div class='cards'>"
        + _card("Request·Response", har.get("entry_count", len(entries)))
        + _card("Redirect", len(redirects))
        + _card("검토 후보", len(candidates), "high" if any(row.get("severity") == "high" for row in candidates) else "")
        + _card("평문 HTTP", counts.get("http", 0), "medium" if counts.get("http") else "")
        + "</div>"
        + (
            "<h3>Request·Response 흐름</h3><div class='table-wrap'><table><thead><tr>"
            "<th>#</th><th>Method</th><th>URL (values redacted)</th><th>Status</th>"
            "<th>MIME</th><th>Duration ms</th><th>Sensitive markers</th><th>Missing headers</th>"
            "</tr></thead><tbody>"
            + "".join(entry_rows)
            + "</tbody></table></div>"
            if entry_rows
            else "<p class='muted'>해석 가능한 HAR Entry가 없습니다.</p>"
        )
        + (
            "<h3>수동 검토 후보</h3><div class='table-wrap'><table><thead><tr>"
            "<th>Severity</th><th>Confidence</th><th>Title</th><th>Entries</th>"
            "<th>Fact</th><th>Uncertainty</th></tr></thead><tbody>"
            + "".join(candidate_rows)
            + "</tbody></table></div>"
            if candidate_rows
            else "<p class='muted'>HAR 구조 기반 검토 후보가 없습니다.</p>"
        )
        + _list(
            "HAR 분석 한계",
            har.get("limitations", [])
            if isinstance(har.get("limitations"), (list, tuple))
            else [],
        )
        + "</section>"
    )


def _openapi_section(primary: AnalysisResult) -> str:
    document = (
        primary.openapi_analysis
        if isinstance(primary.openapi_analysis, Mapping)
        else {}
    )
    if not document:
        return ""
    operations = _rows(document.get("operations"), 1_000)
    schemes = _rows(document.get("security_schemes"), 500)
    candidates = _rows(document.get("review_candidates"), 500)
    references = document.get("references")
    references = references if isinstance(references, Mapping) else {}
    counts = document.get("counts")
    counts = counts if isinstance(counts, Mapping) else {}
    operation_rows = []
    for row in operations:
        parameters = row.get("parameters")
        parameters = _rows(parameters, 256)
        parameter_text = ", ".join(
            f"{item.get('location', '')}:{item.get('name', '')}"
            + ("*" if item.get("required") else "")
            for item in parameters
        )
        security_schemes = row.get("security_schemes")
        security_schemes = (
            security_schemes
            if isinstance(security_schemes, (list, tuple))
            else []
        )
        response_codes = row.get("response_codes")
        response_codes = (
            response_codes
            if isinstance(response_codes, (list, tuple))
            else []
        )
        operation_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("index", ""),
                    row.get("method", ""),
                    row.get("path", ""),
                    row.get("operation_id", ""),
                    row.get("security_state", ""),
                    ", ".join(str(value) for value in security_schemes),
                    parameter_text,
                    ", ".join(str(value) for value in response_codes),
                )
            )
            + "</tr>"
        )
    scheme_rows = []
    for row in schemes:
        scheme_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("name", ""),
                    row.get("type", ""),
                    row.get("scheme", ""),
                    row.get("location", ""),
                    row.get("parameter_name", ""),
                )
            )
            + "</tr>"
        )
    candidate_rows = []
    for row in candidates:
        indexes = row.get("operation_indexes")
        indexes = indexes if isinstance(indexes, (list, tuple)) else []
        candidate_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("severity", ""),
                    row.get("confidence", ""),
                    row.get("title", ""),
                    ", ".join(str(value) for value in indexes),
                    row.get("fact", ""),
                    row.get("uncertainty", ""),
                )
            )
            + "</tr>"
        )
    return (
        "<section><h2>오프라인 API 계약 분석</h2>"
        "<p class='notice'>Endpoint나 외부 $ref를 열지 않았으며 Example·Default·Enum 값과 Description은 결과에 보존하지 않았습니다.</p>"
        "<div class='cards'>"
        + _card("Operation", document.get("operation_count", len(operations)))
        + _card("Security Scheme", len(schemes))
        + _card(
            "검토 후보",
            len(candidates),
            "high"
            if any(row.get("severity") == "high" for row in candidates)
            else "",
        )
        + _card("외부 $ref 미해석", references.get("external", 0))
        + "</div>"
        + (
            "<h3>Operation Surface</h3><div class='table-wrap'><table><thead><tr>"
            "<th>#</th><th>Method</th><th>Path</th><th>Operation ID</th>"
            "<th>Security</th><th>Schemes</th><th>Parameters</th><th>Responses</th>"
            "</tr></thead><tbody>"
            + "".join(operation_rows)
            + "</tbody></table></div>"
            if operation_rows
            else "<p class='muted'>해석 가능한 Operation이 없습니다.</p>"
        )
        + (
            "<h3>Security Schemes</h3><div class='table-wrap'><table><thead><tr>"
            "<th>Name</th><th>Type</th><th>Scheme</th><th>Location</th><th>Parameter</th>"
            "</tr></thead><tbody>"
            + "".join(scheme_rows)
            + "</tbody></table></div>"
            if scheme_rows
            else "<p class='muted'>선언된 Security Scheme이 없습니다.</p>"
        )
        + (
            "<h3>수동 검토 후보</h3><div class='table-wrap'><table><thead><tr>"
            "<th>Severity</th><th>Confidence</th><th>Title</th><th>Operations</th>"
            "<th>Fact</th><th>Uncertainty</th></tr></thead><tbody>"
            + "".join(candidate_rows)
            + "</tbody></table></div>"
            if candidate_rows
            else "<p class='muted'>계약 구조 기반 검토 후보가 없습니다.</p>"
        )
        + _list(
            "API 계약 분석 한계",
            document.get("limitations", [])
            if isinstance(document.get("limitations"), (list, tuple))
            else [],
        )
        + (
            "<p class='muted'>인증 요구 Operation "
            f"{_e(counts.get('secured_operations', 0))}개 · "
            "공개 "
            f"{_e(counts.get('public_operations', 0))}개 · "
            "미지정 "
            f"{_e(counts.get('security_unspecified_operations', 0))}개</p>"
        )
        + "</section>"
    )


def _graphql_section(primary: AnalysisResult) -> str:
    document = (
        primary.graphql_analysis
        if isinstance(primary.graphql_analysis, Mapping)
        else {}
    )
    if not document:
        return ""
    operations = _rows(document.get("operations"), 1_000)
    fields = _rows(document.get("fields"), 2_000)
    types = _rows(document.get("types"), 1_000)
    candidates = _rows(document.get("review_candidates"), 500)
    references = document.get("references")
    references = references if isinstance(references, Mapping) else {}
    counts = document.get("counts")
    counts = counts if isinstance(counts, Mapping) else {}

    operation_rows = []
    for row in operations:
        variables = _rows(row.get("variables"), 256)
        variable_text = ", ".join(
            f"${item.get('name', '')}:{item.get('type_ref', '')}"
            + ("=…" if item.get("has_default") else "")
            for item in variables
        )
        top_level = row.get("top_level_fields")
        top_level = (
            top_level if isinstance(top_level, (list, tuple)) else []
        )
        introspection = row.get("introspection_fields")
        introspection = (
            introspection if isinstance(introspection, (list, tuple)) else []
        )
        operation_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("index", ""),
                    row.get("kind", ""),
                    row.get("name", "") or "(anonymous)",
                    variable_text,
                    ", ".join(str(value) for value in top_level),
                    ", ".join(str(value) for value in introspection),
                    row.get("literal_argument_count", 0),
                    row.get("sensitive_literal_argument_count", 0),
                )
            )
            + "</tr>"
        )

    field_rows = []
    for row in fields:
        arguments = _rows(row.get("arguments"), 256)
        argument_text = ", ".join(
            f"{item.get('name', '')}:{item.get('type_ref', '')}"
            + ("=…" if item.get("has_default") else "")
            for item in arguments
        )
        directives = row.get("directives")
        directives = (
            directives if isinstance(directives, (list, tuple)) else []
        )
        auth = row.get("authentication_directives")
        auth = auth if isinstance(auth, (list, tuple)) else []
        field_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("coordinate", ""),
                    row.get("root_operation", ""),
                    row.get("type_ref", ""),
                    argument_text,
                    ", ".join(f"@{value}" for value in directives),
                    ", ".join(f"@{value}" for value in auth),
                    "yes" if row.get("sensitive_name") else "no",
                    "yes" if row.get("deprecated") else "no",
                )
            )
            + "</tr>"
        )

    type_rows = []
    for row in types:
        implements = row.get("implements")
        implements = (
            implements if isinstance(implements, (list, tuple)) else []
        )
        directives = row.get("directives")
        directives = (
            directives if isinstance(directives, (list, tuple)) else []
        )
        type_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("name", ""),
                    row.get("kind", ""),
                    row.get("field_count", 0),
                    ", ".join(str(value) for value in implements),
                    ", ".join(f"@{value}" for value in directives),
                    row.get("sensitive_field_count", 0),
                )
            )
            + "</tr>"
        )

    candidate_rows = []
    for row in candidates:
        indexes = row.get("operation_indexes")
        indexes = indexes if isinstance(indexes, (list, tuple)) else []
        coordinates = row.get("field_coordinates")
        coordinates = (
            coordinates if isinstance(coordinates, (list, tuple)) else []
        )
        candidate_rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    row.get("severity", ""),
                    row.get("confidence", ""),
                    row.get("title", ""),
                    ", ".join(str(value) for value in indexes),
                    ", ".join(str(value) for value in coordinates),
                    row.get("fact", ""),
                    row.get("uncertainty", ""),
                )
            )
            + "</tr>"
        )

    return (
        "<section><h2>오프라인 GraphQL 계약 분석</h2>"
        "<p class='notice'>Endpoint나 외부 #import를 열지 않았으며 Argument Literal·Variable Default·Directive Argument·Schema Default 값은 결과에 보존하지 않았습니다.</p>"
        "<div class='cards'>"
        + _card("Type", document.get("type_count", len(types)))
        + _card("Field", document.get("field_count", len(fields)))
        + _card("Operation", document.get("operation_count", len(operations)))
        + _card(
            "검토 후보",
            len(candidates),
            "high"
            if any(row.get("severity") == "high" for row in candidates)
            else "",
        )
        + _card(
            "외부 #import 미해석",
            references.get("external_import_comments", 0),
        )
        + "</div>"
        + (
            "<h3>Operation Surface</h3><div class='table-wrap'><table><thead><tr>"
            "<th>#</th><th>Kind</th><th>Name</th><th>Variables (values omitted)</th>"
            "<th>Top-level fields</th><th>Introspection</th><th>Literal args</th>"
            "<th>Sensitive literal args</th></tr></thead><tbody>"
            + "".join(operation_rows)
            + "</tbody></table></div>"
            if operation_rows
            else "<p class='muted'>해석 가능한 Operation이 없습니다.</p>"
        )
        + (
            "<h3>Schema Field Surface</h3><div class='table-wrap'><table><thead><tr>"
            "<th>Coordinate</th><th>Root</th><th>Type</th><th>Arguments</th>"
            "<th>Directives</th><th>Auth heuristic</th><th>Sensitive name</th>"
            "<th>Deprecated</th></tr></thead><tbody>"
            + "".join(field_rows)
            + "</tbody></table></div>"
            if field_rows
            else "<p class='muted'>해석 가능한 Schema Field가 없습니다.</p>"
        )
        + (
            "<h3>Type Surface</h3><div class='table-wrap'><table><thead><tr>"
            "<th>Name</th><th>Kind</th><th>Fields</th><th>Implements·Members</th>"
            "<th>Directives</th><th>Sensitive fields</th></tr></thead><tbody>"
            + "".join(type_rows)
            + "</tbody></table></div>"
            if type_rows
            else "<p class='muted'>해석 가능한 Schema Type이 없습니다.</p>"
        )
        + (
            "<h3>수동 검토 후보</h3><div class='table-wrap'><table><thead><tr>"
            "<th>Severity</th><th>Confidence</th><th>Title</th><th>Operations</th>"
            "<th>Fields</th><th>Fact</th><th>Uncertainty</th></tr></thead><tbody>"
            + "".join(candidate_rows)
            + "</tbody></table></div>"
            if candidate_rows
            else "<p class='muted'>계약 구조 기반 검토 후보가 없습니다.</p>"
        )
        + _list(
            "GraphQL 계약 분석 한계",
            document.get("limitations", [])
            if isinstance(document.get("limitations"), (list, tuple))
            else [],
        )
        + (
            "<p class='muted'>Query "
            f"{_e(counts.get('query_operations', 0))}개 · Mutation "
            f"{_e(counts.get('mutation_operations', 0))}개 · Subscription "
            f"{_e(counts.get('subscription_operations', 0))}개 · "
            "민감 이름 Schema 표면 "
            f"{_e(counts.get('sensitive_schema_fields', 0))}개</p>"
        )
        + "</section>"
    )


def _dynamic_section(
    dynamic: Mapping[str, object],
    behavior: Mapping[str, object],
    chain: Mapping[str, object],
) -> str:
    if not dynamic:
        return "<section><h2>동적 행위 조사</h2><p class='muted'>동적 세션을 실행하지 않았습니다.</p></section>"
    sysmon = dynamic.get("sysmon")
    sysmon = sysmon if isinstance(sysmon, Mapping) else {}
    etw = dynamic.get("etw")
    etw = etw if isinstance(etw, Mapping) else {}
    anti_debug = dynamic.get("dynamic_anti_debugging")
    anti_debug = anti_debug if isinstance(anti_debug, Mapping) else {}
    anti_correlation = anti_debug.get("correlation")
    anti_correlation = (
        anti_correlation if isinstance(anti_correlation, Mapping) else {}
    )
    anti_findings = _rows(anti_debug.get("findings"))
    findings = _rows(behavior.get("findings"))
    processes = _rows(behavior.get("process_tree"))
    steps = _rows(chain.get("steps"))
    sections = [
        "<section><h2>동적 행위 조사</h2>",
        f"<p><span class='badge {_e(behavior.get('risk_level', 'info'))}'>"
        f"{_e(behavior.get('risk_level', 'unknown'))} · {_e(behavior.get('risk_score', 0))}/100</span> "
        f"Confidence: {_e(behavior.get('confidence', 'unknown'))}</p>",
        f"<p>{_e(dynamic.get('message', ''))}</p>",
        "<div class='cards'>",
        _card("Timeline Event", len(_rows(dynamic.get("events")))),
        _card("Process", len(processes)),
        _card("행위 Finding", len(findings)),
        _card("Sysmon", sysmon.get("status", "not requested")),
        _card("VM Agent ETW", etw.get("status", "not requested")),
        _card("File I/O", len(_rows(dynamic.get("file_io")))),
        _card("Thread", len(_rows(dynamic.get("thread_events")))),
        _card("Handle", len(_rows(dynamic.get("handle_events")))),
        _card(
            "동적 Anti-Debug",
            anti_debug.get("assessment", "not observed"),
        ),
        _card("Anti-Debug 관찰", anti_debug.get("observation_count", 0)),
        "</div>",
        (
            "<p class='muted'>ETW raw "
            f"{_e(etw.get('raw_event_count', 0))}건 · normalized "
            f"{_e(etw.get('normalized_event_count', 0))}건 · rejected "
            f"{_e(etw.get('rejected_event_count', 0))}건 · SHA-256 "
            f"{_e(etw.get('raw_sha256', '-'))}</p>"
            if etw.get("requested")
            else ""
        ),
        (
            "<h3>격리 동적 Anti-Debug 관찰</h3>"
            f"<p>상태 {_e(anti_debug.get('status', 'unknown'))} · "
            f"평가 {_e(anti_debug.get('assessment', 'unknown'))} · "
            f"원시 {_e(anti_debug.get('raw_observation_count', 0))}건 · "
            f"정규화 {_e(anti_debug.get('observation_count', 0))}건 · "
            f"제외 {_e(anti_debug.get('rejected_observation_count', 0))}건 · "
            f"SHA-256 {_e(anti_debug.get('raw_sha256', '-'))}</p>"
            f"<p>정적·동적 같은 기법군 "
            f"{_e(anti_correlation.get('matched_family_count', 0))}개 · "
            "Observer가 Timing과 행위를 바꿀 수 있으며 탐지 성공·우회 효과·"
            "악성 의도는 확정하지 않습니다.</p>"
            + _dynamic_anti_debug_table(anti_findings)
            + _list(
                "동적 Anti-Debug 한계",
                anti_debug.get("limitations", [])
                if isinstance(anti_debug.get("limitations"), list)
                else [],
            )
            if anti_debug.get("status") != "not_requested"
            else ""
        ),
        "<h3>관찰 근거 흐름</h3>",
        f"<p>{_e(chain.get('summary', '저장된 결과에 공격 흐름 모델이 없습니다.'))}</p>",
        "<p class='notice'>아래 연결은 관찰 시각과 Process 계보를 설명하며 인과관계를 확정하지 않습니다.</p>",
        _chain_table(steps),
        "<h3>Process tree</h3>",
        _process_table(processes),
        "<h3>우선 조사 Finding</h3>",
        _dynamic_finding_table(findings),
        _list("공격 흐름 한계", chain.get("limitations", []) if isinstance(chain.get("limitations"), list) else []),
        _list("동적 분석 한계", behavior.get("limitations", []) if isinstance(behavior.get("limitations"), list) else []),
        "</section>",
    ]
    return "".join(sections)


def _dynamic_anti_debug_table(findings: list[dict]) -> str:
    if not findings:
        return "<p class='muted'>정규화된 동적 Anti-Debug 관찰 후보가 없습니다.</p>"
    rows = []
    for row in findings:
        actions = row.get("actions")
        action_text = (
            " / ".join(str(value) for value in actions)
            if isinstance(actions, list)
            else ""
        )
        rows.append(
            "<tr>"
            f"<td>{_e(row.get('confidence', ''))}</td>"
            f"<td>{_e(row.get('technique_id', ''))}</td>"
            f"<td>{_e(row.get('family', ''))}</td>"
            f"<td>{_e(row.get('observation_count', 0))}</td>"
            f"<td>{_e(action_text)}</td>"
            f"<td>{_e(row.get('interpretation', ''))}</td>"
            "</tr>"
        )
    return (
        "<table><thead><tr><th>Confidence</th><th>Technique</th>"
        "<th>Family</th><th>관찰</th><th>Actions</th><th>Interpretation</th>"
        "</tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table>"
    )


def _comparison_section(comparison: Mapping[str, object]) -> str:
    if not comparison:
        return "<section><h2>재실행 비교</h2><p class='muted'>이 분석에는 같은 SHA-256의 이전 실행 비교가 없습니다.</p></section>"
    counts = comparison.get("counts")
    counts = counts if isinstance(counts, Mapping) else {}
    baseline = comparison.get("baseline")
    baseline = baseline if isinstance(baseline, Mapping) else {}
    compatibility = comparison.get("collection_compatibility")
    compatibility = compatibility if isinstance(compatibility, Mapping) else {}
    differences = _rows(compatibility.get("differences"), 32)
    priority = _rows(comparison.get("priority"), 500)
    categories = comparison.get("categories")
    categories = categories if isinstance(categories, Mapping) else {}
    sections = [
        "<section><h2>재실행 비교</h2><div class='cards'>",
        _card("신규 관찰", counts.get("added", 0), "high" if counts.get("high_priority_added", 0) else ""),
        _card("재관찰되지 않음", counts.get("not_reobserved", 0)),
        _card("반복 관찰", counts.get("persistent", 0)),
        _card("비교 신뢰도", comparison.get("confidence", "none")),
        "</div>",
        f"<p>{_e(comparison.get('summary', ''))}</p>",
        f"<p class='meta'>상태 {_e(comparison.get('status', 'unknown'))} · 기준선 {_e(baseline.get('created_at', '없음'))} · SHA-256 {_e(comparison.get('target_sha256', ''))}</p>",
        "<p class='notice'>재관찰되지 않은 항목은 제거·해결을 뜻하지 않으며 수집 누락이나 실행 분기 차이일 수 있습니다.</p>",
    ]
    if differences:
        sections.append("<h3>수집 범위 차이</h3><ul>")
        for row in differences:
            sections.append(
                f"<li>{_e(row.get('label', row.get('field', '')))}: "
                f"{_e(row.get('baseline'))} → {_e(row.get('current'))}</li>"
            )
        sections.append("</ul>")
    if categories:
        rows = []
        for row in categories.values():
            if not isinstance(row, Mapping):
                continue
            added = _rows(row.get("added"), 5)
            removed = _rows(row.get("not_reobserved"), 5)
            rows.append(
                "<tr>"
                + "".join(
                    f"<td>{_e(value)}</td>"
                    for value in (
                        row.get("label", ""),
                        row.get("added_count", 0),
                        row.get("not_reobserved_count", 0),
                        row.get("persistent_count", 0),
                        "; ".join(str(item.get("label", "")) for item in added),
                        "; ".join(str(item.get("label", "")) for item in removed),
                    )
                )
                + "</tr>"
            )
        sections.append(
            "<h3>영역별 변화</h3><div class='table-wrap'><table><thead><tr><th>영역</th><th>신규</th><th>재관찰 안 됨</th><th>반복</th><th>신규 예시</th><th>재관찰 안 된 예시</th></tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table></div>"
        )
    if priority:
        rows = []
        for row in priority:
            rows.append(
                "<tr>"
                + "".join(
                    f"<td>{_e(value)}</td>"
                    for value in (
                        row.get("severity", ""),
                        row.get("category_label", ""),
                        row.get("label", ""),
                        row.get("source", ""),
                        row.get("reason", ""),
                    )
                )
                + "</tr>"
            )
        sections.append(
            "<h3>신규 관찰 우선순위</h3><div class='table-wrap'><table><thead><tr><th>Severity</th><th>영역</th><th>관찰</th><th>Source</th><th>해석 경계</th></tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table></div>"
        )
    limitations = comparison.get("limitations")
    sections.append(
        _list("비교 한계", limitations if isinstance(limitations, list) else [])
    )
    sections.append("</section>")
    return "".join(sections)


def _chain_table(steps: list[dict]) -> str:
    if not steps:
        return "<p class='muted'>규칙과 직접 연결된 시간순 단계가 없습니다.</p>"
    rows = []
    for step in steps:
        technique = " ".join(
            value for value in (str(step.get("technique_id", "")), str(step.get("technique_name", ""))) if value
        )
        rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    step.get("sequence", ""),
                    step.get("timestamp") or "순서 미확인",
                    " / ".join(str(value) for value in step.get("phase_labels", [])),
                    step.get("severity", ""),
                    step.get("process", ""),
                    step.get("pid", ""),
                    technique or "-",
                    step.get("title", ""),
                    step.get("target", ""),
                    step.get("reason", ""),
                    ", ".join(str(value) for value in step.get("evidence_event_indexes", [])),
                )
            )
            + "</tr>"
        )
    return "<div class='table-wrap'><table><thead><tr><th>#</th><th>Time</th><th>Phase candidate</th><th>Severity</th><th>Process</th><th>PID</th><th>ATT&amp;CK candidate</th><th>Observed finding</th><th>Target</th><th>Reason</th><th>Event index</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"


def _process_table(processes: list[dict]) -> str:
    if not processes:
        return "<p class='muted'>Process 계보가 없습니다.</p>"
    rows = []
    for process in processes:
        rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    process.get("depth", 0),
                    process.get("name") or process.get("image", ""),
                    process.get("pid", ""),
                    process.get("parent_key", ""),
                    process.get("risk_level", ""),
                    process.get("risk_score", 0),
                    process.get("event_count", 0),
                    process.get("command_line", ""),
                )
            )
            + "</tr>"
        )
    return "<div class='table-wrap'><table><thead><tr><th>Depth</th><th>Process</th><th>PID</th><th>Parent key</th><th>Risk</th><th>Score</th><th>Events</th><th>Command</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"


def _dynamic_finding_table(findings: list[dict]) -> str:
    if not findings:
        return "<p class='muted'>현재 규칙에 일치한 행위 Finding이 없습니다. 이는 안전 판정이 아닙니다.</p>"
    rows = []
    for finding in findings:
        technique = " ".join(
            value for value in (str(finding.get("technique_id", "")), str(finding.get("technique_name", ""))) if value
        )
        rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    finding.get("severity", ""),
                    finding.get("confidence", ""),
                    technique or "-",
                    finding.get("process", ""),
                    finding.get("pid", ""),
                    finding.get("title", ""),
                    finding.get("target", ""),
                    finding.get("reason", ""),
                    ", ".join(str(value) for value in finding.get("evidence_event_indexes", [])),
                )
            )
            + "</tr>"
        )
    return "<div class='table-wrap'><table><thead><tr><th>Severity</th><th>Confidence</th><th>ATT&amp;CK candidate</th><th>Process</th><th>PID</th><th>Title</th><th>Target</th><th>Reason</th><th>Event index</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"


def _network_section(flows, counts: Mapping[str, int]) -> str:
    sections = [
        "<section><h2>Network Evidence</h2><div class='cards'>",
        _card("Flows", len(flows)),
        _card("High", counts["high"], "high"),
        _card("Medium", counts["medium"], "medium"),
        _card("Alerts", sum(bool(flow.alerts) for flow in flows)),
        "</div><h3>Prioritized flows</h3>",
        _flow_table(flows),
    ]
    for index, flow in enumerate(flows, 1):
        sections.extend(
            [
                f"<div class='flow'><h3>{index}. {_e(flow.protocol.upper())} {_e(flow.source)}:{_e(flow.source_port)} → {_e(flow.destination)}:{_e(flow.destination_port)}</h3>",
                f"<p><span class='badge {_e(flow.risk_level)}'>{_e(flow.risk_level)} · {_e(flow.risk_score)}/100</span> Confidence: {_e(flow.confidence)} · Sources: {_e(', '.join(flow.sources))}</p>",
                _list("Risk reasons", flow.risk_reasons),
                _list("Domains", flow.domains),
                _list("Alerts / notices", flow.alerts),
                _list("Conflicts", flow.conflicts),
                "<div class='table-wrap'><table><thead><tr><th>Time</th><th>Tool</th><th>Event</th><th>Direction</th><th>Domain</th><th>Alert</th><th>Severity</th></tr></thead><tbody>",
            ]
        )
        for event in flow.related_events:
            direction = f"{event.source}:{event.source_port or '-'} → {event.destination}:{event.destination_port or '-'}"
            sections.append(
                "<tr>"
                + "".join(
                    f"<td>{_e(value)}</td>"
                    for value in (
                        event.timestamp if event.timestamp is not None else "-",
                        event.source_tool,
                        event.event_type,
                        direction,
                        event.domain or "-",
                        event.alert or "-",
                        event.alert_severity if event.alert_severity is not None else "-",
                    )
                )
                + "</tr>"
            )
        sections.append("</tbody></table></div></div>")
    sections.append("</section>")
    return "".join(sections)


def _plugin_section(plugins) -> str:
    if not plugins:
        return "<section><h2>Plugin 실행</h2><p class='muted'>이 보고서에 연결된 Plugin 실행 결과가 없습니다.</p></section>"
    rows = []
    for plugin in plugins:
        rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    plugin.plugin_id,
                    plugin.status,
                    plugin.risk,
                    plugin.approval_state,
                    plugin.summary or plugin.message,
                    ", ".join(plugin.cautions) or "-",
                    plugin.run_directory or "-",
                )
            )
            + "</tr>"
        )
    return "<section><h2>Plugin 실행</h2><div class='table-wrap'><table><thead><tr><th>Plugin</th><th>Status</th><th>Risk</th><th>Approval</th><th>Summary</th><th>Cautions</th><th>Run directory</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table></div></section>"


def _e(value: object) -> str:
    return html.escape("-" if value is None else str(value), quote=True)


def _card(label: str, value: object, level: str = "") -> str:
    return f"<div class='card {_e(level)}'><strong>{_e(value)}</strong><span>{_e(label)}</span></div>"


def _list(title: str | None, values: Iterable[object]) -> str:
    items = tuple(values)
    heading = f"<h3>{_e(title)}</h3>" if title else ""
    if not items:
        return heading + "<p class='muted'>관찰되지 않았습니다.</p>"
    return heading + "<ul>" + "".join(f"<li>{_e(item)}</li>" for item in items) + "</ul>"


def _flow_table(flows) -> str:
    if not flows:
        return "<p class='muted'>상관분석된 5-tuple Flow가 없습니다.</p>"
    rows = []
    for flow in flows:
        rows.append(
            "<tr>"
            + "".join(
                f"<td>{_e(value)}</td>"
                for value in (
                    flow.risk_level,
                    flow.risk_score,
                    flow.protocol,
                    f"{flow.source}:{flow.source_port or '-'}",
                    f"{flow.destination}:{flow.destination_port or '-'}",
                    ", ".join(flow.domains) or "-",
                    ", ".join(flow.sources),
                    len(flow.related_events),
                )
            )
            + "</tr>"
        )
    return "<div class='table-wrap'><table><thead><tr><th>Risk</th><th>Score</th><th>Protocol</th><th>Source</th><th>Destination</th><th>Domains</th><th>Sources</th><th>Events</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"


def _rows(value: object, limit: int = 10_000) -> list[dict]:
    if not isinstance(value, (list, tuple)):
        return []
    return [dict(item) for item in value[:limit] if isinstance(item, Mapping)]


def _integer(value: object) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return max(0, min(value, 100))
    return 0


def _tri_state(value: object) -> str:
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return "unknown"


def _risk_level(score: int) -> str:
    if score >= 60:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 20:
        return "medium"
    if score > 0:
        return "low"
    return "info"


_CSS = """
:root{color-scheme:light;--ink:#172033;--muted:#667085;--line:#dfe4ec;--panel:#f7f9fc;--accent:#405cf5}
*{box-sizing:border-box}body{margin:0;background:#eef2f7;color:var(--ink);font:14px/1.55 system-ui,-apple-system,Segoe UI,sans-serif}main{max-width:1280px;margin:auto;padding:40px 24px}header,section{background:white;border:1px solid var(--line);border-radius:14px;padding:24px;margin-bottom:18px}h1{font-size:30px;margin:.15em 0}h2{font-size:20px;margin:0 0 16px}h3{font-size:15px;margin:18px 0 8px}.eyebrow{color:var(--accent);font-weight:700;letter-spacing:.12em}.meta,.muted,.footer{color:var(--muted)}.cards{display:grid;grid-template-columns:repeat(4,minmax(120px,1fr));gap:12px}.card{background:var(--panel);border-left:4px solid #98a2b3;border-radius:8px;padding:14px}.card strong{display:block;font-size:24px}.card span{color:var(--muted)}.card.high,.card.critical{border-color:#d92d20}.card.medium{border-color:#f79009}.notice{padding:12px;background:#fff7e8;border-radius:8px}.table-wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:12px}th,td{border-bottom:1px solid var(--line);padding:9px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:var(--panel);white-space:nowrap}.badge{display:inline-block;border-radius:999px;padding:3px 9px;background:#eef2f6;font-weight:700}.badge.high,.badge.critical{background:#fee4e2;color:#b42318}.badge.medium{background:#fef0c7;color:#b54708}.badge.low{background:#e0f2fe;color:#026aa2}.flow{break-inside:avoid-page;border-top:1px solid var(--line);padding-top:8px;margin-top:16px}ul{margin-top:6px}@media(max-width:700px){.cards{grid-template-columns:repeat(2,1fr)}main{padding:16px}}@media print{body{background:white}main{max-width:none;padding:0}header,section{border:0;border-radius:0;padding:12px 0;margin:0 0 14px}.notice{border:1px solid #e5b65c}@page{size:A4;margin:14mm}}
"""
