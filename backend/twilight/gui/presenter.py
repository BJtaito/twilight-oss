from __future__ import annotations

import html
import json
from typing import Any

from twilight.models import AnalysisResult
from twilight.pipeline import IntegratedAnalysisResult


def result_document(result: AnalysisResult | IntegratedAnalysisResult) -> dict[str, Any]:
    return result.to_dict()


def result_json(result: AnalysisResult | IntegratedAnalysisResult) -> str:
    return json.dumps(result_document(result), ensure_ascii=False, indent=2)


def summary_html(result: AnalysisResult | IntegratedAnalysisResult) -> str:
    primary = result.primary if isinstance(result, IntegratedAnalysisResult) else result
    parts = [
        f"<h2>{html.escape(primary.target_name)}</h2>",
        f"<p>{html.escape(primary.summary)}</p>",
        "<h3>확인된 사실</h3><ul>",
    ]
    parts.extend(
        f"<li><b>{html.escape(item.label)}</b>: {html.escape(str(item.value))}</li>"
        for item in primary.evidence
    )
    parts.append("</ul>")
    if primary.findings:
        parts.append("<h3>1차 분석 결과</h3><ul>")
        parts.extend(
            f"<li><b>{html.escape(item.title)}</b>: "
            f"{html.escape(item.interpretation)}</li>"
            for item in primary.findings
        )
        parts.append("</ul>")
    if isinstance(result, IntegratedAnalysisResult):
        parts.append(f"<h3>심화 분석</h3><p>{html.escape(result.summary)}</p><ul>")
        for plugin in result.plugin_results:
            description = plugin.summary or plugin.message
            parts.append(
                f"<li><b>{html.escape(plugin.plugin_id)}</b> "
                f"[{html.escape(plugin.status)}]: {html.escape(description)}</li>"
            )
        parts.append("</ul>")
        if result.execution_activity is not None:
            parts.append(
                "<h3>실행 상태</h3><p>"
                f"{html.escape(result.execution_activity.summary)} "
                f"{html.escape(result.execution_activity.isolated_summary)}</p>"
            )
    if primary.disassembly is not None:
        count = len(primary.disassembly.get("instructions", []))
        parts.append(
            f"<h3>1차 디스어셈블</h3><p>Entry Point와 실행 Section에서 "
            f"{count}개 명령어를 선형 정적 분석했습니다.</p>"
        )
    if primary.anti_debugging is not None:
        parts.append(
            f"<h3>정적 안티 디버깅</h3><p>평가: "
            f"{html.escape(str(primary.anti_debugging.get('assessment', '-')))} · "
            f"지표 {int(primary.anti_debugging.get('indicator_count', 0))}개</p>"
        )
    if primary.control_flow is not None:
        functions = len(primary.control_flow.get("function_candidates", []))
        scoped_functions = len(primary.control_flow.get("function_graphs", []))
        blocks = len(primary.control_flow.get("basic_blocks", []))
        edges = len(primary.control_flow.get("edges", []))
        cross_edges = sum(
            isinstance(row, dict) and row.get("scope") == "cross-function"
            for row in primary.control_flow.get("edges", [])
        )
        parts.append(
            f"<h3>정적 Code Flow</h3><p>함수 후보 {functions}개 · "
            f"함수 CFG 범위 {scoped_functions}개 · Basic Block {blocks}개 · "
            f"CFG Edge {edges}개 · 교차 함수 Edge {cross_edges}개</p>"
        )
    if primary.api_hash_analysis is not None:
        api_hash = primary.api_hash_analysis
        dictionary = api_hash.get("dictionary")
        dictionary = dictionary if isinstance(dictionary, dict) else {}
        parts.append(
            "<h3>API Hash 사전 대조</h3><p>"
            f"내장 API 이름 {int(dictionary.get('api_name_count', 0))}개 · "
            f"Algorithm {int(dictionary.get('algorithm_count', 0))}개 · "
            f"관찰 상수 {int(api_hash.get('observed_constant_count', 0))}개 · "
            f"일치 후보 {int(api_hash.get('match_count', 0))}개 · "
            "원래 API·호출 미확정</p>"
        )
    if primary.pe_metadata is not None:
        metadata = primary.pe_metadata
        counts = metadata.get("counts")
        counts = counts if isinstance(counts, dict) else {}
        authenticode = metadata.get("authenticode")
        authenticode = authenticode if isinstance(authenticode, dict) else {}
        parts.append(
            "<h3>PE 출처·리소스 구조 분석</h3><p>"
            f"Resource {int(counts.get('resources', 0))}개 · "
            f"Debug {int(counts.get('debug_entries', 0))}개 · "
            f"Rich {int(counts.get('rich_entries', 0))}개 · "
            f"Certificate {int(counts.get('certificates', 0))}개 · "
            f"Authenticode 구조 "
            f"{html.escape(str(authenticode.get('status', 'unknown')))} · "
            f"검토 후보 {int(counts.get('review_candidates', 0))}개 · "
            "Payload 원문·PDB Directory 미보존 · Trust 미검증</p>"
        )
    if primary.authenticode_verification is not None:
        verification = primary.authenticode_verification
        verdict = verification.get("verdict")
        verdict = verdict if isinstance(verdict, dict) else {}
        parts.append(
            "<h3>오프라인 Authenticode 신뢰 검증</h3><p>"
            f"상태 {html.escape(str(verdict.get('status', 'unknown')))} · "
            f"Trusted {html.escape(str(verdict.get('trusted', False)))} · "
            "Revocation 미확인 · 현재 Windows Trust Store 기준 · 대상 미실행</p>"
        )
    if primary.har_analysis is not None:
        har = primary.har_analysis
        counts = har.get("counts")
        counts = counts if isinstance(counts, dict) else {}
        parts.append(
            "<h3>오프라인 HAR 분석</h3><p>"
            f"Request·Response {int(har.get('entry_count', 0))}개 · "
            f"Redirect {int(counts.get('redirects', 0))}개 · "
            f"수동 검토 후보 {len(har.get('review_candidates', []))}개 · "
            "Body·Header·Cookie·Query 값 미보존</p>"
        )
    if primary.openapi_analysis is not None:
        openapi = primary.openapi_analysis
        references = openapi.get("references")
        references = references if isinstance(references, dict) else {}
        parts.append(
            "<h3>오프라인 API 계약 분석</h3><p>"
            f"{html.escape(str(openapi.get('specification', 'openapi')))} "
            f"{html.escape(str(openapi.get('specification_version', '')))} · "
            f"Operation {int(openapi.get('operation_count', 0))}개 · "
            f"Security Scheme {len(openapi.get('security_schemes', []))}개 · "
            f"수동 검토 후보 {len(openapi.get('review_candidates', []))}개 · "
            f"외부 $ref 미해석 {int(references.get('external', 0))}개 · "
            "Example·Default·Enum 값 미보존</p>"
        )
    if primary.graphql_analysis is not None:
        graphql = primary.graphql_analysis
        references = graphql.get("references")
        references = references if isinstance(references, dict) else {}
        parts.append(
            "<h3>오프라인 GraphQL 계약 분석</h3><p>"
            f"{html.escape(str(graphql.get('source_kind', 'graphql')))} · "
            f"Type {int(graphql.get('type_count', 0))}개 · "
            f"Field {int(graphql.get('field_count', 0))}개 · "
            f"Operation {int(graphql.get('operation_count', 0))}개 · "
            f"수동 검토 후보 {len(graphql.get('review_candidates', []))}개 · "
            f"외부 #import 미해석 "
            f"{int(references.get('external_import_comments', 0))}개 · "
            "Argument·Default·Directive 값 미보존</p>"
        )
    if primary.decompilation is not None:
        decompilation = primary.decompilation
        parts.append(
            "<h3>실제 디컴파일</h3><p>"
            f"상태: <b>{html.escape(str(decompilation.get('status', 'unknown')))}</b> · "
            f"Ghidra 함수 {int(decompilation.get('function_count', 0))}개 · "
            f"C 의사코드 {int(decompilation.get('decompiled_count', 0))}개<br>"
            f"{html.escape(str(decompilation.get('message', '')))}</p>"
        )
    if primary.dynamic_analysis is not None:
        dynamic = primary.dynamic_analysis
        sysmon = dynamic.get("sysmon", {})
        if not isinstance(sysmon, dict):
            sysmon = {}
        etw = dynamic.get("etw", {})
        if not isinstance(etw, dict):
            etw = {}
        anti_debug = dynamic.get("dynamic_anti_debugging", {})
        if not isinstance(anti_debug, dict):
            anti_debug = {}
        anti_correlation = anti_debug.get("correlation", {})
        if not isinstance(anti_correlation, dict):
            anti_correlation = {}
        behavior = dynamic.get("behavior_analysis", {})
        if not isinstance(behavior, dict):
            behavior = {}
        behavior_summary = (
            f" · 행위 위험도 {html.escape(str(behavior.get('risk_level', 'unknown')))} "
            f"{int(behavior.get('risk_score', 0))}/100 · "
            f"근거 {len(behavior.get('findings', []))}개"
            if behavior
            else ""
        )
        parts.append(
            "<h3>격리 동적 분석</h3><p>"
            f"상태: <b>{html.escape(str(dynamic.get('status', 'unknown')))}</b> · "
            f"이벤트 {int(dynamic.get('event_count', len(dynamic.get('events', []))))}개 · "
            f"프로세스 {len(dynamic.get('processes', []))}개 · "
            f"파일 변화 {len(dynamic.get('file_changes', []))}개 · "
            f"레지스트리 변화 {len(dynamic.get('registry_changes', []))}개 · "
            f"Sysmon {html.escape(str(sysmon.get('status', 'not_requested')))} · "
            f"VM Agent ETW {html.escape(str(etw.get('status', 'not_requested')))} · "
            f"File I/O {len(dynamic.get('file_io', []))}개 · "
            f"Thread {len(dynamic.get('thread_events', []))}개 · "
            f"Handle {len(dynamic.get('handle_events', []))}개 · "
            f"동적 Anti-Debug "
            f"{html.escape(str(anti_debug.get('assessment', 'not_observed')))} "
            f"{int(anti_debug.get('observation_count', 0))}개 · "
            f"같은 기법군 "
            f"{int(anti_correlation.get('matched_family_count', 0))}개"
            f"{behavior_summary}<br>"
            f"{html.escape(str(dynamic.get('message', '')))}</p>"
        )
    if primary.history_comparison is not None:
        comparison = primary.history_comparison
        counts = comparison.get("counts")
        counts = counts if isinstance(counts, dict) else {}
        baseline = comparison.get("baseline")
        baseline = baseline if isinstance(baseline, dict) else {}
        parts.append(
            "<h3>재실행 비교</h3><p>"
            f"상태: <b>{html.escape(str(comparison.get('status', 'unknown')))}</b> · "
            f"신뢰도 {html.escape(str(comparison.get('confidence', 'none')))} · "
            f"신규 {int(counts.get('added', 0))}개 · "
            f"재관찰되지 않음 {int(counts.get('not_reobserved', 0))}개 · "
            f"반복 {int(counts.get('persistent', 0))}개<br>"
            f"{html.escape(str(comparison.get('summary', '')))}"
            f"{'<br>기준선: ' + html.escape(str(baseline.get('created_at', ''))) if baseline else ''}"
            "</p>"
        )
    visible_limitations = primary.limitations[:8]
    parts.append(f"<h3>현재 분석의 한계 ({len(primary.limitations)}건)</h3><ul>")
    parts.extend(f"<li>{html.escape(item)}</li>" for item in visible_limitations)
    parts.append("</ul>")
    if len(primary.limitations) > len(visible_limitations):
        parts.append(
            f"<p>반복 설명을 줄이기 위해 {len(primary.limitations) - len(visible_limitations)}건은 "
            "원본 JSON에만 표시합니다.</p>"
        )
    return "".join(parts)


def surface_rows(result: AnalysisResult | IntegratedAnalysisResult) -> list[dict[str, Any]]:
    if not isinstance(result, IntegratedAnalysisResult) or result.surface_map is None:
        return []
    severities: dict[str, list[str]] = {}
    for finding in result.surface_map.findings:
        severities.setdefault(finding.node_id, []).append(finding.severity)
    order = {"unknown": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    parents: dict[str, str] = {}
    for edge in result.surface_map.edges:
        parents.setdefault(edge.target_id, edge.source_id)
    rows = []
    for node in result.surface_map.nodes:
        node_severities = severities.get(node.id, [])
        severity = max(node_severities, key=lambda value: order.get(value, 0), default="-")
        rows.append(
            {
                "id": node.id,
                "label": node.label,
                "method": node.method or "-",
                "status": str(node.status) if node.status is not None else "-",
                "state": "요청 완료" if node.observed else "발견 후보",
                "severity": severity,
                "depth": node.depth,
                "url": node.url,
                "parent_id": parents.get(node.id),
            }
        )
    return rows


def finding_rows(result: AnalysisResult | IntegratedAnalysisResult) -> list[dict[str, Any]]:
    if not isinstance(result, IntegratedAnalysisResult) or result.surface_map is None:
        return []
    nodes = {node.id: node for node in result.surface_map.nodes}
    return [
        {
            "severity": finding.severity,
            "score": f"{finding.score:.1f}" if finding.score is not None else "-",
            "endpoint": nodes[finding.node_id].label if finding.node_id in nodes else finding.node_id,
            "title": finding.title,
            "confidence": finding.confidence,
            "source": finding.source,
        }
        for finding in result.surface_map.findings
    ]
