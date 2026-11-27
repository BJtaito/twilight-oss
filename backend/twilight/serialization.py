from __future__ import annotations

from typing import Any

from twilight.models import (
    AnalysisResult,
    Classification,
    Confidence,
    Evidence,
    Finding,
    Recommendation,
    Severity,
)
from twilight.network_correlation import (
    CorrelatedNetworkEvent,
    CorrelatedNetworkEvidence,
)
from twilight.pipeline import (
    AnalysisExecutionActivity,
    IntegratedAnalysisResult,
    IntegratedPluginResult,
)
from twilight.web.surface import SurfaceEdge, SurfaceFinding, SurfaceMap, SurfaceNode


def restore_analysis_output(document: dict[str, Any]) -> AnalysisResult | IntegratedAnalysisResult:
    """Restore a saved analysis into the same typed view model used by live results."""

    if not isinstance(document, dict):
        raise ValueError("saved analysis result must be an object")
    if isinstance(document.get("primary"), dict):
        primary = _primary(document["primary"])
        plugins = [
            _plugin(item)
            for item in document.get("plugin_results", [])
            if isinstance(item, dict)
        ]
        surface = _surface(document.get("surface_map"))
        network = tuple(
            _network(item)
            for item in document.get("network_evidence", [])
            if isinstance(item, dict)
        )
        activity_doc = document.get("execution_activity")
        activity = (
            AnalysisExecutionActivity(
                active_approval_enabled=bool(activity_doc.get("active_approval_enabled")),
                selected_plugin_count=int(activity_doc.get("selected_plugin_count", len(plugins))),
                active_plugin_count=int(activity_doc.get("active_plugin_count", 0)),
                active_executed_count=int(activity_doc.get("active_executed_count", 0)),
                active_blocked_count=int(activity_doc.get("active_blocked_count", 0)),
                summary=str(activity_doc.get("summary", "저장된 이전 버전에는 실행 상태 요약이 없습니다.")),
                isolated_approval_enabled=bool(
                    activity_doc.get("isolated_approval_enabled")
                ),
                isolated_plugin_count=int(
                    activity_doc.get("isolated_plugin_count", 0)
                ),
                isolated_executed_count=int(
                    activity_doc.get("isolated_executed_count", 0)
                ),
                isolated_blocked_count=int(
                    activity_doc.get("isolated_blocked_count", 0)
                ),
                isolated_summary=str(
                    activity_doc.get(
                        "isolated_summary",
                        "저장된 이전 버전에는 격리 Executor 상태가 없습니다.",
                    )
                ),
            )
            if isinstance(activity_doc, dict)
            else _legacy_activity(plugins)
        )
        return IntegratedAnalysisResult(
            schema_version=str(document.get("schema_version", "unknown")),
            primary=primary,
            plugin_results=plugins,
            summary=str(document.get("summary", "")),
            surface_map=surface,
            network_evidence=network,
            execution_activity=activity,
        )
    return _primary(document)


def _primary(document: dict[str, Any]) -> AnalysisResult:
    classification = document.get("classification")
    if not isinstance(classification, dict):
        raise ValueError("saved analysis classification is missing")
    return AnalysisResult(
        schema_version=str(document.get("schema_version", "unknown")),
        analysis_id=str(document.get("analysis_id", "")),
        target_path=str(document.get("target_path", "")),
        target_name=str(document.get("target_name", "")),
        started_at=str(document.get("started_at", "")),
        finished_at=str(document.get("finished_at", "")),
        summary=str(document.get("summary", "")),
        classification=Classification(
            family=str(classification.get("family", "unknown")),
            kind=str(classification.get("kind", "unknown")),
            architecture=(
                str(classification["architecture"])
                if classification.get("architecture") is not None
                else None
            ),
            details=(
                dict(classification.get("details", {}))
                if isinstance(classification.get("details"), dict)
                else {}
            ),
        ),
        scanner_backend=str(document.get("scanner_backend", "unknown")),
        evidence=[Evidence(**item) for item in document.get("evidence", []) if _keys(item, "id", "source", "label", "value")],
        findings=[_finding(item) for item in document.get("findings", []) if isinstance(item, dict)],
        recommendations=[_recommendation(item) for item in document.get("recommendations", []) if isinstance(item, dict)],
        limitations=[str(item) for item in document.get("limitations", [])],
        disassembly=_optional_dict(document, "disassembly"),
        imports=_optional_list(document, "imports"),
        anti_debugging=_optional_dict(document, "anti_debugging"),
        api_hash_analysis=_optional_dict(document, "api_hash_analysis"),
        pe_metadata=_optional_dict(document, "pe_metadata"),
        authenticode_verification=_optional_dict(
            document,
            "authenticode_verification",
        ),
        tls_callbacks=_optional_list(document, "tls_callbacks"),
        control_flow=_optional_dict(document, "control_flow"),
        cross_references=_optional_dict(document, "cross_references"),
        exports=_optional_list(document, "exports"),
        strings=_optional_list(document, "strings"),
        string_analysis=_optional_dict(document, "string_analysis"),
        review_queue=_optional_dict(document, "review_queue"),
        packet_analysis=_optional_dict(document, "packet_analysis"),
        har_analysis=_optional_dict(document, "har_analysis"),
        openapi_analysis=_optional_dict(document, "openapi_analysis"),
        graphql_analysis=_optional_dict(document, "graphql_analysis"),
        runtime_functions=_optional_list(document, "runtime_functions"),
        function_roles=_optional_dict(document, "function_roles"),
        decompilation=_optional_dict(document, "decompilation"),
        dynamic_analysis=_optional_dict(document, "dynamic_analysis"),
        history_comparison=_optional_dict(document, "history_comparison"),
        analysis_policy=_optional_dict(document, "analysis_policy"),
    )


def _finding(item: dict[str, Any]) -> Finding:
    return Finding(
        id=str(item.get("id", "")),
        title=str(item.get("title", "")),
        severity=_enum(Severity, item.get("severity"), Severity.INFO),
        confidence=_enum(Confidence, item.get("confidence"), Confidence.LOW),
        fact=str(item.get("fact", "")),
        interpretation=str(item.get("interpretation", "")),
        uncertainty=str(item.get("uncertainty", "")),
        evidence_ids=tuple(str(value) for value in item.get("evidence_ids", [])),
    )


def _recommendation(item: dict[str, Any]) -> Recommendation:
    return Recommendation(
        plugin_id=str(item.get("plugin_id", "")),
        title=str(item.get("title", "")),
        reason=str(item.get("reason", "")),
        impact=str(item.get("impact", "")),
        requires_confirmation=bool(item.get("requires_confirmation", True)),
    )


def _plugin(item: dict[str, Any]) -> IntegratedPluginResult:
    return IntegratedPluginResult(
        plugin_id=str(item.get("plugin_id", "")),
        status=str(item.get("status", "")),
        message=str(item.get("message", "")),
        summary=str(item.get("summary", "")),
        facts=tuple(str(value) for value in item.get("facts", [])),
        cautions=tuple(str(value) for value in item.get("cautions", [])),
        next_actions=tuple(str(value) for value in item.get("next_actions", [])),
        command=tuple(str(value) for value in item.get("command", [])),
        run_directory=_optional_text(item.get("run_directory")),
        stdout_path=_optional_text(item.get("stdout_path")),
        stderr_path=_optional_text(item.get("stderr_path")),
        risk=str(item.get("risk", "read_only")),
        requires_approval=bool(item.get("requires_approval", False)),
        approval_state=str(item.get("approval_state", "unknown")),
        executed=bool(item.get("executed", bool(item.get("command")))),
        runtime=str(item.get("runtime", "host")),
        isolated_execution_approved=bool(
            item.get("isolated_execution_approved", False)
        ),
        executor=(
            dict(item["executor"])
            if isinstance(item.get("executor"), dict)
            else None
        ),
    )


def _surface(value: object) -> SurfaceMap | None:
    if not isinstance(value, dict):
        return None
    return SurfaceMap(
        schema_version=str(value.get("schema_version", "1.0")),
        root_url=str(value.get("root_url", "")),
        nodes=[SurfaceNode(**_tuple_fields(item, "discovered_by")) for item in value.get("nodes", []) if isinstance(item, dict)],
        edges=[SurfaceEdge(**item) for item in value.get("edges", []) if _keys(item, "source_id", "target_id", "relation")],
        findings=[SurfaceFinding(**_tuple_fields(item, "cwe_ids", "cve_ids")) for item in value.get("findings", []) if isinstance(item, dict)],
        crawl=dict(value["crawl"]) if isinstance(value.get("crawl"), dict) else None,
        limitations=[str(item) for item in value.get("limitations", [])],
    )


def _network(item: dict[str, Any]) -> CorrelatedNetworkEvidence:
    events = tuple(
        CorrelatedNetworkEvent(**event)
        for event in item.get("related_events", [])
        if isinstance(event, dict)
    )
    return CorrelatedNetworkEvidence(
        flow_key=str(item.get("flow_key", "")),
        first_seen=item.get("first_seen"),
        last_seen=item.get("last_seen"),
        protocol=str(item.get("protocol", "")),
        source=str(item.get("source", "")),
        source_port=item.get("source_port"),
        destination=str(item.get("destination", "")),
        destination_port=item.get("destination_port"),
        domains=tuple(str(value) for value in item.get("domains", [])),
        event_types=tuple(str(value) for value in item.get("event_types", [])),
        sources=tuple(str(value) for value in item.get("sources", [])),
        alerts=tuple(str(value) for value in item.get("alerts", [])),
        conflicts=tuple(str(value) for value in item.get("conflicts", [])),
        confidence=str(item.get("confidence", "low")),
        risk_score=int(item.get("risk_score", 0)),
        risk_level=str(item.get("risk_level", "informational")),
        risk_reasons=tuple(str(value) for value in item.get("risk_reasons", [])),
        related_events=events,
    )


def _legacy_activity(plugins: list[IntegratedPluginResult]) -> AnalysisExecutionActivity:
    active = [item for item in plugins if item.risk == "active"]
    isolated = [item for item in plugins if item.runtime in {"wsl", "docker", "vm"}]
    return AnalysisExecutionActivity(
        active_approval_enabled=any(item.approval_state == "approved" for item in active),
        selected_plugin_count=len(plugins),
        active_plugin_count=len(active),
        active_executed_count=sum(item.executed for item in active),
        active_blocked_count=sum(item.status == "blocked" for item in active),
        summary="이 결과는 이전 schema에서 복원되어 능동 승인 상태가 일부 추정값일 수 있습니다.",
        isolated_approval_enabled=any(
            item.isolated_execution_approved for item in isolated
        ),
        isolated_plugin_count=len(isolated),
        isolated_executed_count=sum(item.executed for item in isolated),
        isolated_blocked_count=sum(item.status == "blocked" for item in isolated),
        isolated_summary=(
            "이 결과는 이전 schema에서 복원되어 격리 Executor 승인 상태가 일부 "
            "추정값일 수 있습니다."
        ),
    )


def _keys(value: object, *keys: str) -> bool:
    return isinstance(value, dict) and all(key in value for key in keys)


def _tuple_fields(item: dict[str, Any], *names: str) -> dict[str, Any]:
    result = dict(item)
    for name in names:
        result[name] = tuple(str(value) for value in result.get(name, []))
    return result


def _optional_dict(document: dict[str, Any], key: str) -> dict[str, Any] | None:
    value = document.get(key)
    return dict(value) if isinstance(value, dict) else None


def _optional_list(document: dict[str, Any], key: str) -> list[Any] | None:
    value = document.get(key)
    return list(value) if isinstance(value, list) else None


def _optional_text(value: object) -> str | None:
    return str(value) if value is not None else None


def _enum(enum_type, value: object, default):
    try:
        return enum_type(value)
    except (TypeError, ValueError):
        return default
