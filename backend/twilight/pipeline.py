from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

from twilight.models import AnalysisResult
from twilight.control import CancelCheck, PauseCheckpoint, ProgressCallback, checkpoint, report
from twilight.plugins import PluginRegistry, PluginRunner, RunStatus
from twilight.web.crawler import SiteCrawler
from twilight.web.surface import SurfaceMap, SurfaceMapBuilder, build_surface_map
from twilight.network_correlation import CorrelatedNetworkEvidence, correlate_network_outputs
from twilight.web.client import WebClient
from twilight.web.scope import BountyScope, ScopeError


@dataclass(frozen=True, slots=True)
class IntegratedPluginResult:
    plugin_id: str
    status: str
    message: str
    summary: str
    facts: tuple[str, ...]
    cautions: tuple[str, ...]
    next_actions: tuple[str, ...]
    command: tuple[str, ...]
    run_directory: str | None
    stdout_path: str | None
    stderr_path: str | None
    risk: str = "read_only"
    requires_approval: bool = False
    approval_state: str = "not_required"
    executed: bool = False
    runtime: str = "host"
    isolated_execution_approved: bool = False
    executor: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class AnalysisExecutionActivity:
    active_approval_enabled: bool
    selected_plugin_count: int
    active_plugin_count: int
    active_executed_count: int
    active_blocked_count: int
    summary: str
    isolated_approval_enabled: bool = False
    isolated_plugin_count: int = 0
    isolated_executed_count: int = 0
    isolated_blocked_count: int = 0
    isolated_summary: str = ""


@dataclass(slots=True)
class IntegratedAnalysisResult:
    schema_version: str
    primary: AnalysisResult
    plugin_results: list[IntegratedPluginResult]
    summary: str
    surface_map: SurfaceMap | None = None
    network_evidence: tuple[CorrelatedNetworkEvidence, ...] = ()
    execution_activity: AnalysisExecutionActivity | None = None

    def to_dict(self) -> dict[str, Any]:
        data = {
            "schema_version": self.schema_version,
            "summary": self.summary,
            "primary": self.primary.to_dict(),
            "plugin_results": [asdict(item) for item in self.plugin_results],
        }
        if self.surface_map is not None:
            data["surface_map"] = self.surface_map.to_dict()
        if self.network_evidence:
            data["network_evidence"] = [item.to_dict() for item in self.network_evidence]
        if self.execution_activity is not None:
            data["execution_activity"] = asdict(self.execution_activity)
        return data


def run_analysis_pipeline(
    primary: AnalysisResult,
    target: str | Path,
    registry: PluginRegistry,
    runner: PluginRunner,
    workspace: str | Path,
    *,
    plugin_ids: Iterable[str] = (),
    include_recommended: bool = False,
    approve_risk: bool = False,
    approve_isolated_execution: bool = False,
    allow_private_target: bool = False,
    map_site: bool = False,
    approve_network: bool = False,
    crawl_max_pages: int = 25,
    crawl_max_depth: int = 2,
    max_redirects: int = 3,
    web_scope: BountyScope | None = None,
    progress_start: int = 35,
    progress: ProgressCallback | None = None,
    cancelled: CancelCheck | None = None,
    paused: PauseCheckpoint | None = None,
) -> IntegratedAnalysisResult:
    selected = _select_plugins(primary, registry, plugin_ids, include_recommended)
    if web_scope is not None and selected:
        # The scope guard covers Twilight's own requests only. The host runner
        # does not isolate an external tool's network, declared or not, so no
        # plugin runs while a scope is enforced.
        raise ScopeError(
            "버그바운티 범위 강제 중에는 외부 도구를 실행하지 않습니다. 외부 도구의 네트워크 요청은 "
            "범위 가드로 제한할 수 없습니다: " + ", ".join(plugin.name for plugin in selected)
        )
    results: list[IntegratedPluginResult] = []
    nuclei_documents: list[Any] = []
    network_documents: list[tuple[str, Any]] = []
    for index, plugin in enumerate(selected):
        checkpoint(paused, cancelled)
        percent = progress_start + int(
            max(0, 75 - progress_start) * index / max(1, len(selected))
        )
        report(progress, percent, f"{plugin.name} 실행 중")
        run_options = {
            "approve_risk": approve_risk,
            "approve_isolated_execution": approve_isolated_execution,
            "allow_private_target": allow_private_target,
        }
        if cancelled is not None:
            run_options["cancelled"] = cancelled
        run = runner.run(plugin, target, workspace, **run_options)
        interpretation = run.interpretation or {}
        if run.plugin_id == "projectdiscovery.nuclei" and run.parsed_output is not None:
            nuclei_documents.append(run.parsed_output)
        parser_id = getattr(plugin, "result_parser", None)
        if parser_id in {"tshark", "zeek", "suricata"} and run.parsed_output is not None:
            network_documents.append((parser_id, run.parsed_output))
        results.append(
            IntegratedPluginResult(
                plugin_id=run.plugin_id,
                status=run.status.value,
                message=run.message,
                summary=_text(interpretation.get("summary")),
                facts=_text_tuple(interpretation.get("facts")),
                cautions=_text_tuple(interpretation.get("cautions")),
                next_actions=_text_tuple(interpretation.get("next_actions")),
                command=tuple(run.command),
                run_directory=run.run_directory,
                stdout_path=run.stdout_path,
                stderr_path=run.stderr_path,
                risk=plugin.risk.value,
                requires_approval=plugin.requires_approval,
                approval_state=(
                    "approved"
                    if plugin.requires_approval and approve_risk
                    else "blocked"
                    if plugin.requires_approval
                    else "not_required"
                ),
                executed=run.status
                not in {RunStatus.BLOCKED, RunStatus.UNAVAILABLE},
                runtime=plugin.runtime.value,
                isolated_execution_approved=(
                    approve_isolated_execution
                    and plugin.runtime.value in {"wsl", "docker", "vm"}
                ),
                executor=getattr(run, "executor", None),
            )
        )

    succeeded = sum(item.status == RunStatus.SUCCESS.value for item in results)
    blocked = sum(
        item.status in {RunStatus.BLOCKED.value, RunStatus.UNAVAILABLE.value}
        for item in results
    )
    failed = len(results) - succeeded - blocked
    summary = (
        f"1차 분석과 선택한 플러그인 {len(results)}개 실행을 정리했습니다. "
        f"성공 {succeeded}개, 차단·미설치 {blocked}개, 실패 {failed}개입니다."
    )
    surface_map = None
    if primary.classification.family == "web":
        if map_site:
            checkpoint(paused, cancelled)
            report(progress, 78, "Web Surface Map 수집 중")
            builder = SurfaceMapBuilder(str(target))
            crawl_options = {
                "approve_network": approve_network,
                "allow_private": allow_private_target,
                "max_pages": crawl_max_pages,
                "max_depth": crawl_max_depth,
                "max_redirects": max_redirects,
            }
            if cancelled is not None:
                crawl_options["cancelled"] = cancelled
            if paused is not None:
                crawl_options["paused"] = paused
            crawl_stats = SiteCrawler(WebClient(scope=web_scope)).crawl(
                str(target),
                builder,
                **crawl_options,
            )
            for document in nuclei_documents:
                builder.add_nuclei_records(document)
            surface_map = builder.build()
            surface_map.crawl = asdict(crawl_stats)
        else:
            surface_map = build_surface_map(str(target), nuclei_documents)
    checkpoint(paused, cancelled)
    report(progress, 100, "분석 완료")
    network_evidence = correlate_network_outputs(network_documents)
    active_results = [item for item in results if item.risk == "active"]
    active_executed = sum(item.executed for item in active_results)
    active_blocked = sum(item.status == RunStatus.BLOCKED.value for item in active_results)
    if approve_risk and not active_results:
        activity_summary = "능동 검사 승인은 켜졌지만 선택된 능동 플러그인이 없어 능동 검사를 실행하지 않았습니다."
    elif active_results:
        activity_summary = (
            f"능동 플러그인 {len(active_results)}개 중 {active_executed}개가 실제 실행 단계에 진입했고 "
            f"{active_blocked}개는 승인 부족으로 차단됐습니다."
        )
    else:
        activity_summary = "능동 검사 승인이 꺼져 있으며 읽기 전용 분석만 요청됐습니다."
    isolated_results = [
        item for item in results if item.runtime in {"wsl", "docker", "vm"}
    ]
    isolated_executed = sum(item.executed for item in isolated_results)
    isolated_blocked = sum(
        item.status == RunStatus.BLOCKED.value for item in isolated_results
    )
    if approve_isolated_execution and not isolated_results:
        isolated_summary = (
            "격리 Executor 승인은 켜졌지만 선택된 WSL2·Docker·VM 플러그인이 없어 "
            "격리 실행을 시작하지 않았습니다."
        )
    elif isolated_results:
        isolated_summary = (
            f"격리 플러그인 {len(isolated_results)}개 중 {isolated_executed}개가 실제 실행 "
            f"단계에 진입했고 {isolated_blocked}개는 승인 부족으로 차단됐습니다."
        )
    else:
        isolated_summary = (
            "격리 Executor 승인이 꺼져 있으며 WSL2·Docker·VM 실행을 요청하지 않았습니다."
        )
    activity = AnalysisExecutionActivity(
        active_approval_enabled=approve_risk,
        selected_plugin_count=len(results),
        active_plugin_count=len(active_results),
        active_executed_count=active_executed,
        active_blocked_count=active_blocked,
        summary=activity_summary,
        isolated_approval_enabled=approve_isolated_execution,
        isolated_plugin_count=len(isolated_results),
        isolated_executed_count=isolated_executed,
        isolated_blocked_count=isolated_blocked,
        isolated_summary=isolated_summary,
    )
    return IntegratedAnalysisResult(
        "1.9", primary, results, summary, surface_map, network_evidence, activity
    )


def _select_plugins(
    primary: AnalysisResult,
    registry: PluginRegistry,
    plugin_ids: Iterable[str],
    include_recommended: bool,
):
    available = {plugin.id: plugin for plugin in registry.list()}
    requested = list(plugin_ids)
    explicit = set(requested)
    if include_recommended:
        requested.extend(item.plugin_id for item in primary.recommendations)

    target_types = {
        primary.classification.family.lower(),
        primary.classification.kind.lower(),
    }
    target_types.add("url" if primary.classification.family == "web" else "file")
    selected = []
    seen: set[str] = set()
    for plugin_id in requested:
        if plugin_id in seen:
            continue
        plugin = available.get(plugin_id)
        if plugin is None:
            if plugin_id in explicit:
                raise KeyError(f"plugin not found: {plugin_id}")
            continue
        if not target_types.intersection(plugin.accepts):
            if plugin_id in explicit:
                accepted = ", ".join(plugin.accepts)
                raise ValueError(
                    f"plugin {plugin_id} does not accept this target type; accepts: {accepted}"
                )
            continue
        selected.append(plugin)
        seen.add(plugin_id)
    return selected


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _text_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(item for item in value if isinstance(item, str))
