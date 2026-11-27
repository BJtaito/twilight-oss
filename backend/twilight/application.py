from __future__ import annotations

import copy
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from twilight.analysis_policy import (
    AnalysisPolicyError,
    snapshot_for_request,
    validate_request_snapshot,
)
from twilight.authenticode import online_authenticode_policy, verify_authenticode
from twilight.models import AnalysisResult, Evidence
from twilight.control import CancelCheck, PauseCheckpoint, ProgressCallback, checkpoint, report
from twilight.decompilation import run_ghidra_decompilation
from twilight.dynamic_sandbox import run_windows_sandbox_analysis
from twilight.pipeline import IntegratedAnalysisResult, run_analysis_pipeline
from twilight.plugins import PluginRegistry, PluginRunner, default_plugin_roots
from twilight.triage import analyze_file
from twilight.vm_agent import run_vm_agent_analysis
from twilight.web import analyze_url, is_http_url
from twilight.web.client import WebClient
from twilight.web.scope import BountyScope


@dataclass(frozen=True, slots=True)
class AnalysisRequest:
    target: str
    require_native: bool = False
    approve_network: bool = False
    allow_private_target: bool = False
    max_redirects: int = 3
    scope_file: Path | None = None
    map_site: bool = False
    crawl_max_pages: int = 25
    crawl_max_depth: int = 2
    with_recommended: bool = False
    plugin_ids: tuple[str, ...] = ()
    workspace: Path = Path("workspaces")
    plugin_roots: tuple[Path, ...] = ()
    tool_root: Path | None = None
    approve_risk: bool = False
    approve_isolated_execution: bool = False
    verify_authenticode_offline: bool = False
    approve_authenticode_trust: bool = False
    check_authenticode_revocation_online: bool = False
    approve_authenticode_network: bool = False
    decompile_with_ghidra: bool = False
    ghidra_max_functions: int = 2500
    dynamic_sandbox: bool = False
    dynamic_vm_agent: bool = False
    vm_agent_profile: Path | None = None
    approve_dynamic_execution: bool = False
    dynamic_anti_debug_observation: bool = False
    approve_dynamic_anti_debug_observation: bool = False
    dynamic_allow_network: bool = False
    dynamic_duration_seconds: int = 30
    dynamic_use_sysmon: bool = False
    accept_sysmon_eula: bool = False
    sysmon_executable: Path | None = None
    policy_snapshot: dict[str, Any] | None = None

    def validate(self) -> None:
        if not self.target.strip():
            raise ValueError("분석 대상이 비어 있습니다.")
        target_is_url = is_http_url(self.target)
        if self.map_site and not target_is_url:
            raise ValueError("Site Map은 HTTP(S) URL 분석에만 사용할 수 있습니다.")
        if self.require_native and target_is_url:
            raise ValueError("Native 필수 옵션은 파일 분석에만 사용할 수 있습니다.")
        if self.decompile_with_ghidra and target_is_url:
            raise ValueError("Ghidra 디컴파일은 로컬 실행 파일 분석에만 사용할 수 있습니다.")
        if self.verify_authenticode_offline and target_is_url:
            raise ValueError("오프라인 Authenticode 검증은 로컬 PE 파일 분석에만 사용할 수 있습니다.")
        if (
            self.verify_authenticode_offline
            and not self.approve_authenticode_trust
        ):
            raise ValueError("오프라인 Authenticode 신뢰 검증에는 이번 실행의 별도 승인이 필요합니다.")
        if (
            self.approve_authenticode_trust
            and not self.verify_authenticode_offline
        ):
            raise ValueError("Authenticode 신뢰 승인은 Authenticode 신뢰 검증을 선택했을 때만 사용할 수 있습니다.")
        if (
            self.check_authenticode_revocation_online
            and not self.verify_authenticode_offline
        ):
            raise ValueError("온라인 Revocation 확인은 Authenticode 신뢰 검증을 선택해야 합니다.")
        if (
            self.check_authenticode_revocation_online
            and not self.approve_authenticode_network
        ):
            raise ValueError("온라인 Revocation 확인에는 이번 실행의 별도 네트워크 승인이 필요합니다.")
        if (
            self.approve_authenticode_network
            and not self.check_authenticode_revocation_online
        ):
            raise ValueError("Authenticode 네트워크 승인은 온라인 Revocation 확인에만 사용할 수 있습니다.")
        dynamic_selected = self.dynamic_sandbox or self.dynamic_vm_agent
        if self.dynamic_sandbox and self.dynamic_vm_agent:
            raise ValueError("Windows Sandbox와 VM Agent 동적 실행은 동시에 선택할 수 없습니다.")
        if dynamic_selected and target_is_url:
            raise ValueError("격리 동적 실행은 로컬 PE 파일 분석에만 사용할 수 있습니다.")
        if self.dynamic_vm_agent and self.vm_agent_profile is None:
            raise ValueError("VM Agent 동적 실행에는 검증할 profile JSON 경로가 필요합니다.")
        if self.vm_agent_profile is not None and not self.dynamic_vm_agent:
            raise ValueError("VM Agent profile은 VM Agent 동적 실행을 선택했을 때만 사용합니다.")
        if self.dynamic_anti_debug_observation and not self.dynamic_vm_agent:
            raise ValueError("동적 Anti-Debug 관찰은 VM Agent 동적 실행에서만 사용할 수 있습니다.")
        if (
            self.approve_dynamic_anti_debug_observation
            and not self.dynamic_anti_debug_observation
        ):
            raise ValueError("동적 Anti-Debug 관찰 승인은 해당 관찰을 선택했을 때만 사용할 수 있습니다.")
        if self.approve_dynamic_execution and not dynamic_selected:
            raise ValueError("격리 실행 승인은 동적 실행 백엔드를 선택했을 때만 사용할 수 있습니다.")
        if self.dynamic_allow_network and not (
            dynamic_selected and self.approve_dynamic_execution
        ):
            raise ValueError("동적 세션 네트워크는 격리 실행 선택과 승인이 모두 필요합니다.")
        if self.dynamic_use_sysmon and not (
            self.dynamic_sandbox and self.approve_dynamic_execution
        ):
            raise ValueError("Sysmon 정밀 추적은 격리 실행 선택과 승인이 모두 필요합니다.")
        if self.dynamic_use_sysmon and not self.accept_sysmon_eula:
            raise ValueError("Sysmon 정밀 추적에는 Microsoft Sysinternals EULA 동의가 필요합니다.")
        if self.accept_sysmon_eula and not self.dynamic_use_sysmon:
            raise ValueError("Sysmon EULA 동의는 Sysmon 정밀 추적을 선택했을 때만 사용합니다.")
        if self.sysmon_executable is not None and not self.dynamic_use_sysmon:
            raise ValueError("Sysmon 실행 파일 경로는 Sysmon 정밀 추적을 선택했을 때만 사용합니다.")
        if not 0 <= self.max_redirects <= 10:
            raise ValueError("max_redirects must be from 0 to 10")
        if not 1 <= self.crawl_max_pages <= 100:
            raise ValueError("crawl_max_pages must be from 1 to 100")
        if not 0 <= self.crawl_max_depth <= 5:
            raise ValueError("crawl_max_depth must be from 0 to 5")
        if not 1 <= self.ghidra_max_functions <= 10_000:
            raise ValueError("ghidra_max_functions must be from 1 to 10000")
        if not 5 <= self.dynamic_duration_seconds <= 300:
            raise ValueError("dynamic_duration_seconds must be from 5 to 300")
        if self.policy_snapshot is not None:
            try:
                validate_request_snapshot(self.policy_snapshot, self)
            except AnalysisPolicyError as exc:
                raise ValueError(f"analysis policy snapshot is invalid: {exc}") from exc


AnalysisOutput = AnalysisResult | IntegratedAnalysisResult


def execute_analysis(
    request: AnalysisRequest,
    *,
    progress: ProgressCallback | None = None,
    cancelled: CancelCheck | None = None,
    paused: PauseCheckpoint | None = None,
) -> AnalysisOutput:
    request.validate()
    policy_snapshot = request.policy_snapshot or snapshot_for_request(request)
    report(progress, 5, "분석 대상을 확인하는 중")
    checkpoint(paused, cancelled)
    target_is_url = is_http_url(request.target)
    web_scope = BountyScope.load(request.scope_file) if request.scope_file else None
    if web_scope is not None and target_is_url:
        # Refuse before any request; WebClient re-checks every hop and page.
        web_scope.require(request.target)
    if target_is_url:
        scoped = {"client": WebClient(scope=web_scope)} if web_scope is not None else {}
        primary = analyze_url(
            request.target,
            approve_network=request.approve_network,
            allow_private_target=request.allow_private_target,
            max_redirects=request.max_redirects,
            **scoped,
        )
    else:
        primary = analyze_file(
            Path(request.target),
            require_native=request.require_native,
        )
    _attach_policy(primary, policy_snapshot)

    report(progress, 30, "1차 분석 완료")
    checkpoint(paused, cancelled)

    if request.verify_authenticode_offline:
        if not primary.classification.kind.startswith("pe"):
            raise ValueError(
                "오프라인 Authenticode 신뢰 검증은 PE32·PE32+ 파일만 지원합니다."
            )
        report(progress, 31, "오프라인 Authenticode 신뢰 검증 준비 중")
        primary.authenticode_verification = verify_authenticode(
            request.target,
            approve_trust_verification=request.approve_authenticode_trust,
            approve_network_access=request.approve_authenticode_network,
            policy=(
                online_authenticode_policy()
                if request.check_authenticode_revocation_online
                else None
            ),
        )
        verdict = primary.authenticode_verification["verdict"]
        policy = primary.authenticode_verification["policy"]
        primary.evidence.extend(
            (
                Evidence(
                    (
                        "authenticode.current_status"
                        if request.check_authenticode_revocation_online
                        else "authenticode.offline_status"
                    ),
                    "windows-winverifytrust",
                    (
                        "현재 Revocation Authenticode 상태"
                        if request.check_authenticode_revocation_online
                        else "오프라인 Authenticode 상태"
                    ),
                    verdict["status"],
                ),
                Evidence(
                    "authenticode.policy_digest",
                    "windows-winverifytrust",
                    "Authenticode Trust Policy SHA-256",
                    policy["policy_digest"],
                ),
                Evidence(
                    "authenticode.revocation_checked",
                    "windows-winverifytrust",
                    "Revocation 확인",
                    verdict["revocation_checked"],
                ),
            )
        )
        primary.limitations.extend(
            str(value)
            for value in primary.authenticode_verification["limitations"]
        )
        report(
            progress,
            34,
            (
                "온라인 Revocation Authenticode 신뢰 검증 완료"
                if request.check_authenticode_revocation_online
                else "오프라인 Authenticode 신뢰 검증 완료"
            ),
        )
        checkpoint(paused, cancelled)

    if request.decompile_with_ghidra:
        report(progress, 35, "Ghidra Headless 실제 디컴파일 준비 중")
        if primary.classification.family != "executable":
            primary.decompilation = {
                "schema_version": "2.0",
                "backend": "ghidra-headless",
                "status": "unsupported",
                "message": "현재 대상은 실행 파일로 식별되지 않아 Ghidra 디컴파일을 실행하지 않았습니다.",
                "function_count": 0,
                "decompiled_count": 0,
                "failed_count": 0,
                "rich_truncated_count": 0,
                "truncated": False,
                "functions": [],
                "limitations": ["PE·ELF 등 Ghidra가 해석할 수 있는 실행 파일을 선택하세요."],
            }
        else:
            decompilation = run_ghidra_decompilation(
                request.target,
                request.workspace,
                max_functions=request.ghidra_max_functions,
                cancelled=cancelled,
                paused=paused,
            )
            primary.decompilation = decompilation.to_dict()
        report(progress, 67, "Ghidra 디컴파일 단계 완료")
        checkpoint(paused, cancelled)

    if request.dynamic_sandbox or request.dynamic_vm_agent:
        backend_name = "Windows Sandbox" if request.dynamic_sandbox else "VM Agent ETW"
        report(
            progress,
            70 if request.decompile_with_ghidra else 35,
            f"{backend_name} 격리 실행 준비 중",
        )
        if request.dynamic_sandbox:
            primary.dynamic_analysis = run_windows_sandbox_analysis(
                request.target,
                request.workspace,
                approve_execution=request.approve_dynamic_execution,
                allow_network=request.dynamic_allow_network,
                duration_seconds=request.dynamic_duration_seconds,
                use_sysmon=request.dynamic_use_sysmon,
                accept_sysmon_eula=request.accept_sysmon_eula,
                sysmon_executable=request.sysmon_executable,
                cancelled=cancelled,
                paused=paused,
            )
        else:
            assert request.vm_agent_profile is not None
            primary.dynamic_analysis = run_vm_agent_analysis(
                request.target,
                request.workspace,
                profile_path=request.vm_agent_profile,
                approve_execution=request.approve_dynamic_execution,
                allow_network=request.dynamic_allow_network,
                duration_seconds=request.dynamic_duration_seconds,
                observe_anti_debug=request.dynamic_anti_debug_observation,
                approve_anti_debug_observation=(
                    request.approve_dynamic_anti_debug_observation
                ),
                static_anti_debugging=primary.anti_debugging,
                cancelled=cancelled,
                paused=paused,
            )
        report(progress, 85 if request.decompile_with_ghidra else 70, "격리 동적 관찰 단계 완료")
        if primary.dynamic_analysis.get("status") == "cancelled":
            report(progress, 100, "격리 동적 관찰이 취소된 상태로 정리됨")
            return primary
        checkpoint(paused, cancelled)

    needs_pipeline = (
        request.with_recommended or bool(request.plugin_ids) or request.map_site
    )
    if not needs_pipeline:
        report(progress, 100, "분석 완료")
        return primary

    roots = list(request.plugin_roots) if request.plugin_roots else default_plugin_roots()
    registry = PluginRegistry.discover(roots)
    return run_analysis_pipeline(
        primary,
        request.target,
        registry,
        PluginRunner(tool_root=request.tool_root),
        request.workspace,
        plugin_ids=request.plugin_ids,
        include_recommended=request.with_recommended,
        approve_risk=request.approve_risk,
        approve_isolated_execution=request.approve_isolated_execution,
        allow_private_target=request.allow_private_target,
        map_site=request.map_site,
        approve_network=request.approve_network,
        crawl_max_pages=request.crawl_max_pages,
        crawl_max_depth=request.crawl_max_depth,
        max_redirects=request.max_redirects,
        web_scope=web_scope,
        progress_start=(
            86
            if request.decompile_with_ghidra
            and (request.dynamic_sandbox or request.dynamic_vm_agent)
            else 71
            if request.dynamic_sandbox or request.dynamic_vm_agent
            else 68
            if request.decompile_with_ghidra
            else 35
        ),
        progress=progress,
        cancelled=cancelled,
        paused=paused,
    )


def _attach_policy(primary: object, snapshot: Mapping[str, object]) -> None:
    if hasattr(primary, "analysis_policy"):
        primary.analysis_policy = copy.deepcopy(dict(snapshot))
