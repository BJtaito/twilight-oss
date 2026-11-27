from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable, Mapping, Sequence

from twilight.tool_discovery import discover_executable, read_ghidra_version
from twilight.dynamic_sandbox import detect_windows_sandbox
from twilight.sysmon import detect_sysmon


@dataclass(frozen=True, slots=True)
class ExternalTool:
    id: str
    name: str
    command: str
    version_arguments: tuple[str, ...]
    windows_locations: tuple[tuple[str, str], ...]
    install_url: str
    acceptable_exit_codes: tuple[int, ...] = (0,)
    output_markers: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ToolDiagnostic:
    id: str
    name: str
    ready: bool
    status: str
    executable: str | None
    version: str | None
    message: str
    install_url: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ExecutorBackendDiagnostic:
    id: str
    name: str
    ready: bool
    status: str
    executable: str | None
    version: str | None
    message: str
    isolation_boundary: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


EXTERNAL_TOOLS = (
    ExternalTool(
        id="mandiant.capa",
        name="capa",
        command="capa.exe",
        version_arguments=("--version",),
        windows_locations=(),
        install_url="https://github.com/mandiant/capa/releases",
    ),
    ExternalTool(
        id="mandiant.floss",
        name="FLOSS",
        command="floss.exe",
        version_arguments=("--version",),
        windows_locations=(),
        install_url="https://github.com/mandiant/flare-floss/releases",
    ),
    ExternalTool(
        id="horsicq.die",
        name="Detect It Easy (diec)",
        command="diec.exe",
        version_arguments=("--version",),
        windows_locations=(),
        install_url="https://github.com/horsicq/DIE-engine/releases/tag/4.0.0",
    ),
    ExternalTool(
        id="projectdiscovery.nuclei",
        name="Nuclei",
        command="nuclei.exe",
        version_arguments=("-version",),
        windows_locations=(),
        install_url="https://github.com/projectdiscovery/nuclei/releases",
    ),
    ExternalTool(
        id="wireshark.tshark",
        name="TShark",
        command="tshark.exe",
        version_arguments=("--version",),
        windows_locations=(("ProgramFiles", "Wireshark/tshark.exe"),),
        install_url="https://www.wireshark.org/download.html",
    ),
    ExternalTool(
        id="zeek.zeek",
        name="Zeek",
        command="zeek.exe",
        version_arguments=("--version",),
        windows_locations=(
            ("ProgramFiles", "Zeek/bin/zeek.exe"),
            ("ProgramFiles", "Zeek/zeek.exe"),
        ),
        install_url="https://docs.zeek.org/en/current/install.html",
    ),
    ExternalTool(
        id="oisf.suricata",
        name="Suricata",
        command="suricata.exe",
        version_arguments=("--build-info",),
        windows_locations=(
            ("ProgramFiles", "Suricata/suricata.exe"),
            ("ProgramFiles(x86)", "Suricata/suricata.exe"),
        ),
        install_url="https://suricata.io/download/",
    ),
    ExternalTool(
        id="nsa.ghidra",
        name="Ghidra Headless",
        command="analyzeHeadless.bat",
        version_arguments=(),
        windows_locations=(),
        install_url="https://github.com/NationalSecurityAgency/ghidra/releases",
        acceptable_exit_codes=(1,),
        output_markers=("Headless Analyzer Usage",),
    ),
)


VersionProbe = Callable[[Sequence[str]], tuple[int, str]]
Which = Callable[[str], str | None]


def diagnose_external_tools(
    *,
    environment: Mapping[str, str] | None = None,
    which: Which = shutil.which,
    version_probe: VersionProbe | None = None,
) -> tuple[ToolDiagnostic, ...]:
    """Check optional host tools without a shell, download, or configuration change."""

    env = os.environ if environment is None else environment
    probe = _probe_version if version_probe is None else version_probe
    return tuple(_diagnose_tool(tool, env, which, probe) for tool in EXTERNAL_TOOLS)


def diagnostic_report(
    *,
    environment: Mapping[str, str] | None = None,
    which: Which = shutil.which,
    version_probe: VersionProbe | None = None,
) -> dict[str, object]:
    tools = diagnose_external_tools(
        environment=environment,
        which=which,
        version_probe=version_probe,
    )
    executors = diagnose_plugin_executors(
        which=which,
        version_probe=version_probe,
    )
    return {
        "schema_version": "1.0",
        "ready": sum(item.ready for item in tools),
        "total": len(tools),
        "tools": [item.to_dict() for item in tools],
        "isolation_backends": [
            detect_windows_sandbox(environment=environment, which=which).to_dict()
        ],
        "plugin_executors": [item.to_dict() for item in executors],
        "telemetry_collectors": [
            detect_sysmon(environment=environment, which=which).to_dict()
        ],
        "note": "External tools are optional; built-in offline triage remains available.",
    }


def diagnose_plugin_executors(
    *,
    which: Which = shutil.which,
    version_probe: VersionProbe | None = None,
) -> tuple[ExecutorBackendDiagnostic, ...]:
    probe = _probe_version if version_probe is None else version_probe
    return (
        _diagnose_wsl_executor(which, probe),
        _diagnose_docker_executor(which, probe),
        ExecutorBackendDiagnostic(
            id="vm",
            name="Isolated VM Adapter",
            ready=False,
            status="manifest_configuration_required",
            executable=None,
            version=None,
            message=(
                "VM readiness is checked per plugin because each manifest pins an adapter, "
                "profile and clean snapshot."
            ),
            isolation_boundary=(
                "The configured adapter must attest snapshot restoration, copy-only target "
                "exchange and the requested network mode after every run."
            ),
        ),
    )


def _diagnose_tool(
    tool: ExternalTool,
    environment: Mapping[str, str],
    which: Which,
    version_probe: VersionProbe,
) -> ToolDiagnostic:
    executable = _find_executable(tool, environment, which)
    if executable is None:
        return ToolDiagnostic(
            id=tool.id,
            name=tool.name,
            ready=False,
            status="not_found",
            executable=None,
            version=None,
            message="PATH와 일반적인 Windows 설치 경로에서 실행 파일을 찾지 못했습니다.",
            install_url=tool.install_url,
        )

    try:
        exit_code, output = version_probe((executable, *tool.version_arguments))
    except (OSError, subprocess.SubprocessError) as exc:
        return ToolDiagnostic(
            id=tool.id,
            name=tool.name,
            ready=False,
            status="probe_failed",
            executable=executable,
            version=None,
            message=f"실행 파일은 찾았지만 버전을 확인하지 못했습니다: {exc}",
            install_url=tool.install_url,
        )

    first_line = next((line.strip() for line in output.splitlines() if line.strip()), None)
    marker_missing = bool(tool.output_markers) and not any(
        marker.casefold() in output.casefold() for marker in tool.output_markers
    )
    if exit_code not in tool.acceptable_exit_codes or marker_missing:
        reason = (
            "예상한 Ghidra Headless 사용 안내를 출력하지 않았습니다."
            if marker_missing
            else f"버전 확인 명령이 종료 코드 {exit_code}를 반환했습니다."
        )
        return ToolDiagnostic(
            id=tool.id,
            name=tool.name,
            ready=False,
            status="probe_failed",
            executable=executable,
            version=first_line,
            message=reason,
            install_url=tool.install_url,
        )
    version = (
        read_ghidra_version(executable)
        if tool.id == "nsa.ghidra"
        else None
    ) or first_line or "버전 문자열 없음"
    return ToolDiagnostic(
        id=tool.id,
        name=tool.name,
        ready=True,
        status="ready",
        executable=executable,
        version=version,
        message=(
            "TWILIGHT 실제 함수 디컴파일 백엔드에서 사용할 수 있습니다."
            if tool.id == "nsa.ghidra"
            else "TWILIGHT host 플러그인에서 사용할 수 있습니다."
        ),
        install_url=tool.install_url,
    )


def _find_executable(
    tool: ExternalTool,
    environment: Mapping[str, str],
    which: Which,
) -> str | None:
    resolved = discover_executable(
        tool.command, environment=environment, which=which
    )
    if resolved:
        return resolved

    for variable, relative in tool.windows_locations:
        base = environment.get(variable)
        if not base:
            continue
        candidate = Path(base).expanduser() / Path(relative)
        if candidate.is_file():
            return str(candidate.resolve())
    return None


def _probe_version(command: Sequence[str]) -> tuple[int, str]:
    completed = subprocess.run(
        list(command),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=8,
        check=False,
        shell=False,
    )
    return completed.returncode, completed.stdout[:16_384]


def _diagnose_wsl_executor(
    which: Which,
    probe: VersionProbe,
) -> ExecutorBackendDiagnostic:
    executable = which("wsl.exe")
    boundary = (
        "Offline plugin runs require a fresh WSL user/network namespace. WSL host-drive "
        "mounts and distribution contents remain outside TWILIGHT's filesystem control."
    )
    if executable is None:
        return ExecutorBackendDiagnostic(
            "wsl",
            "WSL2 Executor",
            False,
            "not_found",
            None,
            None,
            "wsl.exe was not found.",
            boundary,
        )
    try:
        exit_code, output = probe((executable, "--list", "--quiet"))
    except (OSError, subprocess.SubprocessError) as exc:
        return ExecutorBackendDiagnostic(
            "wsl",
            "WSL2 Executor",
            False,
            "probe_failed",
            executable,
            None,
            f"WSL2 distribution probe failed: {exc}",
            boundary,
        )
    distributions = [
        line.replace("\x00", "").strip()
        for line in output.splitlines()
        if line.replace("\x00", "").strip()
    ]
    if exit_code != 0 or not distributions:
        return ExecutorBackendDiagnostic(
            "wsl",
            "WSL2 Executor",
            False,
            "distribution_unavailable",
            executable,
            None,
            "No callable WSL2 distribution was found.",
            boundary,
        )
    distribution = distributions[0]
    try:
        isolation_code, isolation_output = probe(
            (
                executable,
                "--distribution",
                distribution,
                "--exec",
                "unshare",
                "--user",
                "--map-root-user",
                "--net",
                "timeout",
                "2s",
                "true",
            )
        )
    except (OSError, subprocess.SubprocessError) as exc:
        isolation_code, isolation_output = 1, str(exc)
    if isolation_code != 0:
        detail = next(
            (line.strip() for line in isolation_output.splitlines() if line.strip()),
            f"exit code {isolation_code}",
        )
        return ExecutorBackendDiagnostic(
            "wsl",
            "WSL2 Executor",
            False,
            "isolation_unavailable",
            executable,
            distribution,
            f"{distribution} cannot create the required offline namespace: {detail}",
            boundary,
        )
    return ExecutorBackendDiagnostic(
        "wsl",
        "WSL2 Executor",
        True,
        "ready",
        executable,
        distribution,
        f"{distribution} passed the offline namespace probe.",
        boundary,
    )


def _diagnose_docker_executor(
    which: Which,
    probe: VersionProbe,
) -> ExecutorBackendDiagnostic:
    executable = which("docker")
    boundary = (
        "Containers use immutable image digests and bounded runtime flags. The Docker "
        "daemon, image contents and host kernel remain trusted."
    )
    if executable is None:
        return ExecutorBackendDiagnostic(
            "docker",
            "Docker Executor",
            False,
            "not_found",
            None,
            None,
            "docker CLI was not found.",
            boundary,
        )
    try:
        exit_code, output = probe(
            (executable, "version", "--format", "{{.Server.Version}}")
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return ExecutorBackendDiagnostic(
            "docker",
            "Docker Executor",
            False,
            "probe_failed",
            executable,
            None,
            f"Docker daemon probe failed: {exc}",
            boundary,
        )
    version = next((line.strip() for line in output.splitlines() if line.strip()), None)
    if exit_code != 0:
        return ExecutorBackendDiagnostic(
            "docker",
            "Docker Executor",
            False,
            "daemon_unavailable",
            executable,
            version,
            f"Docker daemon probe exited with code {exit_code}.",
            boundary,
        )
    return ExecutorBackendDiagnostic(
        "docker",
        "Docker Executor",
        True,
        "ready",
        executable,
        version,
        "Docker daemon is callable; images are never pulled automatically.",
        boundary,
    )
