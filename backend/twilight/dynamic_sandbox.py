from __future__ import annotations

import json
import hashlib
import os
import platform
import shutil
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any, Callable, Mapping

from twilight.control import CancelCheck, PauseCheckpoint, checkpoint
from twilight.sysmon import (
    SysmonAvailability,
    build_sysmon_config,
    detect_sysmon,
    merge_sysmon_telemetry,
)


MAX_RESULT_BYTES = 16 * 1024 * 1024
MAX_RESULT_ROWS = 10_000
SUPPORTED_SUFFIXES = {".exe": "executable", ".dll": "dll-loadlibrary"}


@dataclass(frozen=True, slots=True)
class SandboxAvailability:
    backend: str
    ready: bool
    status: str
    executable: str | None
    cli_executable: str | None
    message: str
    install_url: str = (
        "https://learn.microsoft.com/windows/security/application-security/"
        "application-isolation/windows-sandbox/windows-sandbox-install"
    )

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


Launcher = Callable[[Path], None]
Sleeper = Callable[[float], None]


def detect_windows_sandbox(
    *,
    environment: Mapping[str, str] | None = None,
    platform_name: str | None = None,
    which: Callable[[str], str | None] = shutil.which,
) -> SandboxAvailability:
    """Detect Windows Sandbox without enabling features or changing host state."""

    current_platform = platform.system() if platform_name is None else platform_name
    if current_platform.casefold() != "windows":
        return SandboxAvailability(
            backend="windows-sandbox",
            ready=False,
            status="unsupported_host",
            executable=None,
            cli_executable=None,
            message="Windows 호스트가 아니므로 Windows Sandbox 동적 실행을 사용할 수 없습니다.",
        )

    env = os.environ if environment is None else environment
    candidates: list[Path] = []
    windir = env.get("WINDIR") or env.get("SystemRoot")
    if windir:
        candidates.append(Path(windir) / "System32" / "WindowsSandbox.exe")
    discovered = which("WindowsSandbox.exe")
    executable = next(
        (str(path.resolve()) for path in candidates if path.is_file()),
        discovered,
    )
    cli = which("wsb.exe") or which("wsb")
    if executable is None:
        return SandboxAvailability(
            backend="windows-sandbox",
            ready=False,
            status="not_enabled",
            executable=None,
            cli_executable=cli,
            message=(
                "Windows Sandbox 실행 파일을 찾지 못했습니다. Windows 기능의 "
                "Containers-DisposableClientVM을 사용자가 직접 활성화해야 합니다."
            ),
        )
    return SandboxAvailability(
        backend="windows-sandbox",
        ready=True,
        status="ready",
        executable=executable,
        cli_executable=cli,
        message=(
            "Windows Sandbox 격리 실행을 사용할 수 있습니다. 실제 대상 실행은 "
            "별도의 명시적 승인이 있어야 시작됩니다."
        ),
    )


def run_windows_sandbox_analysis(
    target: str | os.PathLike[str],
    workspace: str | os.PathLike[str],
    *,
    approve_execution: bool,
    allow_network: bool = False,
    duration_seconds: int = 30,
    use_sysmon: bool = False,
    accept_sysmon_eula: bool = False,
    sysmon_executable: str | os.PathLike[str] | None = None,
    startup_timeout_seconds: int = 120,
    cancelled: CancelCheck | None = None,
    paused: PauseCheckpoint | None = None,
    availability: SandboxAvailability | None = None,
    sysmon_availability: SysmonAvailability | None = None,
    launcher: Launcher | None = None,
    sleeper: Sleeper = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Run a bounded file observation session in Windows Sandbox.

    The target is copied into a session-only read-only mapping. Only a dedicated
    output folder is writable from the sandbox. Returned telemetry is treated as
    untrusted because the observed program can see that output mapping.
    """

    if not approve_execution:
        return _status_document(
            "blocked",
            "Windows Sandbox 동적 실행 승인이 없어 대상을 실행하지 않았습니다.",
            allow_network=allow_network,
        )
    if use_sysmon and not accept_sysmon_eula:
        document = _status_document(
            "blocked",
            "Sysmon 정밀 추적은 Microsoft Sysinternals EULA에 대한 별도 동의가 필요합니다.",
            allow_network=allow_network,
        )
        document["sysmon"] = {
            "requested": True,
            "enabled": False,
            "status": "eula_not_accepted",
            "message": "Sysmon EULA 동의가 없어 수집기를 실행하지 않았습니다.",
        }
        return document
    if not 5 <= duration_seconds <= 300:
        raise ValueError("dynamic duration_seconds must be from 5 to 300")
    if not 30 <= startup_timeout_seconds <= 300:
        raise ValueError("dynamic startup_timeout_seconds must be from 30 to 300")

    target_path = Path(target).expanduser().resolve()
    if not target_path.is_file():
        document = _status_document(
            "failed", "동적 분석 대상 파일을 찾을 수 없습니다.", allow_network=allow_network
        )
        _mark_sysmon_unavailable(document, use_sysmon, "target_unavailable")
        return document
    mode = SUPPORTED_SUFFIXES.get(target_path.suffix.casefold())
    if mode is None:
        document = _status_document(
            "unsupported",
            "첫 Windows Sandbox 동적 엔진은 PE EXE와 DLL만 지원합니다.",
            allow_network=allow_network,
        )
        _mark_sysmon_unavailable(document, use_sysmon, "unsupported_target")
        return document

    detected = availability or detect_windows_sandbox()
    if not detected.ready:
        document = _status_document(
            "unavailable", detected.message, allow_network=allow_network
        )
        document["preflight"] = detected.to_dict()
        _mark_sysmon_unavailable(document, use_sysmon, "sandbox_unavailable")
        return document

    checkpoint(paused, cancelled)
    session_id = str(uuid.uuid4())
    root = Path(workspace).expanduser().resolve() / "dynamic" / session_id
    input_root = root / "input"
    output_root = root / "output"
    input_root.mkdir(parents=True, exist_ok=False)
    output_root.mkdir(parents=True, exist_ok=False)
    sample_name = f"sample{_safe_sample_extension(target_path.suffix)}"
    sample_path = input_root / sample_name
    shutil.copy2(target_path, sample_path)

    collector = None
    sysmon_enabled = False
    sysmon_message = "Sysmon 정밀 추적을 요청하지 않았습니다."
    sysmon_copy: Path | None = None
    if use_sysmon:
        collector = sysmon_availability or detect_sysmon(
            explicit_path=sysmon_executable
        )
        sysmon_message = collector.message
        if collector.ready and collector.executable:
            try:
                sysmon_copy = input_root / "twilight_sysmon.exe"
                shutil.copy2(collector.executable, sysmon_copy)
                (input_root / "twilight_sysmon.xml").write_text(
                    build_sysmon_config(), encoding="utf-8"
                )
                sysmon_enabled = True
            except OSError as exc:
                sysmon_copy = None
                sysmon_message = (
                    "Sysmon 실행 파일을 세션 입력 폴더로 복사하지 못해 기본 수집기로 "
                    f"대체합니다: {exc}"
                )

    bootstrap_path = input_root / "twilight_dynamic.ps1"
    bootstrap_path.write_text(
        _bootstrap_script(
            session_id=session_id,
            sample_name=sample_name,
            execution_mode=mode,
            duration_seconds=duration_seconds,
            allow_network=allow_network,
            sysmon_requested=use_sysmon,
            sysmon_enabled=sysmon_enabled,
            sysmon_eula_accepted=accept_sysmon_eula,
            sysmon_message=sysmon_message,
        ),
        encoding="utf-8-sig",
    )
    config_path = root / "session.wsb"
    config_path.write_text(
        build_wsb_config(input_root, output_root, allow_network=allow_network),
        encoding="utf-8",
    )
    manifest = {
        "schema_version": "1.0",
        "session_id": session_id,
        "backend": "windows-sandbox",
        "target_source": str(target_path),
        "target_copy": str(sample_path),
        "target_size": sample_path.stat().st_size,
        "target_sha256": _sha256_file(sample_path),
        "execution_mode": mode,
        "duration_seconds": duration_seconds,
        "network_enabled": allow_network,
        "collectors": {
            "snapshot": {"enabled": True, "interval_ms": 500},
            "sysmon": {
                "requested": use_sysmon,
                "enabled": sysmon_enabled,
                "status": (
                    "prepared"
                    if sysmon_enabled
                    else collector.status
                    if collector is not None
                    else "not_requested"
                ),
                "message": sysmon_message,
                "eula_accepted": bool(use_sysmon and accept_sysmon_eula),
                "source": collector.source if collector is not None else None,
                "binary_sha256": _sha256_file(sysmon_copy) if sysmon_copy else None,
            },
        },
        "created_at": datetime.now(timezone.utc).isoformat(),
        "config_path": str(config_path),
        "output_directory": str(output_root),
        "security": {
            "input_mapping": "read_only",
            "output_mapping": "dedicated_read_write",
            "clipboard": "disabled",
            "audio_input": "disabled",
            "video_input": "disabled",
            "printer_redirection": "disabled",
            "vgpu": "disabled",
            "protected_client": "enabled",
        },
    }
    (root / "session.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    launch = _launch_wsb if launcher is None else launcher
    try:
        launch(config_path)
    except OSError as exc:
        document = _status_document(
            "failed", f"Windows Sandbox를 시작하지 못했습니다: {exc}",
            allow_network=allow_network,
        )
        document.update({"session_id": session_id, "run_directory": str(root)})
        return document

    result_path = output_root / "result.json"
    cancel_path = output_root / "cancel.flag"
    deadline = monotonic() + startup_timeout_seconds + duration_seconds
    cancel_requested = False
    while monotonic() < deadline:
        if result_path.is_file():
            try:
                return _load_result(result_path, session_id, root, manifest)
            except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
                document = _status_document(
                    "invalid_result",
                    f"격리 세션 결과를 안전하게 읽지 못했습니다: {exc}",
                    allow_network=allow_network,
                )
                document.update({"session_id": session_id, "run_directory": str(root)})
                return document
        if cancelled is not None and cancelled():
            if not cancel_requested:
                cancel_path.write_text("cancel requested by TWILIGHT\n", encoding="utf-8")
                cancel_requested = True
                deadline = min(deadline, monotonic() + 10)
        sleeper(0.25)

    status = "cancelled" if cancel_requested else "timeout"
    message = (
        "취소 신호를 격리 세션에 전달했지만 완료 결과를 받지 못했습니다. Sandbox 창을 닫아 주세요."
        if cancel_requested
        else "Windows Sandbox 시작 또는 관찰 시간이 초과됐습니다. 세션 폴더와 Sandbox 창을 확인하세요."
    )
    document = _status_document(status, message, allow_network=allow_network)
    document.update({"session_id": session_id, "run_directory": str(root)})
    return document


def build_wsb_config(
    input_root: str | os.PathLike[str],
    output_root: str | os.PathLike[str],
    *,
    allow_network: bool = False,
) -> str:
    input_path = escape(str(Path(input_root).expanduser().resolve()))
    output_path = escape(str(Path(output_root).expanduser().resolve()))
    networking = "Enable" if allow_network else "Disable"
    return f"""<Configuration>
  <VGpu>Disable</VGpu>
  <Networking>{networking}</Networking>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>
  <PrinterRedirection>Disable</PrinterRedirection>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <MemoryInMB>4096</MemoryInMB>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{input_path}</HostFolder>
      <SandboxFolder>C:\\Twilight\\Input</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>{output_path}</HostFolder>
      <SandboxFolder>C:\\Twilight\\Output</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File C:\\Twilight\\Input\\twilight_dynamic.ps1</Command>
  </LogonCommand>
</Configuration>
"""


def _load_result(
    result_path: Path,
    session_id: str,
    root: Path,
    manifest: dict[str, Any],
) -> dict[str, Any]:
    if result_path.stat().st_size > MAX_RESULT_BYTES:
        raise ValueError("dynamic result exceeds the 16 MiB safety limit")
    document = json.loads(result_path.read_text(encoding="utf-8-sig"))
    if not isinstance(document, dict):
        raise ValueError("dynamic result root must be an object")
    if document.get("session_id") != session_id:
        raise ValueError("dynamic result session id does not match")
    status = document.get("status")
    if status not in {"completed", "cancelled", "failed"}:
        raise ValueError("dynamic result has an invalid status")
    normalized = merge_sysmon_telemetry(dict(document))
    for key in (
        "events",
        "processes",
        "connections",
        "file_changes",
        "registry_changes",
        "image_loads",
        "dns_queries",
        "named_pipes",
        "process_accesses",
    ):
        value = normalized.get(key, [])
        if not isinstance(value, list):
            value = []
        normalized[key] = [item for item in value[:MAX_RESULT_ROWS] if isinstance(item, dict)]
    normalized["event_count"] = len(normalized["events"])
    normalized["run_directory"] = str(root)
    normalized["result_path"] = str(result_path)
    normalized["manifest"] = manifest
    normalized["trusted"] = False
    limitations = [str(item) for item in normalized.get("limitations", [])]
    limitations.append(
        "결과 폴더는 격리 대상도 접근할 수 있어 Telemetry 자체를 신뢰 경계 밖의 관찰값으로 취급합니다."
    )
    normalized["limitations"] = list(dict.fromkeys(limitations))
    return normalized


def _status_document(
    status: str, message: str, *, allow_network: bool
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "backend": "windows-sandbox",
        "status": status,
        "message": message,
        "network_enabled": allow_network,
        "event_count": 0,
        "events": [],
        "processes": [],
        "connections": [],
        "file_changes": [],
        "registry_changes": [],
        "image_loads": [],
        "dns_queries": [],
        "named_pipes": [],
        "process_accesses": [],
        "sysmon": {
            "requested": False,
            "enabled": False,
            "status": "not_requested",
            "message": "Sysmon 정밀 추적을 요청하지 않았습니다.",
        },
        "trusted": False,
        "limitations": [
            "동적 관찰이 없거나 완료되지 않은 상태는 대상이 안전하다는 의미가 아닙니다."
        ],
    }


def _mark_sysmon_unavailable(
    document: dict[str, Any], requested: bool, status: str
) -> None:
    if not requested:
        return
    document["sysmon"] = {
        "requested": True,
        "enabled": False,
        "status": status,
        "message": "Windows Sandbox 동적 세션이 시작되지 않아 Sysmon 수집기도 실행하지 않았습니다.",
    }


def _launch_wsb(config_path: Path) -> None:
    if platform.system().casefold() != "windows":
        raise OSError("Windows Sandbox can only be launched on Windows")
    startfile = getattr(os, "startfile", None)
    if not callable(startfile):
        raise OSError("Windows .wsb file association is unavailable")
    startfile(str(config_path))


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _safe_sample_extension(suffix: str) -> str:
    """Return a conservative, syntax-free file extension for the sandbox copy.

    The sample is copied to ``sample<ext>`` and that name is later embedded in a
    PowerShell bootstrap string. A target filename is attacker-controlled, so a
    suffix could carry PowerShell string delimiters — including the Unicode
    quotes (U+2018/U+2019) that PowerShell also treats as single quotes and that
    ``_ps_quote`` does not escape. Restrict the extension to a short ASCII
    alphanumeric token; anything else drops the extension entirely.
    """

    token = suffix.casefold().lstrip(".")
    if token and token.isalnum() and token.isascii() and len(token) <= 16:
        return f".{token}"
    return ""


def _ps_quote(value: str) -> str:
    # PowerShell accepts both the ASCII apostrophe and the Unicode single
    # quotes U+2018/U+2019 as string delimiters, so all three must be doubled
    # for the single-quoted literal to stay a literal.
    escaped = (
        value.replace("'", "''")
        .replace("‘", "‘‘")
        .replace("’", "’’")
    )
    return "'" + escaped + "'"


def _bootstrap_script(
    *,
    session_id: str,
    sample_name: str,
    execution_mode: str,
    duration_seconds: int,
    allow_network: bool,
    sysmon_requested: bool = False,
    sysmon_enabled: bool = False,
    sysmon_eula_accepted: bool = False,
    sysmon_message: str = "",
) -> str:
    session = _ps_quote(session_id)
    sample = _ps_quote(sample_name)
    mode = _ps_quote(execution_mode)
    network = "$true" if allow_network else "$false"
    sysmon_request = "$true" if sysmon_requested else "$false"
    sysmon_enable = "$true" if sysmon_enabled else "$false"
    sysmon_eula = "$true" if sysmon_eula_accepted else "$false"
    sysmon_status_message = _ps_quote(sysmon_message)
    return f"""$ErrorActionPreference = 'Continue'
$SessionId = {session}
$SampleName = {sample}
$ExecutionMode = {mode}
$DurationSeconds = {duration_seconds}
$NetworkEnabled = {network}
$SysmonRequested = {sysmon_request}
$SysmonPrepared = {sysmon_enable}
$SysmonEulaAccepted = {sysmon_eula}
$SysmonPreparationMessage = {sysmon_status_message}
$InputRoot = 'C:\\Twilight\\Input'
$OutputRoot = 'C:\\Twilight\\Output'
$LocalRoot = 'C:\\Twilight\\Local'
$ResultPath = Join-Path $OutputRoot 'result.json'
$CancelPath = Join-Path $OutputRoot 'cancel.flag'
$StartedAt = [DateTime]::UtcNow
$Status = 'completed'
$Message = '격리 관찰을 완료했습니다.'
$RootProcess = $null
$SysmonInstalled = $false
$SysmonStartedAt = $null
$SysmonRawEvents = @()
$SysmonState = [ordered]@{{
    requested = $SysmonRequested
    enabled = $false
    status = if ($SysmonRequested) {{ 'unavailable' }} else {{ 'not_requested' }}
    message = $SysmonPreparationMessage
    eula_accepted = $SysmonEulaAccepted
    raw_event_count = 0
    background_event_count = 0
    truncated = $false
    cleanup_exit_code = $null
    cleanup_error = $null
}}

New-Item -ItemType Directory -Force -Path $LocalRoot | Out-Null
$LocalSample = Join-Path $LocalRoot $SampleName
Copy-Item -LiteralPath (Join-Path $InputRoot $SampleName) -Destination $LocalSample -Force

function Get-TwilightProcesses {{
    @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {{
        [ordered]@{{
            pid = [int]$_.ProcessId
            parent_pid = [int]$_.ParentProcessId
            name = [string]$_.Name
            image = [string]$_.ExecutablePath
            command_line = [string]$_.CommandLine
        }}
    }})
}}

function Get-TwilightFiles {{
    $Rows = New-Object System.Collections.Generic.List[object]
    $Roots = @($env:USERPROFILE, $env:ProgramData, $env:TEMP) | Select-Object -Unique
    foreach ($Root in $Roots) {{
        if (-not $Root -or -not (Test-Path -LiteralPath $Root)) {{ continue }}
        Get-ChildItem -LiteralPath $Root -File -Recurse -Force -ErrorAction SilentlyContinue |
            Where-Object {{ $_.FullName -notlike 'C:\\Twilight\\Output*' }} |
            Select-Object -First 20000 | ForEach-Object {{
                $Rows.Add([ordered]@{{
                    path = [string]$_.FullName
                    length = [long]$_.Length
                    modified_utc = $_.LastWriteTimeUtc.ToString('o')
                }})
            }}
    }}
    @($Rows)
}}

function Get-TwilightRegistry {{
    $Rows = New-Object System.Collections.Generic.List[object]
    $Paths = @(
        'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
        'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce',
        'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
        'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce'
    )
    foreach ($Path in $Paths) {{
        if (-not (Test-Path -LiteralPath $Path)) {{ continue }}
        $Item = Get-ItemProperty -LiteralPath $Path -ErrorAction SilentlyContinue
        foreach ($Property in $Item.PSObject.Properties) {{
            if ($Property.Name -like 'PS*') {{ continue }}
            $Rows.Add([ordered]@{{ path = $Path; name = $Property.Name; value = [string]$Property.Value }})
        }}
    }}
    @($Rows)
}}

$Events = New-Object System.Collections.Generic.List[object]
if ($SysmonRequested -and $SysmonPrepared -and $SysmonEulaAccepted) {{
    try {{
        $LocalSysmon = Join-Path $LocalRoot 'twilight_sysmon.exe'
        $LocalSysmonConfig = Join-Path $LocalRoot 'twilight_sysmon.xml'
        Copy-Item -LiteralPath (Join-Path $InputRoot 'twilight_sysmon.exe') -Destination $LocalSysmon -Force
        Copy-Item -LiteralPath (Join-Path $InputRoot 'twilight_sysmon.xml') -Destination $LocalSysmonConfig -Force
        $Install = Start-Process -FilePath $LocalSysmon -ArgumentList @('-accepteula', '-i', $LocalSysmonConfig) -Wait -PassThru -WindowStyle Hidden
        if ($Install.ExitCode -ne 0) {{ throw "Sysmon installer exit code $($Install.ExitCode)" }}
        $SysmonInstalled = $true
        $SysmonStartedAt = [DateTime]::UtcNow
        $SysmonState.enabled = $true
        $SysmonState.status = 'running'
        $SysmonState.message = 'Sysmon 정밀 Telemetry 수집을 시작했습니다.'
        $Events.Add([ordered]@{{
            timestamp = $SysmonStartedAt.ToString('o'); category = 'collector'; action = 'sysmon_started'
            process = 'twilight_sysmon.exe'; pid = 0; target = 'Microsoft-Windows-Sysmon/Operational'
            detail = 'bounded Twilight sandbox configuration'; source = 'collector'
        }})
    }} catch {{
        $SysmonState.status = 'start_failed'
        $SysmonState.message = "Sysmon 시작 실패, 기본 수집기로 대체: $($_.Exception.Message)"
        $Events.Add([ordered]@{{
            timestamp = [DateTime]::UtcNow.ToString('o'); category = 'collector'; action = 'sysmon_start_failed'
            process = 'twilight_sysmon.exe'; pid = 0; target = ''; detail = $_.Exception.Message; source = 'collector'
        }})
    }}
}}

$BaselineProcesses = Get-TwilightProcesses
$BaselinePids = @{{}}
foreach ($Process in $BaselineProcesses) {{ $BaselinePids[[string]$Process.pid] = $true }}
$BaselineFiles = Get-TwilightFiles
$BaselineFileMap = @{{}}
foreach ($File in $BaselineFiles) {{ $BaselineFileMap[$File.path.ToLowerInvariant()] = "$($File.length)|$($File.modified_utc)" }}
$BaselineRegistry = Get-TwilightRegistry
$BaselineRegistryMap = @{{}}
foreach ($Item in $BaselineRegistry) {{ $BaselineRegistryMap["$($Item.path)|$($Item.name)"] = $Item.value }}

$SeenProcesses = @{{}}
$SeenConnections = @{{}}

try {{
    if ($ExecutionMode -eq 'executable') {{
        $RootProcess = Start-Process -FilePath $LocalSample -WorkingDirectory $LocalRoot -PassThru
    }} else {{
        $LoaderPath = Join-Path $LocalRoot 'load_dll.ps1'
        @'
param([string]$Target, [int]$Seconds)
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class TwilightLoader {{
    [DllImport("kernel32", CharSet=CharSet.Unicode, SetLastError=true)] public static extern IntPtr LoadLibraryW(string path);
    [DllImport("kernel32", SetLastError=true)] public static extern bool FreeLibrary(IntPtr module);
}}
"@
$Module = [TwilightLoader]::LoadLibraryW($Target)
if ($Module -eq [IntPtr]::Zero) {{ throw "LoadLibraryW failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }}
Start-Sleep -Seconds $Seconds
[TwilightLoader]::FreeLibrary($Module) | Out-Null
'@ | Set-Content -LiteralPath $LoaderPath -Encoding UTF8
        $Arguments = @('-NoLogo', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $LoaderPath, '-Target', $LocalSample, '-Seconds', [string]$DurationSeconds)
        $RootProcess = Start-Process -FilePath 'powershell.exe' -ArgumentList $Arguments -WorkingDirectory $LocalRoot -PassThru
    }}
    $Events.Add([ordered]@{{
        timestamp = [DateTime]::UtcNow.ToString('o'); category = 'execution'; action = 'target_started'
        process = $SampleName; pid = if ($RootProcess) {{ $RootProcess.Id }} else {{ 0 }}
        target = $LocalSample; detail = $ExecutionMode
    }})

    $Deadline = [DateTime]::UtcNow.AddSeconds($DurationSeconds)
    while ([DateTime]::UtcNow -lt $Deadline) {{
        if (Test-Path -LiteralPath $CancelPath) {{ $Status = 'cancelled'; $Message = '사용자 취소 신호로 격리 관찰을 중단했습니다.'; break }}
        foreach ($Process in (Get-TwilightProcesses)) {{
            $PidKey = [string]$Process.pid
            if (-not $BaselinePids.ContainsKey($PidKey) -and -not $SeenProcesses.ContainsKey($PidKey)) {{
                $SeenProcesses[$PidKey] = $Process
                $Events.Add([ordered]@{{
                    timestamp = [DateTime]::UtcNow.ToString('o'); category = 'process'; action = 'process_observed'
                    process = $Process.name; pid = $Process.pid; target = $Process.image
                    detail = "parent=$($Process.parent_pid) command=$($Process.command_line)"
                }})
            }}
        }}
        Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object {{ $_.State -in @('Established','SynSent','Listen') }} | ForEach-Object {{
            $Key = "$($_.OwningProcess)|$($_.LocalAddress)|$($_.LocalPort)|$($_.RemoteAddress)|$($_.RemotePort)|$($_.State)"
            if (-not $SeenConnections.ContainsKey($Key)) {{
                $Row = [ordered]@{{
                    timestamp = [DateTime]::UtcNow.ToString('o'); pid = [int]$_.OwningProcess
                    local_address = [string]$_.LocalAddress; local_port = [int]$_.LocalPort
                    remote_address = [string]$_.RemoteAddress; remote_port = [int]$_.RemotePort
                    state = [string]$_.State
                }}
                $SeenConnections[$Key] = $Row
                $Events.Add([ordered]@{{
                    timestamp = $Row.timestamp; category = 'network'; action = 'tcp_endpoint_observed'
                    process = ''; pid = $Row.pid; target = "$($Row.remote_address):$($Row.remote_port)"
                    detail = "$($Row.local_address):$($Row.local_port) $($Row.state)"
                }})
            }}
        }}
        Start-Sleep -Milliseconds 500
    }}
}} catch {{
    $Status = 'failed'
    $Message = "격리 실행 오류: $($_.Exception.Message)"
    $Events.Add([ordered]@{{
        timestamp = [DateTime]::UtcNow.ToString('o'); category = 'error'; action = 'execution_failed'
        process = $SampleName; pid = 0; target = $LocalSample; detail = $_.Exception.Message
    }})
}} finally {{
    if ($RootProcess) {{
        try {{
            $RootProcess.Refresh()
            if ($RootProcess.HasExited) {{
                $ExitCode = $RootProcess.ExitCode
                $Events.Add([ordered]@{{
                    timestamp = [DateTime]::UtcNow.ToString('o'); category = 'execution'; action = 'target_exited'
                    process = $SampleName; pid = $RootProcess.Id; target = $LocalSample; detail = "exit_code=$ExitCode"
                }})
                if ($ExecutionMode -eq 'dll-loadlibrary' -and $ExitCode -ne 0 -and $Status -eq 'completed') {{
                    $Status = 'failed'
                    $Message = "DLL LoadLibrary 관찰 Process가 종료 코드 $ExitCode 를 반환했습니다."
                }}
            }} else {{
                Stop-Process -Id $RootProcess.Id -Force -ErrorAction SilentlyContinue
                $Events.Add([ordered]@{{
                    timestamp = [DateTime]::UtcNow.ToString('o'); category = 'execution'; action = 'target_stopped_at_limit'
                    process = $SampleName; pid = $RootProcess.Id; target = $LocalSample; detail = "duration_limit=$DurationSeconds"
                }})
            }}
        }} catch {{
            $Events.Add([ordered]@{{
                timestamp = [DateTime]::UtcNow.ToString('o'); category = 'error'; action = 'target_state_unavailable'
                process = $SampleName; pid = 0; target = $LocalSample; detail = $_.Exception.Message
            }})
        }}
    }}
}}

$AfterFiles = Get-TwilightFiles
$FileChanges = New-Object System.Collections.Generic.List[object]
$AfterFileMap = @{{}}
foreach ($File in $AfterFiles) {{
    $Key = $File.path.ToLowerInvariant()
    $Value = "$($File.length)|$($File.modified_utc)"
    $AfterFileMap[$Key] = $true
    if (-not $BaselineFileMap.ContainsKey($Key)) {{ $Action = 'created' }}
    elseif ($BaselineFileMap[$Key] -ne $Value) {{ $Action = 'modified' }} else {{ continue }}
    $Row = [ordered]@{{ action = $Action; path = $File.path; length = $File.length; modified_utc = $File.modified_utc }}
    $FileChanges.Add($Row)
    $Events.Add([ordered]@{{
        timestamp = [DateTime]::UtcNow.ToString('o'); category = 'file'; action = $Action
        process = ''; pid = 0; target = $File.path; detail = "length=$($File.length)"
    }})
}}
foreach ($File in $BaselineFiles) {{
    $Key = $File.path.ToLowerInvariant()
    if ($AfterFileMap.ContainsKey($Key)) {{ continue }}
    $Row = [ordered]@{{ action = 'deleted'; path = $File.path; length = $File.length; modified_utc = $File.modified_utc }}
    $FileChanges.Add($Row)
    $Events.Add([ordered]@{{
        timestamp = [DateTime]::UtcNow.ToString('o'); category = 'file'; action = 'deleted'
        process = ''; pid = 0; target = $File.path; detail = "previous_length=$($File.length)"
    }})
}}

$AfterRegistry = Get-TwilightRegistry
$RegistryChanges = New-Object System.Collections.Generic.List[object]
$AfterRegistryMap = @{{}}
foreach ($Item in $AfterRegistry) {{
    $Key = "$($Item.path)|$($Item.name)"
    $AfterRegistryMap[$Key] = $true
    if (-not $BaselineRegistryMap.ContainsKey($Key)) {{ $Action = 'created' }}
    elseif ($BaselineRegistryMap[$Key] -ne $Item.value) {{ $Action = 'modified' }} else {{ continue }}
    $Row = [ordered]@{{ action = $Action; path = $Item.path; name = $Item.name; value = $Item.value }}
    $RegistryChanges.Add($Row)
    $Events.Add([ordered]@{{
        timestamp = [DateTime]::UtcNow.ToString('o'); category = 'registry'; action = $Action
        process = ''; pid = 0; target = "$($Item.path)\\$($Item.name)"; detail = $Item.value
    }})
}}
foreach ($Item in $BaselineRegistry) {{
    $Key = "$($Item.path)|$($Item.name)"
    if ($AfterRegistryMap.ContainsKey($Key)) {{ continue }}
    $Row = [ordered]@{{ action = 'deleted'; path = $Item.path; name = $Item.name; value = $Item.value }}
    $RegistryChanges.Add($Row)
    $Events.Add([ordered]@{{
        timestamp = [DateTime]::UtcNow.ToString('o'); category = 'registry'; action = 'deleted'
        process = ''; pid = 0; target = "$($Item.path)\\$($Item.name)"; detail = $Item.value
    }})
}}

if ($SysmonInstalled -and $SysmonStartedAt) {{
    try {{
        $Captured = @(Get-WinEvent -FilterHashtable @{{
            LogName = 'Microsoft-Windows-Sysmon/Operational'
            StartTime = $SysmonStartedAt.AddMilliseconds(-100)
        }} -ErrorAction Stop | Sort-Object TimeCreated, RecordId | Select-Object -First 20000)
        $RawRows = New-Object System.Collections.Generic.List[object]
        foreach ($CapturedEvent in $Captured) {{
            $EventXml = [xml]$CapturedEvent.ToXml()
            $Fields = [ordered]@{{}}
            foreach ($Data in @($EventXml.Event.EventData.Data)) {{
                $Name = [string]$Data.Name
                if ($Name) {{
                    $Value = [string]$Data.'#text'
                    if ($Value.Length -gt 4096) {{ $Value = $Value.Substring(0, 4096) }}
                    $Fields[$Name] = $Value
                }}
            }}
            $RawRows.Add([ordered]@{{
                event_id = [int]$CapturedEvent.Id
                record_id = [long]$CapturedEvent.RecordId
                timestamp = $CapturedEvent.TimeCreated.ToUniversalTime().ToString('o')
                fields = $Fields
            }})
        }}
        $RelevantGuids = @{{}}
        $RootPid = if ($RootProcess) {{ [string]$RootProcess.Id }} else {{ '' }}
        $Changed = $true
        while ($Changed) {{
            $Changed = $false
            foreach ($RawRow in @($RawRows | Where-Object {{ $_.event_id -eq 1 }})) {{
                $Fields = $RawRow.fields
                $Guid = [string]$Fields['ProcessGuid']
                $ParentGuid = [string]$Fields['ParentProcessGuid']
                $Image = [string]$Fields['Image']
                $Relevant = (
                    ([string]$Fields['ProcessId'] -eq $RootPid) -or
                    $Image.StartsWith('C:\\Twilight\\Local\\', [StringComparison]::OrdinalIgnoreCase) -or
                    ($ParentGuid -and $RelevantGuids.ContainsKey($ParentGuid))
                )
                if ($Relevant -and $Guid -and -not $RelevantGuids.ContainsKey($Guid)) {{
                    $RelevantGuids[$Guid] = $true
                    $Changed = $true
                }}
            }}
        }}
        $RelevantRows = New-Object System.Collections.Generic.List[object]
        foreach ($RawRow in $RawRows) {{
            $Fields = $RawRow.fields
            $Relevant = $RawRow.event_id -in @(4, 16, 19, 20, 21, 255)
            foreach ($GuidName in @('ProcessGuid', 'SourceProcessGuid', 'TargetProcessGuid')) {{
                $Guid = [string]$Fields[$GuidName]
                if ($Guid -and $RelevantGuids.ContainsKey($Guid)) {{ $Relevant = $true }}
            }}
            if ($RawRow.event_id -eq 6) {{
                $Loaded = [string]$Fields['ImageLoaded']
                if ($Loaded.StartsWith('C:\\Twilight\\Local\\', [StringComparison]::OrdinalIgnoreCase)) {{ $Relevant = $true }}
            }}
            if ($Relevant -and $RelevantRows.Count -lt 5000) {{ $RelevantRows.Add($RawRow) }}
        }}
        $SysmonRawEvents = @($RelevantRows)
        $SysmonState.status = 'completed'
        $SysmonState.message = "Sysmon 정밀 Telemetry $($SysmonRawEvents.Count)건을 수집했습니다."
        $SysmonState.raw_event_count = $SysmonRawEvents.Count
        $SysmonState.background_event_count = [Math]::Max(0, $RawRows.Count - $SysmonRawEvents.Count)
        $SysmonState.truncated = $RelevantRows.Count -ge 5000 -or $Captured.Count -ge 20000
        $Events.Add([ordered]@{{
            timestamp = [DateTime]::UtcNow.ToString('o'); category = 'collector'; action = 'sysmon_completed'
            process = 'twilight_sysmon.exe'; pid = 0; target = 'Microsoft-Windows-Sysmon/Operational'
            detail = "relevant=$($SysmonRawEvents.Count) background=$($SysmonState.background_event_count)"; source = 'collector'
        }})
    }} catch {{
        $SysmonState.status = 'read_failed'
        $SysmonState.message = "Sysmon Event Log 읽기 실패, 기본 수집 결과만 유지: $($_.Exception.Message)"
    }} finally {{
        try {{
            $Uninstall = Start-Process -FilePath $LocalSysmon -ArgumentList @('-u', 'force') -Wait -PassThru -WindowStyle Hidden
            $SysmonState.cleanup_exit_code = [int]$Uninstall.ExitCode
        }} catch {{
            $SysmonState.cleanup_error = [string]$_.Exception.Message
        }}
    }}
}}

$FinishedAt = [DateTime]::UtcNow
$Result = [ordered]@{{
    schema_version = '1.0'; backend = 'windows-sandbox'; session_id = $SessionId
    status = $Status; message = $Message; execution_mode = $ExecutionMode
    network_enabled = $NetworkEnabled; started_at = $StartedAt.ToString('o')
    finished_at = $FinishedAt.ToString('o'); duration_seconds = [Math]::Round(($FinishedAt - $StartedAt).TotalSeconds, 3)
    event_count = $Events.Count; events = @($Events)
    processes = @($SeenProcesses.Values); connections = @($SeenConnections.Values)
    file_changes = @($FileChanges); registry_changes = @($RegistryChanges)
    sysmon = $SysmonState; sysmon_events = @($SysmonRawEvents)
    limitations = @(
        '500ms 표본 사이에 생성되고 종료된 짧은 Process는 누락될 수 있습니다.',
        'File 변화는 사용자 Profile, ProgramData와 Temp의 실행 전후 Snapshot 비교입니다.',
        'Registry 변화는 Run 및 RunOnce 자동실행 위치만 비교합니다.',
        '네트워크가 꺼진 세션의 연결 관찰 없음은 통신 기능 부재를 의미하지 않습니다.',
        'TCP Endpoint는 Sandbox 전체 Snapshot이며 Process 계보를 추가 확인해야 대상 행위로 연결할 수 있습니다.',
        'Sandbox·VM 감지 또는 지연 실행으로 실제 행위가 나타나지 않을 수 있습니다.'
    )
}}
$TemporaryResult = "$ResultPath.tmp"
$ResultJson = $Result | ConvertTo-Json -Depth 8
while ([Text.Encoding]::UTF8.GetByteCount($ResultJson) -gt 12MB -and @($Result['sysmon_events']).Count -gt 100) {{
    $Keep = [Math]::Max(100, [Math]::Floor(@($Result['sysmon_events']).Count / 2))
    $Result['sysmon_events'] = @($Result['sysmon_events'] | Select-Object -First $Keep)
    $Result['sysmon']['raw_event_count'] = $Result['sysmon_events'].Count
    $Result['sysmon']['truncated'] = $true
    $ResultJson = $Result | ConvertTo-Json -Depth 8
}}
$ResultJson | Set-Content -LiteralPath $TemporaryResult -Encoding UTF8
Move-Item -LiteralPath $TemporaryResult -Destination $ResultPath -Force
shutdown.exe /s /t 2 /f | Out-Null
"""
