from __future__ import annotations

import os
import platform
import shutil
from dataclasses import asdict, dataclass
from pathlib import Path, PureWindowsPath
from typing import Any, Callable, Iterable, Mapping
from xml.etree import ElementTree

from twilight.dynamic_behavior import analyze_dynamic_behavior


Which = Callable[[str], str | None]


@dataclass(frozen=True, slots=True)
class SysmonAvailability:
    collector: str
    ready: bool
    status: str
    executable: str | None
    source: str | None
    message: str
    install_url: str = "https://learn.microsoft.com/sysinternals/downloads/sysmon"

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def detect_sysmon(
    *,
    explicit_path: str | os.PathLike[str] | None = None,
    environment: Mapping[str, str] | None = None,
    platform_name: str | None = None,
    which: Which = shutil.which,
) -> SysmonAvailability:
    """Find a standalone Sysmon binary without executing or installing it."""

    current_platform = platform.system() if platform_name is None else platform_name
    if current_platform.casefold() != "windows":
        return SysmonAvailability(
            collector="sysmon",
            ready=False,
            status="unsupported_host",
            executable=None,
            source=None,
            message="Windows 호스트가 아니므로 Sysmon Sandbox 수집기를 사용할 수 없습니다.",
        )

    env = os.environ if environment is None else environment
    explicit = explicit_path or env.get("TWILIGHT_SYSMON")
    if explicit:
        path = Path(explicit).expanduser().resolve()
        if path.is_file():
            return _ready(path, "explicit")
        return SysmonAvailability(
            collector="sysmon",
            ready=False,
            status="explicit_path_missing",
            executable=None,
            source="explicit",
            message=f"지정한 Sysmon 실행 파일을 찾을 수 없습니다: {path}",
        )

    architecture = (env.get("PROCESSOR_ARCHITECTURE") or "").casefold()
    commands = (
        ("Sysmon64a.exe", "Sysmon64.exe", "Sysmon.exe")
        if "arm64" in architecture
        else ("Sysmon64.exe", "Sysmon.exe", "Sysmon64a.exe")
    )
    for command in commands:
        resolved = which(command)
        if not resolved:
            continue
        path = Path(resolved).expanduser().resolve()
        if path.is_file():
            return _ready(path, "path")

    patterns = (
        ("ProgramFiles", "Sysinternals/Sysmon*.exe"),
        ("ProgramFiles", "Microsoft Sysinternals/Sysmon*.exe"),
        ("LOCALAPPDATA", "Sysinternals/Sysmon*.exe"),
        ("LOCALAPPDATA", "Microsoft/WinGet/Packages/Sysinternals.Sysmon*/Sysmon*.exe"),
        ("USERPROFILE", "Tools/Sysmon*/Sysmon*.exe"),
        ("USERPROFILE", "tools/sysmon*/Sysmon*.exe"),
    )
    candidates: list[Path] = []
    for variable, pattern in patterns:
        base = env.get(variable)
        if base:
            candidates.extend(Path(base).expanduser().glob(pattern))
    candidates = [path.resolve() for path in candidates if path.is_file()]
    if candidates:
        rank = {name.casefold(): index for index, name in enumerate(commands)}
        candidates.sort(key=lambda path: (rank.get(path.name.casefold(), 99), str(path)))
        return _ready(candidates[0], "known_location")

    return SysmonAvailability(
        collector="sysmon",
        ready=False,
        status="not_found",
        executable=None,
        source=None,
        message=(
            "Standalone Sysmon을 찾지 못했습니다. Microsoft Sysinternals Sysmon을 내려받아 "
            "PATH에 두거나 TWILIGHT_SYSMON 환경 변수로 실행 파일을 지정하세요."
        ),
    )


def build_sysmon_config() -> str:
    """Return the bounded collector configuration used only inside the sandbox."""

    document = """<Sysmon schemaversion="4.82">
  <HashAlgorithms>SHA256,IMPHASH</HashAlgorithms>
  <CheckRevocation>false</CheckRevocation>
  <DnsLookup>false</DnsLookup>
  <EventFiltering>
    <ProcessCreate onmatch="exclude" />
    <FileCreateTime onmatch="exclude" />
    <NetworkConnect onmatch="exclude" />
    <ProcessTerminate onmatch="exclude" />
    <DriverLoad onmatch="exclude" />
    <ImageLoad onmatch="exclude">
      <ImageLoaded condition="begin with">C:\\Windows\\System32\\</ImageLoaded>
      <ImageLoaded condition="begin with">C:\\Windows\\SysWOW64\\</ImageLoaded>
      <ImageLoaded condition="begin with">C:\\Windows\\WinSxS\\</ImageLoaded>
    </ImageLoad>
    <CreateRemoteThread onmatch="exclude" />
    <RawAccessRead onmatch="exclude" />
    <ProcessAccess onmatch="exclude" />
    <FileCreate onmatch="exclude" />
    <RegistryEvent onmatch="exclude" />
    <FileCreateStreamHash onmatch="exclude" />
    <PipeEvent onmatch="exclude" />
    <WmiEvent onmatch="exclude" />
    <DnsQuery onmatch="exclude" />
    <ClipboardChange onmatch="exclude" />
    <ProcessTampering onmatch="exclude" />
    <FileDeleteDetected onmatch="exclude" />
    <FileExecutableDetected onmatch="exclude" />
  </EventFiltering>
</Sysmon>
"""
    ElementTree.fromstring(document)
    return document


_EVENTS: dict[int, tuple[str, str]] = {
    1: ("process", "process_created"),
    2: ("file", "creation_time_changed"),
    3: ("network", "network_connection"),
    4: ("collector", "sysmon_service_state_changed"),
    5: ("process", "process_terminated"),
    6: ("module", "driver_loaded"),
    7: ("module", "image_loaded"),
    8: ("process", "remote_thread_created"),
    9: ("file", "raw_access_read"),
    10: ("process", "process_accessed"),
    11: ("file", "file_created"),
    12: ("registry", "key_or_value_created_or_deleted"),
    13: ("registry", "value_set"),
    14: ("registry", "key_or_value_renamed"),
    15: ("file", "alternate_stream_created"),
    16: ("collector", "sysmon_configuration_changed"),
    17: ("ipc", "named_pipe_created"),
    18: ("ipc", "named_pipe_connected"),
    19: ("persistence", "wmi_filter_created"),
    20: ("persistence", "wmi_consumer_created"),
    21: ("persistence", "wmi_binding_created"),
    22: ("dns", "dns_query"),
    24: ("clipboard", "clipboard_changed"),
    25: ("process", "process_tampering"),
    26: ("file", "file_deleted"),
    29: ("file", "executable_created"),
    255: ("error", "sysmon_error"),
}


def normalize_sysmon_events(
    records: Iterable[Mapping[str, Any]], *, limit: int = 10_000
) -> list[dict[str, Any]]:
    """Convert untrusted Sysmon XML fields to TWILIGHT timeline rows."""

    normalized: list[dict[str, Any]] = []
    for record in records:
        if len(normalized) >= max(0, limit):
            break
        try:
            event_id = int(record.get("event_id", 0))
        except (TypeError, ValueError):
            continue
        category, action = _EVENTS.get(event_id, ("sysmon", f"event_{event_id}"))
        raw_fields = record.get("fields")
        if not isinstance(raw_fields, Mapping):
            raw_fields = {}
        fields: dict[str, str] = {}
        for index, (key, value) in enumerate(raw_fields.items()):
            if index >= 64:
                break
            if isinstance(key, str):
                fields[key] = _bounded_text(value)
        pid = _integer(fields.get("ProcessId") or fields.get("SourceProcessId"))
        image = fields.get("Image") or fields.get("SourceImage") or ""
        target = _target_for(event_id, fields)
        detail_fields = _detail_fields(event_id, fields)
        normalized.append(
            {
                "timestamp": _bounded_text(record.get("timestamp")),
                "category": category,
                "action": action,
                "process": _windows_name(image),
                "pid": pid,
                "target": target,
                "detail": " · ".join(
                    f"{key}={value}" for key, value in detail_fields if value
                ),
                "source": "sysmon",
                "event_id": event_id,
                "record_id": _integer(record.get("record_id")),
                "process_guid": fields.get("ProcessGuid") or fields.get("SourceProcessGuid") or "",
                "parent_process_guid": fields.get("ParentProcessGuid", ""),
                "fields": fields,
            }
        )
    return normalized


def merge_sysmon_telemetry(document: dict[str, Any]) -> dict[str, Any]:
    """Merge raw collector rows into the existing bounded dynamic result model."""

    raw = document.pop("sysmon_events", [])
    if not isinstance(raw, list):
        raw = []
    sysmon_events = normalize_sysmon_events(
        (item for item in raw if isinstance(item, Mapping))
    )
    collector = document.get("sysmon")
    if not isinstance(collector, dict):
        collector = {
            "requested": False,
            "enabled": False,
            "status": "not_requested",
            "message": "Sysmon 정밀 추적을 요청하지 않았습니다.",
        }
    else:
        collector = dict(collector)
    collector["raw_event_count"] = len(raw)
    collector["normalized_event_count"] = len(sysmon_events)
    document["sysmon"] = collector

    events = document.get("events")
    if not isinstance(events, list):
        events = []
    for event in events:
        if isinstance(event, dict):
            event.setdefault("source", "snapshot")
    events.extend(sysmon_events)
    events.sort(key=lambda item: str(item.get("timestamp", "")) if isinstance(item, dict) else "")
    document["events"] = events

    for event in sysmon_events:
        fields = event["fields"]
        event_id = event["event_id"]
        if event_id == 1:
            _merge_process(
                document,
                {
                    "timestamp": event["timestamp"],
                    "pid": event["pid"],
                    "parent_pid": _integer(fields.get("ParentProcessId")),
                    "name": event["process"],
                    "image": fields.get("Image", ""),
                    "command_line": fields.get("CommandLine", ""),
                    "process_guid": event["process_guid"],
                    "parent_process_guid": event["parent_process_guid"],
                    "source": "sysmon",
                },
            )
        elif event_id == 3:
            _merge_connection(
                document,
                {
                    "timestamp": event["timestamp"],
                    "pid": event["pid"],
                    "process_guid": event["process_guid"],
                    "protocol": fields.get("Protocol", ""),
                    "local_address": fields.get("SourceIp", ""),
                    "local_port": _integer(fields.get("SourcePort")),
                    "remote_address": fields.get("DestinationIp", ""),
                    "remote_port": _integer(fields.get("DestinationPort")),
                    "remote_hostname": fields.get("DestinationHostname", ""),
                    "source": "sysmon",
                },
            )
        elif event_id in {2, 9, 11, 15, 26, 29}:
            _append(
                document,
                "file_changes",
                {
                    "timestamp": event["timestamp"],
                    "action": event["action"],
                    "path": event["target"],
                    "process": event["process"],
                    "pid": event["pid"],
                    "process_guid": event["process_guid"],
                    "source": "sysmon",
                },
            )
        elif event_id in {12, 13, 14}:
            _append(
                document,
                "registry_changes",
                {
                    "timestamp": event["timestamp"],
                    "action": event["action"],
                    "path": event["target"],
                    "value": fields.get("Details", ""),
                    "process": event["process"],
                    "pid": event["pid"],
                    "process_guid": event["process_guid"],
                    "source": "sysmon",
                },
            )
        elif event_id in {6, 7}:
            _append(document, "image_loads", _evidence_row(event))
        elif event_id == 22:
            _append(document, "dns_queries", _evidence_row(event))
        elif event_id in {17, 18}:
            _append(document, "named_pipes", _evidence_row(event))
        elif event_id in {8, 10, 25}:
            _append(document, "process_accesses", _evidence_row(event))

    limitations = [str(item) for item in document.get("limitations", [])]
    if collector.get("status") == "completed":
        limitations = [
            item
            for item in limitations
            if not any(
                phrase in item
                for phrase in (
                    "500ms 표본",
                    "File 변화는 사용자 Profile",
                    "Registry 변화는 Run 및 RunOnce",
                )
            )
        ]
        limitations.extend(
            [
                "Sysmon은 TWILIGHT의 제한된 세션 설정에서 활성화한 이벤트만 기록하며 EDR의 판단을 대신하지 않습니다.",
                "Image Load는 Event 폭증을 막기 위해 Windows System32·SysWOW64·WinSxS 모듈을 제외합니다.",
                "Sandbox 자체의 Background Event가 포함될 수 있어 ProcessGuid·부모 계보로 대상 연관성을 확인해야 합니다.",
            ]
        )
    elif collector.get("requested"):
        limitations.append(
            "Sysmon 정밀 수집기가 완료되지 않아 500ms 표본과 제한된 전후 비교 결과로 대체했습니다."
        )
    document["limitations"] = list(dict.fromkeys(limitations))
    document["behavior_analysis"] = analyze_dynamic_behavior(document)
    return document


def _ready(path: Path, source: str) -> SysmonAvailability:
    return SysmonAvailability(
        collector="sysmon",
        ready=True,
        status="ready",
        executable=str(path),
        source=source,
        message=(
            "Standalone Sysmon을 찾았습니다. 선택 시 실행 파일과 제한 설정을 일회성 "
            "Windows Sandbox 안으로 복사해 정밀 Telemetry를 수집합니다."
        ),
    )


def _append(document: dict[str, Any], key: str, row: dict[str, Any]) -> None:
    value = document.get(key)
    if not isinstance(value, list):
        value = []
        document[key] = value
    value.append(row)


def _merge_process(document: dict[str, Any], row: dict[str, Any]) -> None:
    value = document.get("processes")
    if not isinstance(value, list):
        value = []
        document["processes"] = value
    for index, existing in enumerate(value):
        if not isinstance(existing, dict) or existing.get("pid") != row.get("pid"):
            continue
        merged = dict(existing)
        merged.update({key: item for key, item in row.items() if item not in (None, "", 0)})
        merged["source"] = "sysmon+snapshot"
        value[index] = merged
        return
    value.append(row)


def _merge_connection(document: dict[str, Any], row: dict[str, Any]) -> None:
    value = document.get("connections")
    if not isinstance(value, list):
        value = []
        document["connections"] = value
    identity = tuple(
        row.get(key)
        for key in ("pid", "local_address", "local_port", "remote_address", "remote_port")
    )
    for index, existing in enumerate(value):
        if not isinstance(existing, dict):
            continue
        candidate = tuple(
            existing.get(key)
            for key in ("pid", "local_address", "local_port", "remote_address", "remote_port")
        )
        if candidate != identity:
            continue
        merged = dict(existing)
        merged.update({key: item for key, item in row.items() if item not in (None, "", 0)})
        merged["source"] = "sysmon+snapshot"
        value[index] = merged
        return
    value.append(row)


def _evidence_row(event: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "timestamp": event.get("timestamp", ""),
        "action": event.get("action", ""),
        "process": event.get("process", ""),
        "pid": event.get("pid", 0),
        "process_guid": event.get("process_guid", ""),
        "target": event.get("target", ""),
        "detail": event.get("detail", ""),
        "source": "sysmon",
    }


def _target_for(event_id: int, fields: Mapping[str, str]) -> str:
    if event_id == 3:
        host = fields.get("DestinationHostname") or fields.get("DestinationIp", "")
        port = fields.get("DestinationPort", "")
        return f"{host}:{port}".rstrip(":")
    names = {
        2: "TargetFilename",
        6: "ImageLoaded",
        7: "ImageLoaded",
        8: "TargetImage",
        9: "Device",
        10: "TargetImage",
        11: "TargetFilename",
        12: "TargetObject",
        13: "TargetObject",
        14: "TargetObject",
        15: "TargetFilename",
        17: "PipeName",
        18: "PipeName",
        19: "Name",
        20: "Name",
        21: "Consumer",
        22: "QueryName",
        25: "Image",
        26: "TargetFilename",
        29: "TargetFilename",
    }
    return fields.get(names.get(event_id, "Image"), "")


def _detail_fields(event_id: int, fields: Mapping[str, str]) -> list[tuple[str, str]]:
    common = [
        ("user", fields.get("User", "")),
        ("rule", fields.get("RuleName", "")),
    ]
    selected = {
        1: [("parent", fields.get("ParentImage", "")), ("command", fields.get("CommandLine", ""))],
        3: [("protocol", fields.get("Protocol", "")), ("source", f"{fields.get('SourceIp', '')}:{fields.get('SourcePort', '')}".strip(":"))],
        7: [("hashes", fields.get("Hashes", "")), ("signed", fields.get("Signed", ""))],
        8: [("source", fields.get("SourceImage", "")), ("start", fields.get("StartAddress", ""))],
        10: [("source", fields.get("SourceImage", "")), ("access", fields.get("GrantedAccess", ""))],
        13: [("value", fields.get("Details", ""))],
        14: [("new_name", fields.get("NewName", ""))],
        22: [("result", fields.get("QueryResults", "")), ("status", fields.get("QueryStatus", ""))],
        25: [("type", fields.get("Type", ""))],
        255: [("description", fields.get("Description", ""))],
    }
    return selected.get(event_id, []) + common


def _bounded_text(value: Any, limit: int = 4096) -> str:
    text = "" if value is None else str(value)
    return text[:limit]


def _integer(value: Any) -> int:
    try:
        text = str(value).strip()
        return int(text, 16) if text.casefold().startswith("0x") else int(text, 10)
    except (TypeError, ValueError):
        return 0


def _windows_name(value: str) -> str:
    if not value:
        return ""
    return PureWindowsPath(value).name
