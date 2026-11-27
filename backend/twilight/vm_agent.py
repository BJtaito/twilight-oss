from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import stat
import subprocess
import time
import uuid
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from typing import Any

from twilight.control import CancelCheck, PauseCheckpoint, checkpoint
from twilight.dynamic_anti_debug import (
    DynamicAntiDebugError,
    build_request as build_anti_debug_request,
    load_and_analyze as load_and_analyze_anti_debug,
    not_requested_result as anti_debug_not_requested,
    write_json_new as write_anti_debug_json_new,
)
from twilight.dynamic_behavior import analyze_dynamic_behavior


PROFILE_DOCUMENT_TYPE = "twilight-vm-agent-profile"
REQUEST_DOCUMENT_TYPE = "twilight-vm-agent-request"
ATTESTATION_DOCUMENT_TYPE = "twilight-vm-agent-attestation"
RESULT_DOCUMENT_TYPE = "twilight-vm-agent-result"
SCHEMA_VERSION = "1.0"
RESULT_SCHEMA_VERSION = "1.1"
MAX_PROFILE_BYTES = 1024 * 1024
MAX_REQUEST_BYTES = 1024 * 1024
MAX_ATTESTATION_BYTES = 1024 * 1024
MAX_TARGET_BYTES = 512 * 1024 * 1024
MAX_RAW_EVENT_BYTES = 64 * 1024 * 1024
MAX_RAW_EVENTS = 100_000
MAX_NORMALIZED_EVENTS = 10_000
MAX_EVENT_LINE_BYTES = 64 * 1024
SUPPORTED_SUFFIXES = {".exe": "executable", ".dll": "dll-loadlibrary"}

_PROFILE_FIELDS = frozenset(
    {
        "document_type",
        "schema_version",
        "name",
        "adapter",
        "adapter_sha256",
        "profile",
        "snapshot",
        "agent_version",
        "agent_sha256",
    }
)
_ATTESTATION_FIELDS = frozenset(
    {
        "document_type",
        "schema_version",
        "request_digest",
        "status",
        "target_exit_code",
        "snapshot_restored",
        "network_mode",
        "original_target_mounted",
        "target_sha256",
        "profile",
        "snapshot",
        "agent_version",
        "agent_sha256",
        "collector",
        "collector_started",
        "collector_stopped",
        "raw_events",
        "message",
    }
)
_RAW_EVENT_FIELDS = frozenset(
    {
        "sequence",
        "timestamp",
        "provider",
        "event_id",
        "category",
        "action",
        "process",
        "pid",
        "tid",
        "process_guid",
        "parent_process_guid",
        "parent_pid",
        "target",
        "detail",
        "bytes",
        "status",
        "access",
        "handle",
        "object_type",
        "instruction_pointer",
        "start_address",
        "module_base",
        "module_size",
        "module_sha256",
        "fields",
    }
)
_ACTIONS = {
    "process": frozenset({"process_created", "process_terminated"}),
    "file": frozenset({"file_read", "file_written"}),
    "thread": frozenset({"thread_started", "thread_ended"}),
    "handle": frozenset({"handle_created", "handle_closed", "handle_duplicated"}),
    "module": frozenset({"module_loaded", "module_unloaded"}),
    "trace": frozenset({"instruction_sample", "function_entered"}),
}
_PROFILE_TEXT_LIMITS = {
    "name": 128,
    "adapter": 4096,
    "profile": 256,
    "snapshot": 256,
    "agent_version": 128,
}
_HASH_CHARS = frozenset("0123456789abcdef")
_BASE_ENVIRONMENT = (
    "PATH",
    "PATHEXT",
    "SystemRoot",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
)


class VmAgentError(RuntimeError):
    """Raised when the VM Agent contract cannot be safely verified."""


@dataclass(frozen=True, slots=True)
class VmAgentProfile:
    name: str
    adapter: Path
    adapter_sha256: str
    profile: str
    snapshot: str
    agent_version: str
    agent_sha256: str
    source_path: Path
    source_sha256: str

    def to_dict(self) -> dict[str, Any]:
        document = asdict(self)
        document["adapter"] = str(self.adapter)
        document["source_path"] = str(self.source_path)
        return document


@dataclass(frozen=True, slots=True)
class VmAgentAvailability:
    backend: str
    ready: bool
    status: str
    message: str
    profile: dict[str, Any] | None
    adapter_version: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


Probe = Callable[[Sequence[str], int], tuple[int, str]]
AdapterRunner = Callable[
    [Sequence[str], Path, Mapping[str, str], int, CancelCheck | None],
    tuple[str, int | None],
]


def load_vm_agent_profile(path: str | os.PathLike[str]) -> VmAgentProfile:
    source = _regular_file(
        Path(path).expanduser().absolute(),
        max_bytes=MAX_PROFILE_BYTES,
        label="VM Agent profile",
    )
    document = _load_json_object(source, "VM Agent profile")
    unknown = set(document) - _PROFILE_FIELDS
    missing = _PROFILE_FIELDS - set(document)
    if unknown:
        raise VmAgentError(
            f"VM Agent profile has unknown fields: {', '.join(sorted(unknown))}"
        )
    if missing:
        raise VmAgentError(
            f"VM Agent profile is missing fields: {', '.join(sorted(missing))}"
        )
    if document.get("document_type") != PROFILE_DOCUMENT_TYPE:
        raise VmAgentError("VM Agent profile document_type is invalid")
    if document.get("schema_version") != SCHEMA_VERSION:
        raise VmAgentError("VM Agent profile schema_version is not supported")

    texts: dict[str, str] = {}
    for field, limit in _PROFILE_TEXT_LIMITS.items():
        texts[field] = _required_text(document.get(field), field, limit)
    adapter_digest = _sha256_text(document.get("adapter_sha256"), "adapter_sha256")
    agent_digest = _sha256_text(document.get("agent_sha256"), "agent_sha256")
    adapter_value = Path(texts["adapter"]).expanduser()
    if not adapter_value.is_absolute():
        adapter_value = source.parent / adapter_value
    adapter = _regular_file(
        adapter_value.absolute(),
        max_bytes=512 * 1024 * 1024,
        label="VM Agent adapter",
    )
    actual_digest = _sha256_file(adapter)
    if actual_digest != adapter_digest:
        raise VmAgentError("VM Agent adapter SHA-256 does not match the profile")
    if os.name != "nt" and not os.access(adapter, os.X_OK):
        raise VmAgentError("VM Agent adapter is not executable")
    return VmAgentProfile(
        name=texts["name"],
        adapter=adapter,
        adapter_sha256=adapter_digest,
        profile=texts["profile"],
        snapshot=texts["snapshot"],
        agent_version=texts["agent_version"],
        agent_sha256=agent_digest,
        source_path=source,
        source_sha256=_sha256_file(source),
    )


def detect_vm_agent(
    profile_path: str | os.PathLike[str],
    *,
    probe: Probe | None = None,
    require_anti_debug: bool = False,
) -> VmAgentAvailability:
    try:
        profile = load_vm_agent_profile(profile_path)
    except (OSError, UnicodeError, json.JSONDecodeError, VmAgentError) as exc:
        return VmAgentAvailability(
            backend="vm-agent-etw",
            ready=False,
            status="invalid_profile",
            message=str(exc),
            profile=None,
        )
    run_probe = _probe_command if probe is None else probe
    command = [
        str(profile.adapter),
        "probe",
        "--profile",
        profile.profile,
        "--snapshot",
        profile.snapshot,
        "--collector",
        "etw",
        "--json",
    ]
    if require_anti_debug:
        command.extend(["--capability", "anti-debug-observation"])
    try:
        exit_code, output = run_probe(command, 15)
    except (OSError, subprocess.SubprocessError) as exc:
        return VmAgentAvailability(
            backend="vm-agent-etw",
            ready=False,
            status="probe_failed",
            message=f"VM Agent adapter probe failed: {exc}",
            profile=profile.to_dict(),
        )
    if exit_code != 0:
        detail = output.strip().splitlines()[0][:512] if output.strip() else ""
        return VmAgentAvailability(
            backend="vm-agent-etw",
            ready=False,
            status="profile_unavailable",
            message=(
                "VM profile, clean snapshot, or ETW collector is unavailable"
                + (f": {detail}" if detail else "")
            ),
            profile=profile.to_dict(),
        )
    version = _probe_version(output)
    return VmAgentAvailability(
        backend="vm-agent-etw",
        ready=True,
        status="ready",
        message="VM adapter confirmed the configured clean snapshot and ETW collector",
        profile=profile.to_dict(),
        adapter_version=version,
    )


def run_vm_agent_analysis(
    target: str | os.PathLike[str],
    workspace: str | os.PathLike[str],
    *,
    profile_path: str | os.PathLike[str],
    approve_execution: bool,
    allow_network: bool = False,
    duration_seconds: int = 30,
    startup_timeout_seconds: int = 120,
    observe_anti_debug: bool = False,
    approve_anti_debug_observation: bool = False,
    static_anti_debugging: Mapping[str, Any] | None = None,
    cancelled: CancelCheck | None = None,
    paused: PauseCheckpoint | None = None,
    availability: VmAgentAvailability | None = None,
    probe: Probe | None = None,
    adapter_runner: AdapterRunner | None = None,
) -> dict[str, Any]:
    """Run a bounded VM Agent ETW collection using a measured adapter contract."""

    if not approve_execution:
        return _status_document(
            "blocked",
            "VM Agent 격리 실행 승인이 없어 대상을 실행하지 않았습니다.",
            allow_network=allow_network,
            anti_debug_requested=observe_anti_debug,
        )
    if approve_anti_debug_observation and not observe_anti_debug:
        raise ValueError(
            "dynamic anti-debug approval requires observation selection"
        )
    if observe_anti_debug and not approve_anti_debug_observation:
        return _status_document(
            "blocked",
            "동적 Anti-Debug 관찰의 별도 승인이 없어 Guest Observer를 시작하지 않았습니다.",
            allow_network=allow_network,
            anti_debug_requested=True,
        )
    if not 5 <= duration_seconds <= 300:
        raise ValueError("dynamic duration_seconds must be from 5 to 300")
    if not 30 <= startup_timeout_seconds <= 300:
        raise ValueError("dynamic startup_timeout_seconds must be from 30 to 300")

    target_source = Path(target).expanduser().absolute()
    if target_source.is_symlink() or not target_source.is_file():
        return _status_document(
            "failed",
            "VM Agent 동적 분석 대상은 심볼릭 링크가 아닌 일반 파일이어야 합니다.",
            allow_network=allow_network,
            anti_debug_requested=observe_anti_debug,
        )
    try:
        target_size = target_source.stat().st_size
    except OSError as exc:
        return _status_document(
            "failed",
            f"VM Agent 동적 분석 대상 크기를 확인하지 못했습니다: {exc}",
            allow_network=allow_network,
            anti_debug_requested=observe_anti_debug,
        )
    if not 0 < target_size <= MAX_TARGET_BYTES:
        return _status_document(
            "unsupported",
            "VM Agent 동적 분석 대상은 1 byte–512 MiB 범위여야 합니다.",
            allow_network=allow_network,
            anti_debug_requested=observe_anti_debug,
        )
    mode = SUPPORTED_SUFFIXES.get(target_source.suffix.casefold())
    if mode is None:
        return _status_document(
            "unsupported",
            "VM Agent ETW 엔진은 PE EXE와 DLL만 지원합니다.",
            allow_network=allow_network,
            anti_debug_requested=observe_anti_debug,
        )

    try:
        profile = load_vm_agent_profile(profile_path)
    except (OSError, UnicodeError, json.JSONDecodeError, VmAgentError) as exc:
        document = _status_document(
            "unavailable",
            f"VM Agent profile을 검증하지 못했습니다: {exc}",
            allow_network=allow_network,
            anti_debug_requested=observe_anti_debug,
        )
        document["preflight"] = {
            "backend": "vm-agent-etw",
            "ready": False,
            "status": "invalid_profile",
            "message": str(exc),
        }
        return document
    detected = (
        availability
        if availability is not None and not observe_anti_debug
        else detect_vm_agent(
            profile_path,
            probe=probe,
            require_anti_debug=observe_anti_debug,
        )
    )
    if not detected.ready:
        document = _status_document(
            "unavailable",
            detected.message,
            allow_network=allow_network,
            anti_debug_requested=observe_anti_debug,
        )
        document["preflight"] = detected.to_dict()
        return document

    checkpoint(paused, cancelled)
    session_id = str(uuid.uuid4())
    root = Path(workspace).expanduser().resolve() / "dynamic" / session_id
    input_root = root / "input"
    output_root = root / "output"
    input_root.mkdir(parents=True, exist_ok=False)
    output_root.mkdir(parents=True, exist_ok=False)
    if os.name != "nt":
        root.chmod(0o700)
        input_root.chmod(0o700)
        output_root.chmod(0o700)
    sample_path = input_root / f"sample{target_source.suffix.casefold()}"
    shutil.copy2(target_source, sample_path)
    target_sha256 = _sha256_file(sample_path)
    if os.name != "nt":
        sample_path.chmod(stat.S_IRUSR)

    network_mode = "enabled_by_request" if allow_network else "disabled"
    request_document: dict[str, Any] = {
        "document_type": REQUEST_DOCUMENT_TYPE,
        "schema_version": SCHEMA_VERSION,
        "session_id": session_id,
        "profile": profile.profile,
        "snapshot": profile.snapshot,
        "collector": "etw",
        "duration_seconds": duration_seconds,
        "network_mode": network_mode,
        "target_mode": "staged_copy",
        "target_execution": mode,
        "target_sha256": target_sha256,
        "host_exchange": {
            "input_directory": str(input_root),
            "output_directory": str(output_root),
        },
        "guest_exchange": {
            "target": f"/twilight/input/{sample_path.name}",
            "output_directory": "/twilight/output",
            "raw_events": "/twilight/output/etw-events.jsonl",
        },
        "event_contract": {
            "categories": ["process", "file", "thread", "handle"],
            "file_actions": ["file_read", "file_written"],
            "thread_actions": ["thread_started", "thread_ended"],
            "handle_actions": [
                "handle_created",
                "handle_closed",
                "handle_duplicated",
            ],
            "max_raw_events": MAX_RAW_EVENTS,
            "max_raw_bytes": MAX_RAW_EVENT_BYTES,
        },
        "required_attestation": {
            "snapshot_restored": True,
            "original_target_mounted": False,
            "network_mode": network_mode,
            "target_sha256": target_sha256,
            "agent_version": profile.agent_version,
            "agent_sha256": profile.agent_sha256,
            "collector": "etw",
            "collector_started": True,
            "collector_stopped": True,
        },
    }
    request_digest = _canonical_digest(request_document)
    request_document["request_digest"] = request_digest
    request_path = root / "request.json"
    _write_json(request_path, request_document)
    attestation_path = root / "attestation.json"
    anti_debug_request: dict[str, Any] | None = None
    anti_debug_request_path: Path | None = None
    anti_debug_attestation_path: Path | None = None
    if observe_anti_debug:
        anti_debug_request = build_anti_debug_request(
            session_id=session_id,
            profile=profile.profile,
            snapshot=profile.snapshot,
            target_sha256=target_sha256,
            duration_seconds=duration_seconds,
            network_mode=network_mode,
            agent_version=profile.agent_version,
            agent_sha256=profile.agent_sha256,
        )
        anti_debug_request_path = root / "anti-debug-request.json"
        anti_debug_attestation_path = root / "anti-debug-attestation.json"
        _write_json(anti_debug_request_path, anti_debug_request)
    manifest = {
        "document_type": "twilight-vm-agent-session",
        "schema_version": SCHEMA_VERSION,
        "session_id": session_id,
        "backend": "vm-agent-etw",
        "target_source": str(target_source),
        "target_copy": str(sample_path),
        "target_size": sample_path.stat().st_size,
        "target_sha256": target_sha256,
        "execution_mode": mode,
        "duration_seconds": duration_seconds,
        "network_enabled": allow_network,
        "profile": profile.to_dict(),
        "request_path": str(request_path),
        "request_digest": request_digest,
        "output_directory": str(output_root),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "security": {
            "target_exchange": "staged_copy_only",
            "original_target_mount": "forbidden",
            "clean_snapshot": profile.snapshot,
            "network_mode": network_mode,
            "adapter_hash_verified": True,
            "agent_hash_attested": True,
            "anti_debug_observer_requested": observe_anti_debug,
            "anti_debug_observer_approved": approve_anti_debug_observation,
        },
    }
    _write_json(root / "session.json", manifest)
    if _sha256_file(profile.adapter) != profile.adapter_sha256:
        document = _status_document(
            "unavailable",
            "VM Agent adapter가 준비 점검 뒤 변경되어 실행하지 않았습니다.",
            allow_network=allow_network,
            anti_debug_requested=observe_anti_debug,
        )
        document.update({"session_id": session_id, "run_directory": str(root)})
        return document
    command = [
        str(profile.adapter),
        "run",
        "--profile",
        profile.profile,
        "--snapshot",
        profile.snapshot,
        "--collector",
        "etw",
        "--request",
        str(request_path),
        "--attestation",
        str(attestation_path),
    ]
    if observe_anti_debug:
        assert anti_debug_request_path is not None
        assert anti_debug_attestation_path is not None
        command.extend(
            [
                "--anti-debug-request",
                str(anti_debug_request_path),
                "--anti-debug-attestation",
                str(anti_debug_attestation_path),
            ]
        )
    environment = _adapter_environment()
    run_adapter = _run_adapter if adapter_runner is None else adapter_runner
    timeout_seconds = startup_timeout_seconds + duration_seconds
    try:
        run_status, exit_code = run_adapter(
            command,
            root,
            environment,
            timeout_seconds,
            cancelled,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        document = _status_document(
            "failed",
            f"VM Agent adapter를 시작하지 못했습니다: {exc}",
            allow_network=allow_network,
            anti_debug_requested=observe_anti_debug,
        )
        document.update({"session_id": session_id, "run_directory": str(root)})
        return document
    if run_status in {"cancelled", "timeout"}:
        _cancel_adapter(profile, request_path, root, environment)
        document = _status_document(
            run_status,
            (
                "VM Agent 격리 실행 취소를 요청했습니다."
                if run_status == "cancelled"
                else "VM Agent 격리 실행 제한 시간을 초과했습니다."
            ),
            allow_network=allow_network,
            anti_debug_requested=observe_anti_debug,
        )
        document.update(
            {
                "session_id": session_id,
                "run_directory": str(root),
                "request_digest": request_digest,
            }
        )
        return document
    if exit_code != 0:
        document = _status_document(
            "failed",
            f"VM Agent adapter가 코드 {exit_code}로 종료됐습니다.",
            allow_network=allow_network,
            anti_debug_requested=observe_anti_debug,
        )
        document.update({"session_id": session_id, "run_directory": str(root)})
        return document

    try:
        _validate_immutable_request(request_path, request_digest)
        staged_target = _safe_output_file(
            root,
            f"input/{sample_path.name}",
            MAX_TARGET_BYTES,
        )
        if _sha256_file(staged_target) != target_sha256:
            raise VmAgentError("VM Agent staged target changed after launch")
        if _sha256_file(profile.adapter) != profile.adapter_sha256:
            raise VmAgentError("VM Agent adapter changed after launch")
        attestation = _load_attestation(
            attestation_path,
            request_digest=request_digest,
            profile=profile,
            target_sha256=target_sha256,
            network_mode=network_mode,
            root=root,
        )
        raw_path = _safe_output_file(
            root,
            _required_text(
                attestation["raw_events"].get("path"),
                "raw_events.path",
                4096,
            ),
            max_bytes=MAX_RAW_EVENT_BYTES,
            allow_empty=True,
        )
        raw_size = raw_path.stat().st_size
        raw_sha256 = _sha256_file(raw_path)
        raw_contract = attestation["raw_events"]
        if raw_contract.get("sha256") != raw_sha256:
            raise VmAgentError("VM Agent raw event SHA-256 does not match attestation")
        if raw_contract.get("size_bytes") != raw_size:
            raise VmAgentError("VM Agent raw event size does not match attestation")
        rows, raw_count, rejected, truncated = _load_raw_events(raw_path)
        if raw_contract.get("event_count") != raw_count:
            raise VmAgentError("VM Agent raw event count does not match attestation")
        dynamic_anti_debugging = anti_debug_not_requested()
        if observe_anti_debug:
            assert anti_debug_request is not None
            assert anti_debug_request_path is not None
            assert anti_debug_attestation_path is not None
            dynamic_anti_debugging = load_and_analyze_anti_debug(
                root=root,
                request_path=anti_debug_request_path,
                request_digest=str(anti_debug_request["request_digest"]),
                attestation_path=anti_debug_attestation_path,
                session_id=session_id,
                profile=profile.profile,
                snapshot=profile.snapshot,
                target_sha256=target_sha256,
                network_mode=network_mode,
                agent_version=profile.agent_version,
                agent_sha256=profile.agent_sha256,
                static_anti_debugging=static_anti_debugging,
            )
            write_anti_debug_json_new(
                root / "anti-debug-result.json",
                dynamic_anti_debugging,
            )
    except (
        OSError,
        UnicodeError,
        json.JSONDecodeError,
        VmAgentError,
        DynamicAntiDebugError,
    ) as exc:
        document = _status_document(
            "invalid_result",
            f"VM Agent 결과를 안전하게 검증하지 못했습니다: {exc}",
            allow_network=allow_network,
            anti_debug_requested=observe_anti_debug,
        )
        document.update(
            {
                "session_id": session_id,
                "run_directory": str(root),
                "request_digest": request_digest,
            }
        )
        return document

    document = _build_result(
        session_id=session_id,
        root=root,
        profile=profile,
        target_sha256=target_sha256,
        duration_seconds=duration_seconds,
        allow_network=allow_network,
        request_digest=request_digest,
        attestation=attestation,
        raw_path=raw_path,
        raw_sha256=raw_sha256,
        raw_size=raw_size,
        raw_count=raw_count,
        rows=rows,
        rejected=rejected,
        truncated=truncated,
        dynamic_anti_debugging=dynamic_anti_debugging,
    )
    try:
        _write_json_new(root / "result.json", document)
    except OSError as exc:
        failed = _status_document(
            "invalid_result",
            f"VM Agent 결과 경로가 이미 존재하거나 안전하게 만들 수 없습니다: {exc}",
            allow_network=allow_network,
            anti_debug_requested=observe_anti_debug,
        )
        failed.update({"session_id": session_id, "run_directory": str(root)})
        return failed
    checkpoint(paused, cancelled)
    return document


def _load_attestation(
    path: Path,
    *,
    request_digest: str,
    profile: VmAgentProfile,
    target_sha256: str,
    network_mode: str,
    root: Path,
) -> dict[str, Any]:
    safe_path = _safe_output_file(root, path.relative_to(root).as_posix(), MAX_ATTESTATION_BYTES)
    document = _load_json_object(safe_path, "VM Agent attestation")
    unknown = set(document) - _ATTESTATION_FIELDS
    missing = _ATTESTATION_FIELDS - set(document)
    if unknown:
        raise VmAgentError(
            f"VM Agent attestation has unknown fields: {', '.join(sorted(unknown))}"
        )
    if missing:
        raise VmAgentError(
            f"VM Agent attestation is missing fields: {', '.join(sorted(missing))}"
        )
    expected = {
        "document_type": ATTESTATION_DOCUMENT_TYPE,
        "schema_version": SCHEMA_VERSION,
        "request_digest": request_digest,
        "status": "completed",
        "snapshot_restored": True,
        "network_mode": network_mode,
        "original_target_mounted": False,
        "target_sha256": target_sha256,
        "profile": profile.profile,
        "snapshot": profile.snapshot,
        "agent_version": profile.agent_version,
        "agent_sha256": profile.agent_sha256,
        "collector": "etw",
        "collector_started": True,
        "collector_stopped": True,
    }
    for field, value in expected.items():
        if document.get(field) != value:
            raise VmAgentError(f"VM Agent attestation field {field} does not match")
    exit_code = document.get("target_exit_code")
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        raise VmAgentError("VM Agent attestation target_exit_code must be an integer")
    _required_text(document.get("message"), "message", 2048, allow_empty=True)
    raw = document.get("raw_events")
    if not isinstance(raw, Mapping) or set(raw) != {
        "path",
        "sha256",
        "size_bytes",
        "event_count",
    }:
        raise VmAgentError("VM Agent attestation raw_events contract is invalid")
    _sha256_text(raw.get("sha256"), "raw_events.sha256")
    if raw.get("path") != "output/etw-events.jsonl":
        raise VmAgentError(
            "VM Agent attestation raw event path must be output/etw-events.jsonl"
        )
    for field, maximum in (
        ("size_bytes", MAX_RAW_EVENT_BYTES),
        ("event_count", MAX_RAW_EVENTS),
    ):
        value = raw.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
            raise VmAgentError(f"VM Agent attestation {field} is out of bounds")
    document["raw_events"] = dict(raw)
    return dict(document)


def _load_raw_events(path: Path) -> tuple[list[dict[str, Any]], int, int, bool]:
    normalized: list[dict[str, Any]] = []
    raw_count = 0
    rejected = 0
    truncated = False
    previous_sequence = -1
    with path.open("rb") as stream:
        for line in stream:
            raw_count += 1
            if raw_count > MAX_RAW_EVENTS:
                raise VmAgentError("VM Agent raw event count exceeds the safety limit")
            if len(line) > MAX_EVENT_LINE_BYTES:
                rejected += 1
                continue
            try:
                value = json.loads(line.decode("utf-8-sig"))
                row = _normalize_event(value)
            except (UnicodeError, json.JSONDecodeError, VmAgentError):
                rejected += 1
                continue
            if row["sequence"] <= previous_sequence:
                rejected += 1
                continue
            previous_sequence = row["sequence"]
            if len(normalized) < MAX_NORMALIZED_EVENTS:
                normalized.append(row)
            else:
                truncated = True
    return normalized, raw_count, rejected, truncated


def _normalize_event(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise VmAgentError("ETW event must be an object")
    unknown = set(value) - _RAW_EVENT_FIELDS
    if unknown:
        raise VmAgentError("ETW event has unknown fields")
    sequence = _bounded_integer(value.get("sequence"), "sequence", 0, MAX_RAW_EVENTS)
    event_id = _bounded_integer(value.get("event_id"), "event_id", 0, 65535)
    category = _required_text(value.get("category"), "category", 32)
    action = _required_text(value.get("action"), "action", 64)
    if category not in _ACTIONS or action not in _ACTIONS[category]:
        raise VmAgentError("ETW event category/action is not supported")
    fields = value.get("fields", {})
    if not isinstance(fields, Mapping):
        raise VmAgentError("ETW event fields must be an object")
    normalized_fields: dict[str, str] = {}
    for index, (key, item) in enumerate(fields.items()):
        if index >= 32:
            break
        if not isinstance(key, str) or not 1 <= len(key) <= 128:
            raise VmAgentError("ETW event field name is invalid")
        normalized_fields[key] = _bounded_text(item, 2048)
    pid = _optional_integer(value.get("pid"), 0xFFFFFFFF)
    tid = _optional_integer(value.get("tid"), 0xFFFFFFFF)
    parent_pid = _optional_integer(value.get("parent_pid"), 0xFFFFFFFF)
    byte_count = _optional_integer(value.get("bytes"), 0x7FFFFFFFFFFFFFFF)
    instruction_pointer = _optional_integer(
        value.get("instruction_pointer"), 0xFFFFFFFFFFFFFFFF
    )
    start_address = _optional_integer(
        value.get("start_address"), 0xFFFFFFFFFFFFFFFF
    )
    module_base = _optional_integer(value.get("module_base"), 0xFFFFFFFFFFFFFFFF)
    module_size = _optional_integer(value.get("module_size"), 0xFFFFFFFFFFFFFFFF)
    module_sha256_value = value.get("module_sha256")
    module_sha256 = (
        ""
        if module_sha256_value in (None, "")
        else _sha256_text(module_sha256_value, "module_sha256")
    )
    if category == "trace" and not instruction_pointer:
        raise VmAgentError("trace event requires instruction_pointer")
    if category == "module" and (not module_base or not module_size or not module_sha256):
        raise VmAgentError(
            "module event requires module_base, module_size and module_sha256"
        )
    if category == "trace" and (not module_base or not module_size or not module_sha256):
        raise VmAgentError(
            "trace event requires module_base, module_size and module_sha256"
        )
    process = _bounded_text(value.get("process"), 512)
    target = _bounded_text(value.get("target"), 4096)
    handle = _bounded_text(value.get("handle"), 128)
    object_type = _bounded_text(value.get("object_type"), 256)
    extra = {
        "ThreadId": str(tid) if tid else "",
        "ParentProcessId": str(parent_pid) if parent_pid else "",
        "Bytes": str(byte_count) if byte_count else "",
        "Status": _bounded_text(value.get("status"), 512),
        "Access": _bounded_text(value.get("access"), 512),
        "Handle": handle,
        "ObjectType": object_type,
        "InstructionPointer": hex(instruction_pointer) if instruction_pointer else "",
        "StartAddress": hex(start_address) if start_address else "",
        "ModuleBase": hex(module_base) if module_base else "",
        "ModuleSize": hex(module_size) if module_size else "",
        "ModuleSha256": module_sha256,
    }
    normalized_fields.update({key: item for key, item in extra.items() if item})
    return {
        "timestamp": _required_text(value.get("timestamp"), "timestamp", 128),
        "sequence": sequence,
        "provider": _required_text(value.get("provider"), "provider", 256),
        "event_id": event_id,
        "category": category,
        "action": action,
        "process": PureWindowsPath(process).name if process else "",
        "pid": pid,
        "tid": tid,
        "target": target,
        "detail": _bounded_text(value.get("detail"), 2048),
        "source": "vm-agent-etw",
        "process_guid": _bounded_text(value.get("process_guid"), 256),
        "parent_process_guid": _bounded_text(value.get("parent_process_guid"), 256),
        "parent_pid": parent_pid,
        "bytes": byte_count,
        "status": extra["Status"],
        "access": extra["Access"],
        "handle": handle,
        "object_type": object_type,
        "instruction_pointer": instruction_pointer,
        "start_address": start_address,
        "module_base": module_base,
        "module_size": module_size,
        "module_sha256": module_sha256,
        "fields": normalized_fields,
    }


def _build_result(
    *,
    session_id: str,
    root: Path,
    profile: VmAgentProfile,
    target_sha256: str,
    duration_seconds: int,
    allow_network: bool,
    request_digest: str,
    attestation: Mapping[str, Any],
    raw_path: Path,
    raw_sha256: str,
    raw_size: int,
    raw_count: int,
    rows: list[dict[str, Any]],
    rejected: int,
    truncated: bool,
    dynamic_anti_debugging: Mapping[str, Any],
) -> dict[str, Any]:
    counts = Counter(str(row["category"]) for row in rows)
    document: dict[str, Any] = {
        "document_type": RESULT_DOCUMENT_TYPE,
        "schema_version": RESULT_SCHEMA_VERSION,
        "backend": "vm-agent-etw",
        "capture_mode": "live",
        "status": "completed",
        "message": (
            "VM Agent ETW 수집 결과와 Adapter Attestation을 검증했습니다."
            + (
                f" 형식이 잘못된 원시 이벤트 {rejected}건은 정규화에서 제외했습니다."
                if rejected
                else ""
            )
        ),
        "session_id": session_id,
        "target_sha256": target_sha256,
        "duration_seconds": duration_seconds,
        "network_enabled": allow_network,
        "run_directory": str(root),
        "request_digest": request_digest,
        "profile": {
            "name": profile.name,
            "profile": profile.profile,
            "snapshot": profile.snapshot,
            "adapter_sha256": profile.adapter_sha256,
            "agent_version": profile.agent_version,
            "agent_sha256": profile.agent_sha256,
        },
        "attestation": dict(attestation),
        "etw": {
            "requested": True,
            "enabled": True,
            "status": "completed_with_rejections" if rejected else "completed",
            "message": "격리 Guest의 VM Agent가 ETW 원시 이벤트를 수집했습니다.",
            "raw_path": str(raw_path),
            "raw_sha256": raw_sha256,
            "raw_size_bytes": raw_size,
            "raw_event_count": raw_count,
            "normalized_event_count": len(rows),
            "rejected_event_count": rejected,
            "truncated": truncated,
            "category_counts": dict(sorted(counts.items())),
        },
        "sysmon": {
            "requested": False,
            "enabled": False,
            "status": "not_requested",
            "message": "VM Agent ETW 실행에서는 Sysmon을 사용하지 않았습니다.",
        },
        "events": rows,
        "processes": [],
        "connections": [],
        "file_changes": [],
        "file_io": [],
        "thread_events": [],
        "trace_events": [],
        "handle_events": [],
        "registry_changes": [],
        "image_loads": [],
        "dns_queries": [],
        "named_pipes": [],
        "process_accesses": [],
        "dynamic_anti_debugging": dict(dynamic_anti_debugging),
        "limitations": [
            "VM Adapter, hypervisor, clean snapshot과 Guest Agent는 외부 신뢰 경계입니다.",
            "Adapter Attestation은 계약상의 진술이며 하드웨어 기반 원격 증명이 아닙니다.",
            "ETW 이벤트는 Guest 안의 대상이 변조하거나 회피할 수 있는 관찰 자료입니다.",
            "File Read/Write·Thread·Handle 이벤트는 관찰 사실이며 악성 행위나 취약점 확정이 아닙니다.",
            "정규화 이벤트는 10,000건으로 제한되며 원시 JSONL의 SHA-256을 별도 보존합니다.",
            *(
                ["허용된 VM 네트워크는 대상 목적지 하나로 제한된다고 증명하지 않습니다."]
                if allow_network
                else []
            ),
        ],
    }
    for row in rows:
        category = row["category"]
        if category == "process" and row["action"] == "process_created":
            document["processes"].append(
                {
                    "timestamp": row["timestamp"],
                    "pid": row["pid"],
                    "parent_pid": row["parent_pid"],
                    "name": row["process"],
                    "image": row["target"],
                    "command_line": row["detail"],
                    "process_guid": row["process_guid"],
                    "parent_process_guid": row["parent_process_guid"],
                    "source": "vm-agent-etw",
                }
            )
        elif category == "file":
            item = {
                "timestamp": row["timestamp"],
                "action": row["action"],
                "path": row["target"],
                "pid": row["pid"],
                "process": row["process"],
                "process_guid": row["process_guid"],
                "bytes": row["bytes"],
                "status": row["status"],
                "source": "vm-agent-etw",
            }
            document["file_io"].append(item)
            if row["action"] == "file_written":
                document["file_changes"].append(item)
        elif category == "thread":
            document["thread_events"].append(
                {
                    "timestamp": row["timestamp"],
                    "action": row["action"],
                    "pid": row["pid"],
                    "tid": row["tid"],
                    "process": row["process"],
                    "process_guid": row["process_guid"],
                    "target": row["target"],
                    "start_address": row["start_address"],
                    "module_base": row["module_base"],
                    "module_size": row["module_size"],
                    "module_sha256": row["module_sha256"],
                    "source": "vm-agent-etw",
                }
            )
        elif category == "module":
            document["image_loads"].append(
                {
                    "timestamp": row["timestamp"],
                    "action": row["action"],
                    "pid": row["pid"],
                    "process": row["process"],
                    "process_guid": row["process_guid"],
                    "path": row["target"],
                    "module_base": row["module_base"],
                    "module_size": row["module_size"],
                    "module_sha256": row["module_sha256"],
                    "source": "vm-agent-etw",
                }
            )
        elif category == "trace":
            document["trace_events"].append(
                {
                    "timestamp": row["timestamp"],
                    "action": row["action"],
                    "pid": row["pid"],
                    "tid": row["tid"],
                    "process": row["process"],
                    "process_guid": row["process_guid"],
                    "instruction_pointer": row["instruction_pointer"],
                    "module_base": row["module_base"],
                    "module_size": row["module_size"],
                    "module_sha256": row["module_sha256"],
                    "source": "vm-agent-etw",
                }
            )
        elif category == "handle":
            document["handle_events"].append(
                {
                    "timestamp": row["timestamp"],
                    "action": row["action"],
                    "pid": row["pid"],
                    "process": row["process"],
                    "process_guid": row["process_guid"],
                    "handle": row["handle"],
                    "object_type": row["object_type"],
                    "target": row["target"],
                    "access": row["access"],
                    "source": "vm-agent-etw",
                }
            )
    for observation_index, row in enumerate(
        dynamic_anti_debugging.get("observations", [])
        if isinstance(dynamic_anti_debugging.get("observations"), list)
        else []
    ):
        if not isinstance(row, Mapping):
            continue
        document["events"].append(
            {
                "timestamp": str(row.get("timestamp") or ""),
                "sequence": int(row.get("sequence") or 0),
                "provider": "Twilight-Guest-AntiDebug-Observer",
                "event_id": 0,
                "category": "anti_debug",
                "action": str(row.get("action") or ""),
                "process": str(row.get("process") or ""),
                "pid": int(row.get("pid") or 0),
                "tid": int(row.get("tid") or 0),
                "process_guid": str(row.get("process_guid") or ""),
                "target": str(row.get("target") or row.get("api") or ""),
                "detail": str(row.get("detail") or row.get("outcome") or ""),
                "source": "guest-anti-debug-observer",
                "fields": {
                    "ObservationIndex": str(observation_index),
                    "Family": str(row.get("family") or ""),
                    "API": str(row.get("api") or ""),
                    "Outcome": str(row.get("outcome") or ""),
                    "Status": str(row.get("status") or ""),
                },
            }
        )
    document["behavior_analysis"] = analyze_dynamic_behavior(document)
    return document


def _validate_immutable_request(path: Path, expected_digest: str) -> None:
    safe = _regular_file(path, max_bytes=MAX_REQUEST_BYTES, label="VM Agent request")
    document = _load_json_object(safe, "VM Agent request")
    recorded = document.pop("request_digest", None)
    if recorded != expected_digest or _canonical_digest(document) != expected_digest:
        raise VmAgentError("VM Agent request changed after launch")


def _status_document(
    status: str,
    message: str,
    *,
    allow_network: bool,
    anti_debug_requested: bool = False,
) -> dict[str, Any]:
    return {
        "document_type": RESULT_DOCUMENT_TYPE,
        "schema_version": RESULT_SCHEMA_VERSION,
        "backend": "vm-agent-etw",
        "capture_mode": "none",
        "status": status,
        "message": message,
        "network_enabled": allow_network,
        "events": [],
        "processes": [],
        "connections": [],
        "file_changes": [],
        "file_io": [],
        "thread_events": [],
        "trace_events": [],
        "handle_events": [],
        "registry_changes": [],
        "image_loads": [],
        "dns_queries": [],
        "named_pipes": [],
        "process_accesses": [],
        "dynamic_anti_debugging": (
            {
                **anti_debug_not_requested(),
                "status": "not_completed",
                "message": "요청한 동적 Anti-Debug 관찰이 완료되지 않았습니다.",
            }
            if anti_debug_requested
            else anti_debug_not_requested()
        ),
        "limitations": [
            "VM Agent가 완료된 수집 결과를 반환하지 않아 동적 행위를 판단하지 않았습니다."
        ],
    }


def _safe_output_file(
    root: Path,
    relative: str,
    max_bytes: int,
    *,
    allow_empty: bool = False,
) -> Path:
    value = Path(relative)
    if value.is_absolute() or ".." in value.parts:
        raise VmAgentError("VM Agent output path must be a relative child path")
    candidate = root / value
    current = root
    for part in value.parts:
        current = current / part
        if current.is_symlink():
            raise VmAgentError("VM Agent output path cannot traverse symbolic links")
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise VmAgentError("VM Agent output path escapes the session") from exc
    return _regular_file(
        candidate,
        max_bytes=max_bytes,
        label="VM Agent output",
        allow_empty=allow_empty,
    )


def _regular_file(
    path: Path,
    *,
    max_bytes: int,
    label: str,
    allow_empty: bool = False,
) -> Path:
    if path.is_symlink():
        raise VmAgentError(f"{label} cannot be a symbolic link")
    try:
        metadata = path.stat()
    except OSError as exc:
        raise VmAgentError(f"{label} is unavailable: {exc}") from exc
    if not stat.S_ISREG(metadata.st_mode):
        raise VmAgentError(f"{label} must be a regular file")
    minimum = 0 if allow_empty else 1
    if not minimum <= metadata.st_size <= max_bytes:
        raise VmAgentError(f"{label} size is outside the safety limit")
    return path


def _load_json_object(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise VmAgentError(f"{label} is invalid JSON: {exc}") from exc
    if not isinstance(value, Mapping):
        raise VmAgentError(f"{label} root must be an object")
    return dict(value)


def _write_json(path: Path, document: Mapping[str, Any]) -> None:
    path.write_text(
        json.dumps(document, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def _write_json_new(path: Path, document: Mapping[str, Any]) -> None:
    with path.open("x", encoding="utf-8") as stream:
        json.dump(document, stream, ensure_ascii=False, indent=2)


def _required_text(
    value: Any,
    field: str,
    maximum: int,
    *,
    allow_empty: bool = False,
) -> str:
    if not isinstance(value, str):
        raise VmAgentError(f"{field} must be text")
    text = value.strip()
    if (not text and not allow_empty) or len(text) > maximum or "\x00" in text:
        raise VmAgentError(f"{field} is invalid")
    return text


def _bounded_text(value: Any, maximum: int) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return str(value).lower()
    if not isinstance(value, (str, int, float)):
        return ""
    return str(value).replace("\x00", "")[:maximum]


def _sha256_text(value: Any, field: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in _HASH_CHARS for character in value)
    ):
        raise VmAgentError(f"{field} must be a lowercase SHA-256 digest")
    return value


def _bounded_integer(value: Any, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise VmAgentError(f"{field} is out of bounds")
    return value


def _optional_integer(value: Any, maximum: int) -> int:
    if value in (None, ""):
        return 0
    return _bounded_integer(value, "integer", 0, maximum)


def _canonical_digest(document: Mapping[str, Any]) -> str:
    payload = json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _adapter_environment() -> dict[str, str]:
    environment = {
        name: os.environ[name] for name in _BASE_ENVIRONMENT if name in os.environ
    }
    environment["TWILIGHT_VM_AGENT_PROTOCOL"] = SCHEMA_VERSION
    return environment


def _run_adapter(
    command: Sequence[str],
    cwd: Path,
    environment: Mapping[str, str],
    timeout_seconds: int,
    cancelled: CancelCheck | None,
) -> tuple[str, int | None]:
    stdout_path = cwd / "adapter-stdout.log"
    stderr_path = cwd / "adapter-stderr.log"
    creationflags = 0
    popen_kwargs: dict[str, Any] = {}
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True
    with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
        process = subprocess.Popen(
            list(command),
            cwd=cwd,
            env=dict(environment),
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            shell=False,
            creationflags=creationflags,
            **popen_kwargs,
        )
        deadline = time.monotonic() + timeout_seconds
        while process.poll() is None:
            if cancelled is not None and cancelled():
                _terminate_process_tree(process)
                return "cancelled", process.poll()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process_tree(process)
                return "timeout", process.poll()
            try:
                process.wait(timeout=min(0.2, remaining))
            except subprocess.TimeoutExpired:
                continue
        return "completed", process.poll()


def _cancel_adapter(
    profile: VmAgentProfile,
    request_path: Path,
    root: Path,
    environment: Mapping[str, str],
) -> None:
    try:
        if _sha256_file(profile.adapter) != profile.adapter_sha256:
            return
    except OSError:
        return
    try:
        subprocess.run(
            [
                str(profile.adapter),
                "cancel",
                "--profile",
                profile.profile,
                "--request",
                str(request_path),
            ],
            cwd=root,
            env=dict(environment),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
            check=False,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _terminate_process_tree(process: subprocess.Popen[Any]) -> None:
    if process.poll() is not None:
        return
    if os.name != "nt":
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
    else:
        try:
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=2,
            )
        except (OSError, subprocess.TimeoutExpired):
            process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        if os.name != "nt":
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                return
        else:
            process.kill()
        process.wait(timeout=2)


def _probe_command(command: Sequence[str], timeout_seconds: int) -> tuple[int, str]:
    completed = subprocess.run(
        list(command),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
        timeout=timeout_seconds,
        shell=False,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_adapter_environment(),
    )
    return completed.returncode, completed.stdout[:8192]


def _probe_version(output: str) -> str | None:
    try:
        value = json.loads(output)
    except json.JSONDecodeError:
        return None
    if not isinstance(value, Mapping):
        return None
    version = value.get("version")
    return str(version)[:128] if isinstance(version, (str, int, float)) else None
