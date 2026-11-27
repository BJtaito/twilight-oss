from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit, urlunsplit

from twilight import __version__


DOCUMENT_TYPE = "twilight-recovery-report"
MAX_HISTORY_SCAN = 500
MAX_MESSAGE_LENGTH = 4_000

_CATEGORY_DETAILS: dict[str, dict[str, object]] = {
    "cancelled": {
        "title": "사용자가 분석을 취소했습니다.",
        "retryable": True,
        "actions": (
            "작업공간의 기존 산출물을 먼저 확인하세요.",
            "필요한 옵션만 다시 선택한 뒤 사용자가 직접 분석을 시작하세요.",
        ),
    },
    "target_missing": {
        "title": "분석 대상을 찾거나 읽을 수 없습니다.",
        "retryable": True,
        "actions": (
            "파일이 이동·삭제되지 않았는지와 현재 경로를 확인하세요.",
            "외장 드라이브나 네트워크 드라이브라면 다시 연결한 뒤 새 경로를 선택하세요.",
            "대상 파일을 실행하지 말고 읽기 권한만 확인하세요.",
        ),
    },
    "permission_denied": {
        "title": "Windows 권한 또는 보안 정책이 접근을 차단했습니다.",
        "retryable": True,
        "actions": (
            "대상과 작업공간의 읽기·쓰기 권한을 확인하세요.",
            "Windows 보안, 랜섬웨어 방지 또는 조직 정책의 차단 기록을 확인하세요.",
            "관리자 실행은 필요한 이유를 확인한 경우에만 사용하세요.",
        ),
    },
    "workspace_unavailable": {
        "title": "작업공간에 결과를 안전하게 기록할 수 없습니다.",
        "retryable": True,
        "actions": (
            "작업공간이 존재하는 로컬 폴더인지와 남은 용량을 확인하세요.",
            "읽기 전용·동기화 충돌·긴 경로 문제를 확인하세요.",
            "기존 작업공간을 삭제하지 말고 새 빈 작업공간을 선택해 다시 시도하세요.",
        ),
    },
    "scope_blocked": {
        "title": "승인 또는 허가 범위가 부족해 능동 작업이 차단됐습니다.",
        "retryable": True,
        "actions": (
            "대상이 소유·허가 범위인지 먼저 확인하세요.",
            "필요한 Network·Dynamic·Plugin 승인은 각각 별도로 검토하세요.",
            "승인을 자동으로 넓히지 말고 읽기 전용 Quick Triage부터 실행하세요.",
        ),
    },
    "network_failed": {
        "title": "승인된 네트워크 요청을 완료하지 못했습니다.",
        "retryable": True,
        "actions": (
            "DNS, Proxy, VPN, TLS 인증서와 대상 응답 상태를 확인하세요.",
            "URL의 인증정보와 민감한 Query를 진단 보고서에 붙이지 마세요.",
            "재시도 전에 Redirect와 Private Target 허용 범위를 다시 확인하세요.",
        ),
    },
    "plugin_configuration": {
        "title": "선택한 플러그인 설정 또는 Manifest를 사용할 수 없습니다.",
        "retryable": True,
        "actions": (
            "도구 관리에서 설치 상태와 무결성을 다시 확인하세요.",
            "문제가 있는 플러그인을 선택 해제하고 내장 Quick Triage를 먼저 실행하세요.",
            "원본 stdout·stderr는 해당 run 폴더에서 확인하되 공개 공유 전 검토하세요.",
        ),
    },
    "tool_unavailable": {
        "title": "요청한 외부 도구 또는 Windows 기능을 사용할 수 없습니다.",
        "retryable": True,
        "actions": (
            "TWILIGHT doctor와 도구 관리에서 설치·버전 상태를 확인하세요.",
            "Ghidra·Sandbox·Sysmon 같은 선택 기능을 끄고 내장 분석으로 계속할 수 있습니다.",
            "외부 도구를 임의 경로에서 다운로드하거나 실행하지 마세요.",
        ),
    },
    "invalid_request": {
        "title": "분석 설정 값이 유효하지 않습니다.",
        "retryable": True,
        "actions": (
            "화면에 표시된 옵션 범위와 승인 조합을 확인하세요.",
            "기본값으로 되돌린 뒤 필요한 옵션을 하나씩 추가하세요.",
        ),
    },
    "internal_error": {
        "title": "예상하지 못한 내부 오류로 분석이 중단됐습니다.",
        "retryable": False,
        "actions": (
            "Recovery JSON과 같은 시각의 작업공간 이력을 보존하세요.",
            "민감한 원본 파일·PCAP·환경변수는 공개 이슈에 첨부하지 마세요.",
            "같은 입력을 반복 실행하기 전에 오류 지문과 마지막 단계를 확인하세요.",
        ),
    },
}


def build_failure_record(
    *,
    status: str,
    summary: str,
    error_type: str = "",
    stage: str = "",
    progress_percent: int | None = None,
) -> dict[str, object]:
    if status not in {"failed", "cancelled"}:
        raise ValueError("recovery status must be failed or cancelled")

    message = _bounded_text(summary)
    category = (
        "cancelled"
        if status == "cancelled"
        else _classify_failure(error_type=error_type, message=message, stage=stage)
    )
    details = _CATEGORY_DETAILS[category]
    progress = _bounded_progress(progress_percent)
    fingerprint_source = "\0".join(
        (
            category,
            error_type.casefold().strip(),
            _normalize_message(message),
            stage.casefold().strip(),
        )
    )
    return {
        "schema_version": "1.0",
        "status": status,
        "category": category,
        "title": details["title"],
        "message": message,
        "error_type": error_type.strip() or None,
        "stage": _bounded_text(stage, maximum=500),
        "progress_percent": progress,
        "retryable": bool(details["retryable"]),
        "actions": list(details["actions"]),
        "fingerprint": hashlib.sha256(
            fingerprint_source.encode("utf-8", errors="replace")
        ).hexdigest()[:16],
        "boundary": (
            "이 분류는 오류 유형과 메시지에 기반한 복구 안내이며 원인 확정이 아닙니다. "
            "TWILIGHT는 자동 재실행, 권한 상승, 승인 확대 또는 파일 수정을 수행하지 않습니다."
        ),
    }


def build_recovery_report(
    workspace: str | os.PathLike[str], *, limit: int = 100
) -> dict[str, object]:
    root = Path(workspace).expanduser().resolve()
    history_root = root / "history"
    entries: list[dict[str, object]] = []
    invalid_history = 0
    scanned = 0
    entry_limit = max(0, min(MAX_HISTORY_SCAN, int(limit)))

    if history_root.is_dir():
        paths = sorted(history_root.glob("*.json"), reverse=True)
        for path in paths[:MAX_HISTORY_SCAN]:
            scanned += 1
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError, RecursionError):
                invalid_history += 1
                continue
            if not isinstance(document, dict):
                invalid_history += 1
                continue
            status = document.get("status")
            if status not in ("completed", "failed", "cancelled"):
                invalid_history += 1
                continue
            if status == "completed":
                continue
            if entry_limit == 0:
                continue
            entries.append(_recovery_entry(document, root))
            if len(entries) >= entry_limit:
                break

    category_counts = Counter(str(row["category"]) for row in entries)
    status_counts = Counter(str(row["status"]) for row in entries)
    temporary_files = _temporary_inventory(root)
    return {
        "schema_version": "1.0",
        "document_type": DOCUMENT_TYPE,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "workspace": {
            "display": _redact_path(root, workspace_root=root),
            "exists": root.exists(),
            "is_directory": root.is_dir(),
            "history_exists": history_root.is_dir(),
            "history_scanned": scanned,
            "invalid_history": invalid_history,
            "incomplete_temporary_files": len(temporary_files),
            "temporary_file_locations": temporary_files,
        },
        "counts": {
            "total": len(entries),
            "failed": status_counts.get("failed", 0),
            "cancelled": status_counts.get("cancelled", 0),
            "categories": dict(sorted(category_counts.items())),
        },
        "entries": entries,
        "runtime": {
            "twilight_version": __version__,
            "python_version": platform.python_version(),
            "platform": platform.system() or sys.platform,
            "platform_release": platform.release(),
            "architecture": platform.machine(),
        },
        "privacy": {
            "redacted": True,
            "note": (
                "사용자 홈·임시 폴더·작업공간 경로와 URL 인증정보·Query·Fragment를 "
                "가렸습니다. 원본 파일, PCAP, Plugin stdout·stderr와 환경변수는 포함하지 않습니다."
            ),
        },
        "boundary": (
            "이 문서는 실패·취소 이력의 복구 안내입니다. 파일을 실행·복사·삭제·수정하지 않고, "
            "권한·Network·Active Plugin·Sandbox 승인을 자동으로 변경하지 않습니다."
        ),
    }


def write_recovery_json(
    document: Mapping[str, object], destination: str | os.PathLike[str]
) -> Path:
    path = Path(destination).expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(dict(document), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    os.replace(temporary, path)
    return path


def _recovery_entry(
    document: Mapping[str, Any], workspace_root: Path
) -> dict[str, object]:
    status = str(document.get("status") or "failed")
    summary = _bounded_text(str(document.get("summary") or ""))
    failure = document.get("failure")
    if not isinstance(failure, Mapping):
        failure = build_failure_record(status=status, summary=summary)
    else:
        failure = _normalized_failure(failure, status=status, summary=summary)

    request = document.get("request")
    request = request if isinstance(request, Mapping) else {}
    return {
        "id": str(document.get("id") or ""),
        "created_at": str(document.get("created_at") or ""),
        "status": status,
        "category": failure["category"],
        "title": failure["title"],
        "message": _redact_text(str(failure["message"]), workspace_root),
        "error_type": failure["error_type"],
        "stage": failure["stage"],
        "progress_percent": failure["progress_percent"],
        "retryable": failure["retryable"],
        "actions": list(failure["actions"]),
        "fingerprint": failure["fingerprint"],
        "target": _redact_target(str(document.get("target") or ""), workspace_root),
        "requested_options": _safe_request_options(request),
        "boundary": failure["boundary"],
    }


def _normalized_failure(
    failure: Mapping[str, Any], *, status: str, summary: str
) -> dict[str, object]:
    rebuilt = build_failure_record(
        status=status,
        summary=str(failure.get("message") or summary),
        error_type=str(failure.get("error_type") or ""),
        stage=str(failure.get("stage") or ""),
        progress_percent=failure.get("progress_percent"),
    )
    actions = failure.get("actions")
    if isinstance(actions, list) and all(isinstance(item, str) for item in actions):
        rebuilt["actions"] = [_bounded_text(item, maximum=1_000) for item in actions[:10]]
    return rebuilt


def _classify_failure(*, error_type: str, message: str, stage: str) -> str:
    folded = " ".join((error_type, message, stage)).casefold()
    if error_type in {"FileNotFoundError", "NotADirectoryError"} or any(
        token in folded
        for token in (
            "no such file",
            "cannot find the file",
            "cannot find the path",
            "대상을 찾",
            "파일을 찾",
            "경로를 찾",
        )
    ):
        return "target_missing"
    if error_type == "PermissionError" or any(
        token in folded
        for token in ("permission denied", "access is denied", "권한", "access denied")
    ):
        return "permission_denied"
    if any(
        token in folded
        for token in (
            "workspace",
            "workspaces",
            "작업공간",
            "disk full",
            "no space left",
            "read-only file system",
        )
    ):
        return "workspace_unavailable"
    if error_type == "WebScopeError" or any(
        token in folded
        for token in (
            "approve_network",
            "approve-risk",
            "approval",
            "scope",
            "private target",
            "승인",
            "허가 범위",
        )
    ):
        return "scope_blocked"
    if error_type == "WebFetchError" or any(
        token in folded
        for token in (
            "dns",
            "ssl",
            "tls",
            "proxy",
            "connection",
            "timed out",
            "timeout",
            "network",
            "네트워크",
        )
    ):
        return "network_failed"
    if error_type == "PluginManifestError" or any(
        token in folded for token in ("plugin manifest", "manifest", "플러그인")
    ):
        return "plugin_configuration"
    if any(
        token in folded
        for token in (
            "ghidra",
            "sandbox",
            "sysmon",
            "executable",
            "not installed",
            "unavailable",
            "외부 도구",
        )
    ):
        return "tool_unavailable"
    if error_type in {"ValueError", "KeyError"}:
        return "invalid_request"
    return "internal_error"


def _temporary_inventory(root: Path) -> list[str]:
    rows: list[str] = []
    for name in ("history", "runs", "dynamic", "cases", "reports", "exports"):
        directory = root / name
        if not directory.is_dir():
            continue
        try:
            candidates = directory.rglob("*.tmp")
            for path in candidates:
                if not path.is_file():
                    continue
                rows.append(_redact_path(path, workspace_root=root))
                if len(rows) >= 100:
                    return rows
        except OSError:
            continue
    return rows


def _safe_request_options(request: Mapping[str, Any]) -> dict[str, object]:
    allowed = (
        "require_native",
        "map_site",
        "with_recommended",
        "verify_authenticode_offline",
        "approve_authenticode_trust",
        "check_authenticode_revocation_online",
        "approve_authenticode_network",
        "decompile_with_ghidra",
        "dynamic_sandbox",
        "dynamic_vm_agent",
        "approve_dynamic_execution",
        "dynamic_anti_debug_observation",
        "approve_dynamic_anti_debug_observation",
        "dynamic_allow_network",
        "dynamic_use_sysmon",
        "approve_network",
        "allow_private_target",
        "approve_risk",
        "approve_isolated_execution",
    )
    result = {key: bool(request[key]) for key in allowed if key in request}
    plugins = request.get("plugin_ids")
    if isinstance(plugins, (list, tuple)):
        result["plugin_count"] = sum(isinstance(item, str) for item in plugins)
    for key in ("policy_digest", "run_configuration_digest"):
        value = request.get(key)
        if isinstance(value, str) and len(value) == 64:
            result[key] = value
    if request.get("replay_requires_fresh_approval") is True:
        result["replay_requires_fresh_approval"] = True
    policy = request.get("analysis_policy")
    if isinstance(policy, Mapping):
        name = policy.get("name")
        if isinstance(name, str):
            result["policy_name"] = _bounded_text(name, maximum=64)
    return result


def _redact_target(value: str, workspace_root: Path) -> str:
    if not value:
        return ""
    parsed = urlsplit(value)
    if parsed.scheme.casefold() in {"http", "https"} and parsed.netloc:
        hostname = parsed.hostname or ""
        try:
            parsed_port = parsed.port
        except ValueError:
            parsed_port = None
        port = f":{parsed_port}" if parsed_port is not None else ""
        path = parsed.path or "/"
        return urlunsplit((parsed.scheme, f"{hostname}{port}", path, "", ""))
    return _redact_path(Path(value).expanduser(), workspace_root=workspace_root)


def _redact_text(value: str, workspace_root: Path) -> str:
    result = _bounded_text(value)
    replacements: list[tuple[str, str]] = [
        (os.environ.get("TEMP", ""), "%TEMP%"),
        (os.environ.get("TMP", ""), "%TEMP%"),
        (str(workspace_root), "%WORKSPACE%"),
        (str(Path.home()), "%USERPROFILE%"),
    ]
    for raw, replacement in replacements:
        if raw:
            result = re.sub(re.escape(raw), replacement, result, flags=re.IGNORECASE)
    result = re.sub(
        r"https?://[^\s\"'<>]+",
        lambda match: _redact_target(match.group(0), workspace_root),
        result,
        flags=re.IGNORECASE,
    )
    result = re.sub(
        r"\b(api[-_ ]?key|token|password|passwd|secret|authorization)"
        r"\s*[:=]\s*[^\s,;]+",
        lambda match: f"{match.group(1)}=<redacted>",
        result,
        flags=re.IGNORECASE,
    )
    return result


def _redact_path(path: Path, *, workspace_root: Path) -> str:
    raw = str(path)
    candidates = (
        (str(workspace_root), "%WORKSPACE%"),
        (str(Path.home()), "%USERPROFILE%"),
        (os.environ.get("TEMP", ""), "%TEMP%"),
        (os.environ.get("TMP", ""), "%TEMP%"),
    )
    for prefix, replacement in candidates:
        if not prefix:
            continue
        try:
            relative = Path(raw).resolve(strict=False).relative_to(
                Path(prefix).resolve(strict=False)
            )
        except (OSError, ValueError):
            continue
        suffix = str(relative)
        return replacement if suffix in {"", "."} else str(Path(replacement) / relative)
    return Path(raw).name or raw


def _bounded_text(value: object, *, maximum: int = MAX_MESSAGE_LENGTH) -> str:
    text = str(value or "").replace("\x00", "").strip()
    return text if len(text) <= maximum else text[:maximum] + "…"


def _bounded_progress(value: object) -> int | None:
    if value is None:
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return max(0, min(100, number))


def _normalize_message(value: str) -> str:
    folded = value.casefold()
    folded = re.sub(r"[0-9a-f]{16,}", "<hex>", folded)
    folded = re.sub(r"\b\d+\b", "<n>", folded)
    folded = re.sub(r"\s+", " ", folded)
    return folded[:1_000]
