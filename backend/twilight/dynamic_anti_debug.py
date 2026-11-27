from __future__ import annotations

import hashlib
import json
import os
import stat
from collections import Counter, defaultdict
from collections.abc import Mapping
from pathlib import Path
from typing import Any


REQUEST_DOCUMENT_TYPE = "twilight-dynamic-anti-debug-request"
ATTESTATION_DOCUMENT_TYPE = "twilight-dynamic-anti-debug-attestation"
RESULT_DOCUMENT_TYPE = "twilight-dynamic-anti-debug-result"
SCHEMA_VERSION = "1.0"
OBSERVER = "guest-anti-debug-observer"
RAW_RELATIVE_PATH = "output/anti-debug-observations.jsonl"

MAX_REQUEST_BYTES = 1024 * 1024
MAX_ATTESTATION_BYTES = 1024 * 1024
MAX_RAW_BYTES = 16 * 1024 * 1024
MAX_RAW_OBSERVATIONS = 20_000
MAX_NORMALIZED_OBSERVATIONS = 2_000
MAX_LINE_BYTES = 32 * 1024

_HASH_CHARS = frozenset("0123456789abcdef")
_REQUEST_FIELDS = frozenset(
    {
        "document_type",
        "schema_version",
        "session_id",
        "profile",
        "snapshot",
        "target_sha256",
        "duration_seconds",
        "network_mode",
        "observer",
        "target_mode",
        "observation_contract",
        "required_attestation",
        "request_digest",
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
        "observer",
        "observer_started",
        "observer_stopped",
        "raw_observations",
        "message",
    }
)
_RAW_FIELDS = frozenset(
    {
        "sequence",
        "timestamp",
        "action",
        "process",
        "pid",
        "tid",
        "process_guid",
        "api",
        "outcome",
        "status",
        "target",
        "detail",
        "fields",
    }
)

_ACTION_RULES = {
    "debugger_presence_queried": (
        "debugger-presence",
        "Debugger presence state queried",
        "low",
    ),
    "process_debug_information_queried": (
        "native-process-query",
        "Process debug information queried",
        "medium",
    ),
    "thread_hide_requested": (
        "thread-hiding-context",
        "Thread hide-from-debugger requested",
        "medium",
    ),
    "thread_context_queried": (
        "thread-hiding-context",
        "Thread context queried",
        "low",
    ),
    "debug_registers_queried": (
        "hardware-debug-register",
        "Hardware debug registers queried",
        "medium",
    ),
    "debug_output_emitted": (
        "debug-output-exception",
        "Debugger output emitted",
        "low",
    ),
    "exception_raised": (
        "debug-output-exception",
        "Exception raised during observation",
        "low",
    ),
    "breakpoint_instruction_executed": (
        "debug-output-exception",
        "Breakpoint instruction executed",
        "medium",
    ),
    "timing_source_queried": (
        "timing",
        "Timing source queried",
        "low",
    ),
    "debugger_process_enumerated": (
        "environment-enumeration",
        "Debugger process name enumeration observed",
        "medium",
    ),
    "debugger_window_searched": (
        "environment-enumeration",
        "Debugger window search observed",
        "medium",
    ),
    "peb_debug_field_read": (
        "peb-debug-state",
        "PEB debug state field read",
        "medium",
    ),
}

_STATIC_ID_FAMILIES = {
    "import-debugger-presence": "debugger-presence",
    "import-native-process-query": "native-process-query",
    "import-thread-hiding-context": "thread-hiding-context",
    "import-debug-output-exception": "debug-output-exception",
    "import-timing": "timing",
    "import-environment-enumeration": "environment-enumeration",
    "instruction-peb": "peb-debug-state",
    "instruction-debug-register": "hardware-debug-register",
    "instruction-timing": "timing",
    "instruction-exception": "debug-output-exception",
}


class DynamicAntiDebugError(RuntimeError):
    """Raised when guest anti-debug evidence fails its bounded contract."""


def build_request(
    *,
    session_id: str,
    profile: str,
    snapshot: str,
    target_sha256: str,
    duration_seconds: int,
    network_mode: str,
    agent_version: str,
    agent_sha256: str,
) -> dict[str, Any]:
    document: dict[str, Any] = {
        "document_type": REQUEST_DOCUMENT_TYPE,
        "schema_version": SCHEMA_VERSION,
        "session_id": _required_text(session_id, "session_id", 128),
        "profile": _required_text(profile, "profile", 256),
        "snapshot": _required_text(snapshot, "snapshot", 256),
        "target_sha256": _sha256_text(target_sha256, "target_sha256"),
        "duration_seconds": _bounded_integer(
            duration_seconds, "duration_seconds", 5, 300
        ),
        "network_mode": _network_mode(network_mode),
        "observer": OBSERVER,
        "target_mode": "staged_copy",
        "observation_contract": {
            "actions": sorted(_ACTION_RULES),
            "max_raw_observations": MAX_RAW_OBSERVATIONS,
            "max_raw_bytes": MAX_RAW_BYTES,
            "max_normalized_observations": MAX_NORMALIZED_OBSERVATIONS,
        },
        "required_attestation": {
            "snapshot_restored": True,
            "original_target_mounted": False,
            "network_mode": network_mode,
            "target_sha256": target_sha256,
            "agent_version": agent_version,
            "agent_sha256": agent_sha256,
            "observer": OBSERVER,
            "observer_started": True,
            "observer_stopped": True,
        },
    }
    document["request_digest"] = canonical_digest(document)
    return document


def validate_immutable_request(path: Path, expected_digest: str) -> dict[str, Any]:
    document = _load_json_object(
        _regular_file(
            path,
            max_bytes=MAX_REQUEST_BYTES,
            label="dynamic anti-debug request",
        ),
        "dynamic anti-debug request",
    )
    if set(document) != _REQUEST_FIELDS:
        raise DynamicAntiDebugError(
            "dynamic anti-debug request fields changed after launch"
        )
    recorded = document.pop("request_digest", None)
    if recorded != expected_digest or canonical_digest(document) != expected_digest:
        raise DynamicAntiDebugError(
            "dynamic anti-debug request changed after launch"
        )
    return document


def load_attestation(
    path: Path,
    *,
    root: Path,
    request_digest: str,
    profile: str,
    snapshot: str,
    target_sha256: str,
    network_mode: str,
    agent_version: str,
    agent_sha256: str,
) -> dict[str, Any]:
    safe = safe_session_file(
        root,
        path.relative_to(root).as_posix(),
        MAX_ATTESTATION_BYTES,
    )
    document = _load_json_object(safe, "dynamic anti-debug attestation")
    unknown = set(document) - _ATTESTATION_FIELDS
    missing = _ATTESTATION_FIELDS - set(document)
    if unknown or missing:
        raise DynamicAntiDebugError(
            "dynamic anti-debug attestation fields are invalid"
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
        "profile": profile,
        "snapshot": snapshot,
        "agent_version": agent_version,
        "agent_sha256": agent_sha256,
        "observer": OBSERVER,
        "observer_started": True,
        "observer_stopped": True,
    }
    for field, expected_value in expected.items():
        if document.get(field) != expected_value:
            raise DynamicAntiDebugError(
                f"dynamic anti-debug attestation field {field} does not match"
            )
    exit_code = document.get("target_exit_code")
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        raise DynamicAntiDebugError(
            "dynamic anti-debug target_exit_code must be an integer"
        )
    _required_text(document.get("message"), "message", 2048, allow_empty=True)
    raw = document.get("raw_observations")
    if not isinstance(raw, Mapping) or set(raw) != {
        "path",
        "sha256",
        "size_bytes",
        "observation_count",
    }:
        raise DynamicAntiDebugError(
            "dynamic anti-debug raw_observations contract is invalid"
        )
    if raw.get("path") != RAW_RELATIVE_PATH:
        raise DynamicAntiDebugError(
            f"dynamic anti-debug raw path must be {RAW_RELATIVE_PATH}"
        )
    _sha256_text(raw.get("sha256"), "raw_observations.sha256")
    _bounded_integer(raw.get("size_bytes"), "raw size", 0, MAX_RAW_BYTES)
    _bounded_integer(
        raw.get("observation_count"),
        "raw observation count",
        0,
        MAX_RAW_OBSERVATIONS,
    )
    document["raw_observations"] = dict(raw)
    return dict(document)


def load_and_analyze(
    *,
    root: Path,
    request_path: Path,
    request_digest: str,
    attestation_path: Path,
    session_id: str,
    profile: str,
    snapshot: str,
    target_sha256: str,
    network_mode: str,
    agent_version: str,
    agent_sha256: str,
    static_anti_debugging: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    validate_immutable_request(request_path, request_digest)
    attestation = load_attestation(
        attestation_path,
        root=root,
        request_digest=request_digest,
        profile=profile,
        snapshot=snapshot,
        target_sha256=target_sha256,
        network_mode=network_mode,
        agent_version=agent_version,
        agent_sha256=agent_sha256,
    )
    raw_path = safe_session_file(
        root,
        RAW_RELATIVE_PATH,
        MAX_RAW_BYTES,
        allow_empty=True,
    )
    raw_size = raw_path.stat().st_size
    raw_sha256 = sha256_file(raw_path)
    raw_contract = attestation["raw_observations"]
    if raw_contract.get("sha256") != raw_sha256:
        raise DynamicAntiDebugError(
            "dynamic anti-debug raw SHA-256 does not match attestation"
        )
    if raw_contract.get("size_bytes") != raw_size:
        raise DynamicAntiDebugError(
            "dynamic anti-debug raw size does not match attestation"
        )
    rows, raw_count, rejected, truncated = _load_observations(raw_path)
    if raw_contract.get("observation_count") != raw_count:
        raise DynamicAntiDebugError(
            "dynamic anti-debug raw count does not match attestation"
        )
    result = _build_result(
        session_id=session_id,
        request_digest=request_digest,
        target_sha256=target_sha256,
        raw_path=raw_path,
        raw_sha256=raw_sha256,
        raw_size=raw_size,
        raw_count=raw_count,
        rows=rows,
        rejected=rejected,
        truncated=truncated,
        attestation=attestation,
    )
    result["correlation"] = correlate_static_runtime(
        static_anti_debugging,
        result,
    )
    return result


def correlate_static_runtime(
    static_anti_debugging: Mapping[str, Any] | None,
    runtime: Mapping[str, Any],
) -> dict[str, Any]:
    static_by_family: dict[str, list[str]] = defaultdict(list)
    if isinstance(static_anti_debugging, Mapping):
        indicators = static_anti_debugging.get("indicators")
        if isinstance(indicators, list):
            for row in indicators[:500]:
                if not isinstance(row, Mapping):
                    continue
                indicator_id = _bounded_text(row.get("id"), 128)
                family = _STATIC_ID_FAMILIES.get(indicator_id)
                if family:
                    static_by_family[family].append(indicator_id)
    runtime_families = {
        _bounded_text(row.get("family"), 128)
        for row in _mapping_rows(runtime.get("findings"), 100)
        if _bounded_text(row.get("family"), 128)
    }
    static_families = set(static_by_family)
    matched = sorted(static_families & runtime_families)
    runtime_only = sorted(runtime_families - static_families)
    static_only = sorted(static_families - runtime_families)
    rows = [
        {
            "family": family,
            "static_indicator_ids": sorted(set(static_by_family[family])),
            "runtime_finding_ids": [
                _bounded_text(row.get("id"), 128)
                for row in _mapping_rows(runtime.get("findings"), 100)
                if row.get("family") == family
            ],
            "interpretation": (
                "같은 기법군의 정적 후보와 Guest 관찰이 모두 존재합니다. "
                "목적·우회 성공·악성을 확정하지 않습니다."
            ),
        }
        for family in matched
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "status": (
            "same-family-observed"
            if matched
            else "runtime-only"
            if runtime_only
            else "static-only"
            if static_only
            else "no-indicator"
        ),
        "matched_family_count": len(matched),
        "runtime_only_family_count": len(runtime_only),
        "static_only_family_count": len(static_only),
        "matches": rows,
        "runtime_only_families": runtime_only,
        "static_only_families": static_only,
        "boundary": (
            "상관은 같은 기법군의 독립 정적·동적 근거 존재만 뜻하며 API 호출 인과, "
            "Debugger 탐지 성공, 악성 의도 또는 안전성을 판정하지 않습니다."
        ),
    }


def not_requested_result() -> dict[str, Any]:
    return {
        "document_type": RESULT_DOCUMENT_TYPE,
        "schema_version": SCHEMA_VERSION,
        "status": "not_requested",
        "message": "별도 동적 Anti-Debug 관찰을 요청하지 않았습니다.",
        "assessment": "not_observed",
        "observation_count": 0,
        "rejected_observation_count": 0,
        "observations": [],
        "findings": [],
        "limitations": [
            "관찰을 요청하지 않았으므로 런타임 Anti-Debug 동작을 판단하지 않았습니다."
        ],
    }


def canonical_digest(document: Mapping[str, Any]) -> str:
    payload = json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def safe_session_file(
    root: Path,
    relative: str,
    max_bytes: int,
    *,
    allow_empty: bool = False,
) -> Path:
    value = Path(relative)
    if value.is_absolute() or not value.parts or ".." in value.parts:
        raise DynamicAntiDebugError(
            "dynamic anti-debug path must be a relative child path"
        )
    candidate = root / value
    current = root
    for part in value.parts:
        current = current / part
        if current.is_symlink():
            raise DynamicAntiDebugError(
                "dynamic anti-debug path cannot traverse symbolic links"
            )
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise DynamicAntiDebugError(
            "dynamic anti-debug path escapes the session"
        ) from exc
    return _regular_file(
        candidate,
        max_bytes=max_bytes,
        label="dynamic anti-debug file",
        allow_empty=allow_empty,
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_observations(
    path: Path,
) -> tuple[list[dict[str, Any]], int, int, bool]:
    normalized: list[dict[str, Any]] = []
    raw_count = 0
    rejected = 0
    truncated = False
    previous_sequence = -1
    with path.open("rb") as stream:
        for line in stream:
            raw_count += 1
            if raw_count > MAX_RAW_OBSERVATIONS:
                raise DynamicAntiDebugError(
                    "dynamic anti-debug raw count exceeds the safety limit"
                )
            if len(line) > MAX_LINE_BYTES:
                rejected += 1
                continue
            try:
                value = json.loads(line.decode("utf-8-sig"))
                row = _normalize_observation(value)
            except (
                UnicodeError,
                json.JSONDecodeError,
                DynamicAntiDebugError,
            ):
                rejected += 1
                continue
            if row["sequence"] <= previous_sequence:
                rejected += 1
                continue
            previous_sequence = row["sequence"]
            if len(normalized) < MAX_NORMALIZED_OBSERVATIONS:
                normalized.append(row)
            else:
                truncated = True
    return normalized, raw_count, rejected, truncated


def _normalize_observation(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) - _RAW_FIELDS:
        raise DynamicAntiDebugError(
            "dynamic anti-debug observation fields are invalid"
        )
    sequence = _bounded_integer(
        value.get("sequence"), "sequence", 0, MAX_RAW_OBSERVATIONS
    )
    action = _required_text(value.get("action"), "action", 128)
    rule = _ACTION_RULES.get(action)
    if rule is None:
        raise DynamicAntiDebugError(
            "dynamic anti-debug observation action is unsupported"
        )
    fields = value.get("fields", {})
    if not isinstance(fields, Mapping):
        raise DynamicAntiDebugError(
            "dynamic anti-debug observation fields must be an object"
        )
    bounded_fields: dict[str, str] = {}
    for index, (key, item) in enumerate(fields.items()):
        if index >= 32:
            break
        if not isinstance(key, str) or not 1 <= len(key) <= 128:
            raise DynamicAntiDebugError(
                "dynamic anti-debug field name is invalid"
            )
        bounded_fields[key] = _bounded_text(item, 2048)
    family, title, confidence = rule
    return {
        "sequence": sequence,
        "timestamp": _required_text(value.get("timestamp"), "timestamp", 128),
        "action": action,
        "family": family,
        "title": title,
        "confidence": confidence,
        "process": _bounded_text(value.get("process"), 512),
        "pid": _optional_integer(value.get("pid"), 0xFFFFFFFF),
        "tid": _optional_integer(value.get("tid"), 0xFFFFFFFF),
        "process_guid": _bounded_text(value.get("process_guid"), 256),
        "api": _bounded_text(value.get("api"), 512),
        "outcome": _bounded_text(value.get("outcome"), 256),
        "status": _bounded_text(value.get("status"), 512),
        "target": _bounded_text(value.get("target"), 4096),
        "detail": _bounded_text(value.get("detail"), 2048),
        "fields": bounded_fields,
        "source": OBSERVER,
    }


def _build_result(
    *,
    session_id: str,
    request_digest: str,
    target_sha256: str,
    raw_path: Path,
    raw_sha256: str,
    raw_size: int,
    raw_count: int,
    rows: list[dict[str, Any]],
    rejected: int,
    truncated: bool,
    attestation: Mapping[str, Any],
) -> dict[str, Any]:
    by_family: dict[str, list[tuple[int, dict[str, Any]]]] = defaultdict(list)
    for index, row in enumerate(rows):
        by_family[row["family"]].append((index, row))
    findings: list[dict[str, Any]] = []
    for number, family in enumerate(sorted(by_family), start=1):
        related = by_family[family]
        confidences = {row["confidence"] for _, row in related}
        confidence = "medium" if "medium" in confidences else "low"
        findings.append(
            {
                "id": f"dynamic-anti-debug-{number:03d}",
                "family": family,
                "technique_id": "T1622",
                "technique_name": "Debugger Evasion",
                "confidence": confidence,
                "observation_count": len(related),
                "observation_indexes": [index for index, _ in related],
                "actions": sorted({row["action"] for _, row in related}),
                "evidence": [
                    _observation_evidence(row) for _, row in related[:16]
                ],
                "interpretation": (
                    "Guest Observer가 Anti-Debug 관련 동작군을 기록했습니다. "
                    "탐지 성공·우회 효과·악성 의도는 확정하지 않습니다."
                ),
            }
        )
    assessment = (
        "strong-observation"
        if len(by_family) >= 2
        or any(row["confidence"] == "medium" for row in findings)
        else "moderate-observation"
        if rows
        else "no-runtime-observation"
    )
    return {
        "document_type": RESULT_DOCUMENT_TYPE,
        "schema_version": SCHEMA_VERSION,
        "status": "completed",
        "message": (
            "격리 Guest의 동적 Anti-Debug 관찰 결과를 검증했습니다."
            + (
                f" 형식이 잘못된 원시 관찰 {rejected}건은 정규화에서 제외했습니다."
                if rejected
                else ""
            )
        ),
        "session_id": session_id,
        "request_digest": request_digest,
        "target_sha256": target_sha256,
        "observer": OBSERVER,
        "assessment": assessment,
        "raw_path": str(raw_path),
        "raw_sha256": raw_sha256,
        "raw_size_bytes": raw_size,
        "raw_observation_count": raw_count,
        "observation_count": len(rows),
        "rejected_observation_count": rejected,
        "truncated": truncated,
        "family_counts": dict(
            sorted(Counter(row["family"] for row in rows).items())
        ),
        "observations": rows,
        "findings": findings,
        "attestation": dict(attestation),
        "limitations": [
            "Guest Observer와 Adapter 보고는 외부 신뢰 경계이며 하드웨어 기반 원격 증명이 아닙니다.",
            "Observer 자체가 Timing, Exception 처리와 대상 행위를 바꿀 수 있습니다.",
            "관련 API·PEB·Thread·Exception 관찰은 Debugger 탐지 성공이나 우회 효과를 뜻하지 않습니다.",
            "정적·동적 같은 기법군 상관은 인과관계, 악성 의도 또는 안전성을 확정하지 않습니다.",
            "정규화 관찰은 2,000건으로 제한되며 원시 JSONL SHA-256을 별도 보존합니다.",
            "관찰이 없다는 사실은 Anti-Debug 동작이 없거나 대상이 안전하다는 뜻이 아닙니다.",
        ],
    }


def _observation_evidence(row: Mapping[str, Any]) -> str:
    parts = [
        _bounded_text(row.get("timestamp"), 128),
        _bounded_text(row.get("action"), 128),
    ]
    for key in ("api", "target", "outcome", "status"):
        value = _bounded_text(row.get(key), 512)
        if value:
            parts.append(f"{key}={value}")
    return " · ".join(part for part in parts if part)[:2048]


def _regular_file(
    path: Path,
    *,
    max_bytes: int,
    label: str,
    allow_empty: bool = False,
) -> Path:
    if path.is_symlink():
        raise DynamicAntiDebugError(f"{label} cannot be a symbolic link")
    try:
        metadata = path.stat()
    except OSError as exc:
        raise DynamicAntiDebugError(f"{label} is unavailable: {exc}") from exc
    if not stat.S_ISREG(metadata.st_mode):
        raise DynamicAntiDebugError(f"{label} must be a regular file")
    minimum = 0 if allow_empty else 1
    if not minimum <= metadata.st_size <= max_bytes:
        raise DynamicAntiDebugError(f"{label} size is outside the safety limit")
    return path


def _load_json_object(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise DynamicAntiDebugError(f"{label} is invalid JSON: {exc}") from exc
    if not isinstance(value, Mapping):
        raise DynamicAntiDebugError(f"{label} root must be an object")
    return dict(value)


def _mapping_rows(value: Any, maximum: int) -> list[Mapping[str, Any]]:
    if not isinstance(value, list):
        return []
    return [row for row in value[:maximum] if isinstance(row, Mapping)]


def _required_text(
    value: Any,
    field: str,
    maximum: int,
    *,
    allow_empty: bool = False,
) -> str:
    if not isinstance(value, str):
        raise DynamicAntiDebugError(f"{field} must be text")
    text = value.strip()
    if (not text and not allow_empty) or len(text) > maximum or "\x00" in text:
        raise DynamicAntiDebugError(f"{field} is invalid")
    return text


def _bounded_text(value: Any, maximum: int) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return str(value).lower()
    if not isinstance(value, (str, int, float)):
        return ""
    return str(value).replace("\x00", "")[:maximum]


def _bounded_integer(
    value: Any,
    field: str,
    minimum: int,
    maximum: int,
) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not minimum <= value <= maximum
    ):
        raise DynamicAntiDebugError(f"{field} is out of bounds")
    return value


def _optional_integer(value: Any, maximum: int) -> int:
    if value in (None, ""):
        return 0
    return _bounded_integer(value, "integer", 0, maximum)


def _sha256_text(value: Any, field: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in _HASH_CHARS for character in value)
    ):
        raise DynamicAntiDebugError(
            f"{field} must be a lowercase SHA-256 digest"
        )
    return value


def _network_mode(value: Any) -> str:
    if value not in {"disabled", "enabled_by_request"}:
        raise DynamicAntiDebugError("network_mode is invalid")
    return str(value)


def write_json_new(path: Path, document: Mapping[str, Any]) -> None:
    with path.open("x", encoding="utf-8") as stream:
        json.dump(document, stream, ensure_ascii=False, indent=2)
