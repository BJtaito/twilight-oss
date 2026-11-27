from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit


CASE_INTEGRITY_SCHEMA_VERSION = "1.0"
CASE_INTEGRITY_DOCUMENT_TYPE = "twilight-case-integrity-report"
MAX_ARTIFACTS_PER_ANALYSIS = 512
HASH_CHUNK_BYTES = 1024 * 1024
_SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
_WINDOWS_DRIVE_PATTERN = re.compile(r"^[a-zA-Z]:[\\/]")


def capture_analysis_artifacts(
    document: Mapping[str, Any],
    *,
    recorded_at: str | None = None,
) -> list[dict[str, Any]]:
    """Capture bounded file references without executing or copying artifacts."""

    primary = _mapping(document.get("primary")) or document
    timestamp = recorded_at or _now()
    references: list[dict[str, Any]] = []
    seen: set[str] = set()
    evidence = _evidence_values(primary.get("evidence"))
    target_path = _text(primary.get("target_path"))
    if target_path and not _looks_like_url(target_path):
        _append_capture(
            references,
            seen,
            path_text=target_path,
            kind="target",
            source="quick-triage",
            recorded_at=timestamp,
            expected_sha256=evidence.get("file.sha256"),
            expected_size=evidence.get("file.size"),
        )

    for plugin in _rows(document.get("plugin_results")):
        plugin_id = _text(plugin.get("plugin_id"), "unknown")
        source = f"plugin:{plugin_id}"
        for field, kind in (
            ("stdout_path", "plugin-stdout"),
            ("stderr_path", "plugin-stderr"),
        ):
            path_text = _text(plugin.get(field))
            if path_text:
                _append_capture(
                    references,
                    seen,
                    path_text=path_text,
                    kind=kind,
                    source=source,
                    recorded_at=timestamp,
                )
        run_directory = _text(plugin.get("run_directory"))
        if run_directory:
            for artifact in _plugin_files(run_directory):
                _append_capture(
                    references,
                    seen,
                    path_text=str(artifact),
                    kind=_plugin_artifact_kind(artifact),
                    source=source,
                    recorded_at=timestamp,
                )
                if len(references) >= MAX_ARTIFACTS_PER_ANALYSIS:
                    break
        if len(references) >= MAX_ARTIFACTS_PER_ANALYSIS:
            break

    for index, reference in enumerate(references, start=1):
        reference["artifact_id"] = f"artifact-{index:03d}"
    return references


def build_case_integrity(
    document: Mapping[str, Any],
    *,
    source_path: str | Path | None = None,
    verified_at: str | None = None,
) -> dict[str, Any]:
    """Recheck recorded case files without altering, executing, or copying them."""

    analyses = document.get("analyses")
    if not isinstance(analyses, list):
        raise ValueError("invalid investigation case document")
    if document.get("schema_version") != "1.0":
        raise ValueError("unsupported investigation case schema")

    base_directory = _case_directory(source_path)
    artifacts: list[dict[str, Any]] = []
    truncated_analyses = 0
    for index, raw_snapshot in enumerate(analyses):
        if not isinstance(raw_snapshot, Mapping):
            raise ValueError("invalid investigation case analysis snapshot")
        analysis_id = _text(raw_snapshot.get("analysis_id"), f"analysis-{index + 1}")
        references, truncated = _snapshot_references(raw_snapshot)
        truncated_analyses += int(truncated)
        for reference in references:
            artifacts.append(
                _verify_reference(
                    reference,
                    analysis_id=analysis_id,
                    sequence=index + 1,
                    base_directory=base_directory,
                )
            )

    counts = {
        "total": len(artifacts),
        "verified": sum(row["status"] == "verified" for row in artifacts),
        "changed": sum(row["status"] == "changed" for row in artifacts),
        "missing": sum(row["status"] == "missing" for row in artifacts),
        "unverifiable": sum(row["status"] == "unverifiable" for row in artifacts),
        "analyses": len(analyses),
        "truncated_analyses": truncated_analyses,
    }
    return {
        "schema_version": CASE_INTEGRITY_SCHEMA_VERSION,
        "document_type": CASE_INTEGRITY_DOCUMENT_TYPE,
        "verified_at": verified_at or _now(),
        "case": {
            "name": _text(document.get("name")),
            "schema_version": document.get("schema_version"),
            "source_path": str(source_path) if source_path is not None else "",
        },
        "counts": counts,
        "status": _overall_status(counts),
        "summary": (
            f"참조 {counts['total']}건 중 정상 {counts['verified']}건, "
            f"변경 {counts['changed']}건, 누락 {counts['missing']}건, "
            f"확인 불가 {counts['unverifiable']}건입니다."
        ),
        "artifacts": artifacts,
        "limitations": [
            "검증은 현재 경로의 파일 바이트를 사건에 기록된 SHA-256과 비교한 시점 관찰입니다.",
            "정상 결과는 파일의 안전성, 진위, 최초 수집 이후의 연속 보관 또는 악성 여부를 증명하지 않습니다.",
            "URL, UNC·장치 경로, 디렉터리와 심볼릭 링크는 자동 접근하지 않습니다.",
            "사건 파일에 기준 SHA-256이 없는 참조는 현재 해시를 계산해도 확인 불가로 표시합니다.",
            "검증 과정은 참조 파일을 실행·복사·수정하거나 사건 JSON에 결과를 다시 쓰지 않습니다.",
        ],
    }


def write_case_integrity_json(
    report: Mapping[str, Any],
    destination: str | Path,
) -> Path:
    path = Path(destination)
    if path.suffix.lower() != ".json":
        path = path.with_suffix(".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(dict(report), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    temporary.replace(path)
    return path


def _append_capture(
    references: list[dict[str, Any]],
    seen: set[str],
    *,
    path_text: str,
    kind: str,
    source: str,
    recorded_at: str,
    expected_sha256: object = None,
    expected_size: object = None,
) -> None:
    if len(references) >= MAX_ARTIFACTS_PER_ANALYSIS:
        return
    key = _path_key(path_text)
    if key in seen:
        return
    seen.add(key)
    reference: dict[str, Any] = {
        "kind": kind,
        "source": source,
        "path": path_text,
        "name": _display_name(path_text),
        "recorded_at": recorded_at,
        "recorded_sha256": _sha256_text(expected_sha256),
        "recorded_size_bytes": _nonnegative_int(expected_size),
        "record_state": "recorded",
    }
    reason = _blocked_path_reason(path_text)
    if reason:
        reference["record_state"] = "unverifiable"
        reference["record_reason"] = reason
    else:
        path = Path(path_text)
        try:
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                reference["record_state"] = "unverifiable"
                reference["record_reason"] = "symbolic link was not followed"
            elif not stat.S_ISREG(info.st_mode):
                reference["record_state"] = "unverifiable"
                reference["record_reason"] = "reference is not a regular file"
            else:
                if reference["recorded_size_bytes"] is None:
                    reference["recorded_size_bytes"] = info.st_size
                if reference["recorded_sha256"] is None:
                    reference["recorded_sha256"] = _hash_file(path)
                    after = path.lstat()
                    if (
                        after.st_size != info.st_size
                        or after.st_mtime_ns != info.st_mtime_ns
                    ):
                        reference["record_state"] = "unverifiable"
                        reference["record_reason"] = (
                            "file changed while the case snapshot was being created"
                        )
        except FileNotFoundError:
            reference["record_state"] = "missing"
            reference["record_reason"] = "file was missing when the case snapshot was created"
        except OSError as exc:
            reference["record_state"] = "unverifiable"
            reference["record_reason"] = f"file metadata could not be read: {exc}"
    references.append(reference)


def _plugin_files(run_directory: str) -> Iterable[Path]:
    reason = _blocked_path_reason(run_directory)
    if reason:
        return ()
    root = Path(run_directory)
    try:
        info = root.lstat()
    except OSError:
        return ()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return ()

    try:
        candidates = sorted(root.iterdir(), key=lambda path: path.name.casefold())
    except OSError:
        return ()
    files: list[Path] = []
    for path in candidates:
        try:
            info = path.lstat()
        except OSError:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            continue
        files.append(path)
        if len(files) >= MAX_ARTIFACTS_PER_ANALYSIS:
            break
    return tuple(files)


def _snapshot_references(
    snapshot: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], bool]:
    raw = snapshot.get("artifacts")
    if isinstance(raw, list):
        rows = [dict(row) for row in raw if isinstance(row, Mapping)]
        return rows[:MAX_ARTIFACTS_PER_ANALYSIS], len(rows) > MAX_ARTIFACTS_PER_ANALYSIS

    target = _mapping(snapshot.get("target"))
    path_text = _text(target.get("path"))
    if not path_text or _looks_like_url(path_text):
        return [], False
    return [
        {
            "artifact_id": "artifact-001",
            "kind": "target",
            "source": "legacy-case-target",
            "path": path_text,
            "name": _text(target.get("name")) or _display_name(path_text),
            "recorded_at": _text(snapshot.get("added_at")),
            "recorded_sha256": _sha256_text(target.get("sha256")),
            "recorded_size_bytes": _nonnegative_int(target.get("size_bytes")),
            "record_state": "legacy",
        }
    ], False


def _verify_reference(
    reference: Mapping[str, Any],
    *,
    analysis_id: str,
    sequence: int,
    base_directory: Path | None,
) -> dict[str, Any]:
    path_text = _text(reference.get("path"))
    expected_sha256 = _sha256_text(reference.get("recorded_sha256"))
    expected_size = _nonnegative_int(reference.get("recorded_size_bytes"))
    row = {
        "artifact_id": _text(reference.get("artifact_id")),
        "analysis_id": analysis_id,
        "sequence": sequence,
        "kind": _text(reference.get("kind"), "artifact"),
        "source": _text(reference.get("source"), "unknown"),
        "path": path_text,
        "name": _text(reference.get("name")) or _display_name(path_text),
        "recorded_at": _text(reference.get("recorded_at")),
        "recorded_sha256": expected_sha256,
        "recorded_size_bytes": expected_size,
        "current_sha256": None,
        "current_size_bytes": None,
        "status": "unverifiable",
        "status_label": "확인 불가",
        "reason": "",
    }
    reason = _blocked_path_reason(path_text)
    if reason:
        row["reason"] = reason
        return row
    if not path_text:
        row["reason"] = "reference path is empty"
        return row

    path = _resolve_reference(path_text, base_directory)
    if path is None:
        row["reason"] = "relative path has no case source directory"
        return row
    try:
        info = path.lstat()
    except FileNotFoundError:
        row.update(
            status="missing",
            status_label="누락",
            reason="recorded file does not exist at the current path",
        )
        return row
    except OSError as exc:
        row["reason"] = f"file metadata could not be read: {exc}"
        return row

    if stat.S_ISLNK(info.st_mode):
        row["reason"] = "symbolic link was not followed"
        return row
    if not stat.S_ISREG(info.st_mode):
        row["reason"] = "reference is not a regular file"
        return row

    row["current_size_bytes"] = info.st_size
    try:
        row["current_sha256"] = _hash_file(path)
        after = path.lstat()
    except OSError as exc:
        row["reason"] = f"file bytes could not be read: {exc}"
        return row
    if (
        not stat.S_ISREG(after.st_mode)
        or after.st_size != info.st_size
        or after.st_mtime_ns != info.st_mtime_ns
    ):
        row["reason"] = "file changed while verification was running"
        return row

    if expected_sha256 is None:
        row["reason"] = "recorded SHA-256 is unavailable"
        return row

    mismatches: list[str] = []
    if expected_size is not None and expected_size != row["current_size_bytes"]:
        mismatches.append("size")
    if expected_sha256 != row["current_sha256"]:
        mismatches.append("SHA-256")
    if mismatches:
        row.update(
            status="changed",
            status_label="변경",
            reason=f"recorded and current {' and '.join(mismatches)} differ",
        )
    else:
        row.update(
            status="verified",
            status_label="정상",
            reason="current SHA-256 matches the recorded value",
        )
    return row


def _case_directory(source_path: str | Path | None) -> Path | None:
    if source_path is None:
        return None
    path = Path(source_path)
    if path.suffix.lower() != ".json":
        path = path.with_suffix(".twilight-case.json")
    return path.absolute().parent


def _resolve_reference(path_text: str, base_directory: Path | None) -> Path | None:
    if _WINDOWS_DRIVE_PATTERN.match(path_text):
        if os.name != "nt":
            return Path(path_text)
        return Path(path_text)
    path = Path(path_text)
    if path.is_absolute():
        return path
    return base_directory / path if base_directory is not None else None


def _blocked_path_reason(path_text: str) -> str:
    stripped = path_text.strip()
    if not stripped:
        return ""
    if _looks_like_url(stripped):
        return "URL references are not fetched by case integrity verification"
    if _WINDOWS_DRIVE_PATTERN.match(stripped) and os.name != "nt":
        return "Windows drive paths cannot be accessed on this platform"
    normalized = stripped.replace("/", "\\")
    if normalized.startswith("\\\\"):
        return "UNC and device paths are not accessed automatically"
    return ""


def _looks_like_url(value: str) -> bool:
    if _WINDOWS_DRIVE_PATTERN.match(value):
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return bool(parsed.scheme)


def _plugin_artifact_kind(path: Path) -> str:
    folded = path.name.casefold()
    if folded == "stdout.log":
        return "plugin-stdout"
    if folded == "stderr.log":
        return "plugin-stderr"
    if folded == "run.json":
        return "plugin-metadata"
    if folded in {"output.json", "eve.json"}:
        return "plugin-output"
    return "plugin-artifact"


def _evidence_values(value: object) -> dict[str, object]:
    result: dict[str, object] = {}
    for row in _rows(value):
        evidence_id = _text(row.get("id"))
        if evidence_id in {"file.sha256", "file.size"}:
            result[evidence_id] = row.get("value")
    return result


def _overall_status(counts: Mapping[str, int]) -> str:
    if counts["changed"] or counts["missing"]:
        return "attention"
    if counts["unverifiable"]:
        return "partial"
    if counts["total"]:
        return "verified"
    return "empty"


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(HASH_CHUNK_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _path_key(path_text: str) -> str:
    return os.path.normcase(os.path.normpath(path_text))


def _display_name(path_text: str) -> str:
    return Path(path_text.replace("\\", "/")).name if path_text else ""


def _sha256_text(value: object) -> str | None:
    text = str(value or "").strip().casefold()
    return text if _SHA256_PATTERN.fullmatch(text) else None


def _nonnegative_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        return value
    return None


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _rows(value: object) -> list[Mapping[str, Any]]:
    if not isinstance(value, (list, tuple)):
        return []
    return [row for row in value if isinstance(row, Mapping)]


def _text(value: object, default: str = "") -> str:
    return value if isinstance(value, str) else default


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
