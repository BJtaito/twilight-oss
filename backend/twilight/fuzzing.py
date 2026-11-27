from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping

from twilight.crash_triage import CrashReportSnapshot, read_report_snapshot
from twilight.local_file import LocalFileError


JOB_DOCUMENT_TYPE = "twilight-fuzz-job"
CORPUS_DOCUMENT_TYPE = "twilight-fuzz-corpus-entry"
CRASH_DOCUMENT_TYPE = "twilight-fuzz-crash"
VERIFICATION_DOCUMENT_TYPE = "twilight-fuzz-verification"
SCHEMA_VERSION = "1.0"
MAX_JOB_BYTES = 4 * 1024 * 1024
MAX_VERIFICATION_BYTES = 64 * 1024 * 1024
MAX_TARGET_BYTES = 512 * 1024 * 1024
MAX_REPORT_BYTES = 16 * 1024 * 1024
MAX_FIELD_CHARACTERS = 2_048
MAX_LIFECYCLE_EVENTS = 1_000
MAX_LIST_RECORDS = 10_000
MAX_WORKSPACE_SCAN_ENTRIES = MAX_LIST_RECORDS * 8
DEFAULT_MAX_INPUT_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_CORPUS_ENTRIES = 10_000
DEFAULT_MAX_CRASH_RECORDS = 10_000

_ID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_ADAPTER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_STACK_HASH_RE = re.compile(r"(?:[0-9a-f]{16}|[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})")
_STATUSES = frozenset(
    {"configured", "running", "paused", "completed", "failed", "cancelled"}
)
_TRANSITIONS = {
    "configured": frozenset({"running", "cancelled"}),
    "running": frozenset({"paused", "completed", "failed", "cancelled"}),
    "paused": frozenset({"running", "completed", "failed", "cancelled"}),
    "completed": frozenset(),
    "failed": frozenset(),
    "cancelled": frozenset(),
}


class FuzzingError(ValueError):
    """Raised when fuzzing workspace metadata cannot be stored or trusted."""


@dataclass(frozen=True, slots=True)
class CorpusAddResult:
    document: dict[str, Any]
    deduplicated: bool


class FuzzingWorkspace:
    """Execution-neutral Job, Corpus, and Crash workspace.

    This class never starts a fuzzer or executes a target. It stores bounded
    snapshots and lifecycle facts reported by a separate, approved executor.
    """

    def __init__(self, workspace: str | os.PathLike[str]) -> None:
        self.workspace = Path(workspace).expanduser().resolve()
        self.root = self.workspace / "fuzzing"

    def create_job(
        self,
        target: str | os.PathLike[str],
        *,
        engine: str,
        harness_profile: str,
        name: str | None = None,
        max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES,
        max_corpus_entries: int = DEFAULT_MAX_CORPUS_ENTRIES,
        max_crash_records: int = DEFAULT_MAX_CRASH_RECORDS,
        timeout_ms: int = 1_000,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        engine_name = _adapter(engine, "engine")
        profile = _adapter(harness_profile, "harness_profile")
        _bounded_int("max_input_bytes", max_input_bytes, 1, 64 * 1024 * 1024)
        _bounded_int(
            "max_corpus_entries", max_corpus_entries, 1, MAX_LIST_RECORDS
        )
        _bounded_int(
            "max_crash_records", max_crash_records, 1, MAX_LIST_RECORDS
        )
        _bounded_int("timeout_ms", timeout_ms, 1, 300_000)
        selected_id = _job_id(job_id or str(uuid.uuid4()))
        title = _text(name or f"{engine_name} fuzz job", "job name")
        target_path = _source_path(target)

        self.root.mkdir(parents=True, exist_ok=True)
        _reject_symlink(self.root)
        destination = self.root / selected_id
        if destination.exists() or destination.is_symlink():
            raise FuzzingError(f"fuzz job already exists: {selected_id}")
        temporary = self.root / f".{selected_id}.{uuid.uuid4().hex}.tmp"
        temporary.mkdir(mode=0o700)
        created_at = _now()
        try:
            target_root = temporary / "target"
            target_root.mkdir(mode=0o700)
            target_name = f"source{_safe_suffix(target_path)}"
            copied = _copy_verified(
                target_path,
                target_root / target_name,
                max_bytes=MAX_TARGET_BYTES,
            )
            relative_target = (
                Path("fuzzing") / selected_id / "target" / target_name
            ).as_posix()
            document = {
                "document_type": JOB_DOCUMENT_TYPE,
                "schema_version": SCHEMA_VERSION,
                "job_id": selected_id,
                "name": title,
                "engine": engine_name,
                "harness_profile": profile,
                "status": "configured",
                "revision": 1,
                "created_at": created_at,
                "updated_at": created_at,
                "target": {
                    "name": _text(target_path.name, "target name"),
                    "relative_path": relative_target,
                    "bytes": copied["bytes"],
                    "sha256": copied["sha256"],
                },
                "limits": {
                    "max_input_bytes": max_input_bytes,
                    "max_corpus_entries": max_corpus_entries,
                    "max_crash_records": max_crash_records,
                    "timeout_ms": timeout_ms,
                },
                "lifecycle": [
                    {
                        "status": "configured",
                        "recorded_at": created_at,
                        "reason": "fuzz job configured; no process was started",
                    }
                ],
                "boundary": _job_boundary(),
            }
            _write_json_atomic(temporary / "job.json", document)
            if destination.exists() or destination.is_symlink():
                raise FuzzingError(f"fuzz job already exists: {selected_id}")
            os.replace(temporary, destination)
            _restrict_directory(destination)
        except Exception:
            _remove_created_tree(temporary)
            raise
        return self.load_job(selected_id)

    def load_job(self, job_id: str) -> dict[str, Any]:
        selected_id = _job_id(job_id)
        root = self._job_root(selected_id)
        document = _load_document(
            root / "job.json",
            expected_type=JOB_DOCUMENT_TYPE,
            max_bytes=MAX_JOB_BYTES,
        )
        if document["job_id"] != selected_id:
            raise FuzzingError("fuzz job document id does not match its directory")
        return document

    def transition_job(
        self,
        job_id: str,
        status: str,
        *,
        reason: str,
    ) -> dict[str, Any]:
        selected_status = str(status).strip().casefold()
        if selected_status not in _STATUSES:
            raise FuzzingError(f"unsupported fuzz job status: {status}")
        explanation = _text(reason, "transition reason")
        job_root = self._job_root(job_id)
        job_path = job_root / "job.json"
        document, source_digest = _load_document_with_digest(
            job_path,
            expected_type=JOB_DOCUMENT_TYPE,
            max_bytes=MAX_JOB_BYTES,
        )
        current = str(document.get("status", ""))
        if selected_status not in _TRANSITIONS.get(current, frozenset()):
            raise FuzzingError(
                f"invalid fuzz job transition: {current or 'unknown'} -> {selected_status}"
            )
        lifecycle = document.get("lifecycle")
        if not isinstance(lifecycle, list) or len(lifecycle) >= MAX_LIFECYCLE_EVENTS:
            raise FuzzingError("fuzz job lifecycle is invalid or full")
        recorded_at = _now()
        lifecycle.append(
            {
                "status": selected_status,
                "recorded_at": recorded_at,
                "reason": explanation,
            }
        )
        document["status"] = selected_status
        document["updated_at"] = recorded_at
        document["revision"] = _bounded_revision(document.get("revision")) + 1
        _write_json_atomic(job_path, document, expected_sha256=source_digest)
        return self.load_job(job_id)

    def add_corpus(
        self,
        job_id: str,
        source: str | os.PathLike[str],
        *,
        origin: str = "seed",
    ) -> CorpusAddResult:
        job = self.load_job(job_id)
        root = self._job_root(job_id)
        limits = _limits(job)
        source_path = _source_path(source)
        entry_root = root / "corpus" / "entries"
        object_root = root / "corpus" / "objects"
        _require_managed_path(entry_root, root)
        _require_managed_path(object_root, root)
        entry_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        object_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        _reject_symlink(entry_root)
        _reject_symlink(object_root)

        temporary_object = object_root / f".{uuid.uuid4().hex}.tmp"
        copied = _copy_verified(
            source_path,
            temporary_object,
            max_bytes=limits["max_input_bytes"],
            final_permissions=False,
        )
        entry_id = copied["sha256"]
        entry_path = entry_root / f"{entry_id}.json"
        object_path = object_root / f"{entry_id}.bin"
        if entry_path.is_symlink() or object_path.is_symlink():
            temporary_object.unlink(missing_ok=True)
            raise FuzzingError("fuzz corpus paths must not be symbolic links")
        if entry_path.exists():
            temporary_object.unlink(missing_ok=True)
            existing = _load_document(
                entry_path,
                expected_type=CORPUS_DOCUMENT_TYPE,
                max_bytes=MAX_JOB_BYTES,
            )
            if existing["job_id"] != job["job_id"]:
                raise FuzzingError("corpus entry belongs to a different fuzz job")
            _require_same_object(existing, object_path)
            return CorpusAddResult(existing, True)
        if (
            _bounded_child_count(
                entry_root,
                maximum=limits["max_corpus_entries"],
            )
            >= limits["max_corpus_entries"]
        ):
            temporary_object.unlink(missing_ok=True)
            raise FuzzingError("fuzz corpus entry limit reached")

        created_object = False
        try:
            if object_path.exists():
                _verify_file_identity(
                    object_path,
                    copied["bytes"],
                    copied["sha256"],
                )
                temporary_object.unlink(missing_ok=True)
            else:
                os.replace(temporary_object, object_path)
                _restrict_payload(object_path)
                created_object = True
            created_at = _now()
            document = {
                "document_type": CORPUS_DOCUMENT_TYPE,
                "schema_version": SCHEMA_VERSION,
                "job_id": job["job_id"],
                "entry_id": entry_id,
                "created_at": created_at,
                "origin": _text(origin, "corpus origin"),
                "source_name": _text(source_path.name, "source name"),
                "object": {
                    "relative_path": object_path.relative_to(
                        self.workspace
                    ).as_posix(),
                    "bytes": copied["bytes"],
                    "sha256": copied["sha256"],
                },
                "boundary": {
                    "untrusted_input": True,
                    "input_executed_by_twilight": False,
                    "source_path_stored": False,
                    "deduplicated_by_sha256": True,
                },
            }
            _write_json_atomic(entry_path, document)
        except Exception:
            temporary_object.unlink(missing_ok=True)
            if created_object:
                object_path.unlink(missing_ok=True)
            raise
        return CorpusAddResult(
            _load_document(
                entry_path,
                expected_type=CORPUS_DOCUMENT_TYPE,
                max_bytes=MAX_JOB_BYTES,
            ),
            False,
        )

    def record_crash(
        self,
        job_id: str,
        source: str | os.PathLike[str],
        *,
        crash_type: str,
        signature: str,
        exit_code: int | None = None,
        fault_address: str = "",
        stack_hash: str = "",
        report: str | os.PathLike[str] | CrashReportSnapshot | None = None,
    ) -> dict[str, Any]:
        snapshot = report if isinstance(report, CrashReportSnapshot) else None
        if report is not None and snapshot is None:
            try:
                snapshot = read_report_snapshot(Path(report), limit=MAX_REPORT_BYTES)
            except LocalFileError as exc:
                raise FuzzingError(str(exc)) from exc
        if snapshot is not None and len(snapshot.data) > MAX_REPORT_BYTES:
            raise FuzzingError(f"Engine report exceeds the {MAX_REPORT_BYTES} byte limit")
        job = self.load_job(job_id)
        root = self._job_root(job_id)
        limits = _limits(job)
        crash_root = root / "crashes"
        _require_managed_path(crash_root, root)
        crash_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        _reject_symlink(crash_root)
        if (
            _bounded_child_count(
                crash_root,
                maximum=limits["max_crash_records"],
            )
            >= limits["max_crash_records"]
        ):
            raise FuzzingError("fuzz crash record limit reached")
        crashes = self.list_crashes(job_id, limit=limits["max_crash_records"])
        selected_type = _text(crash_type, "crash type")
        selected_signature = _text(signature, "crash signature")
        selected_address = _optional_text(fault_address)
        selected_stack_hash = str(stack_hash).strip().casefold()
        if selected_stack_hash and not _STACK_HASH_RE.fullmatch(selected_stack_hash):
            raise FuzzingError(
                "stack_hash must be 16, 32, 40, or 64 lowercase hexadecimal characters"
            )
        if exit_code is not None:
            _bounded_int("exit_code", exit_code, -(2**31), 2**32 - 1)

        bucket_basis = {
            "engine": job["engine"],
            "crash_type": selected_type,
            "signature": selected_signature,
            "fault_address": selected_address,
            "stack_hash": selected_stack_hash,
        }
        bucket_id = hashlib.sha256(_canonical_bytes(bucket_basis)).hexdigest()
        occurrence = (
            sum(1 for item in crashes if _bucket_id(item) == bucket_id) + 1
        )
        crash_id = str(uuid.uuid4())
        temporary = crash_root / f".{crash_id}.{uuid.uuid4().hex}.tmp"
        destination = crash_root / crash_id
        source_path = _source_path(source)
        temporary.mkdir(mode=0o700)
        try:
            copied_input = _copy_verified(
                source_path,
                temporary / "input.bin",
                max_bytes=limits["max_input_bytes"],
            )
            report_document: dict[str, Any] | None = None
            if snapshot is not None:
                report_path = temporary / "engine-report.bin"
                with report_path.open("xb") as output:
                    output.write(snapshot.data)
                    output.flush()
                    os.fsync(output.fileno())
                _restrict_payload(report_path)
                report_document = {
                    "source_name": _text(snapshot.source_name, "report name"),
                    "relative_path": (
                        Path("fuzzing")
                        / job["job_id"]
                        / "crashes"
                        / crash_id
                        / "engine-report.bin"
                    ).as_posix(),
                    "bytes": len(snapshot.data),
                    "sha256": hashlib.sha256(snapshot.data).hexdigest(),
                }
            recorded_at = _now()
            document = {
                "document_type": CRASH_DOCUMENT_TYPE,
                "schema_version": SCHEMA_VERSION,
                "job_id": job["job_id"],
                "crash_id": crash_id,
                "recorded_at": recorded_at,
                "engine": job["engine"],
                "bucket": {
                    "bucket_id": bucket_id,
                    "occurrence": occurrence,
                    "basis": bucket_basis,
                },
                "reported_facts": {
                    "crash_type": selected_type,
                    "signature": selected_signature,
                    "exit_code": exit_code,
                    "fault_address": selected_address,
                    "stack_hash": selected_stack_hash,
                },
                "input": {
                    "source_name": _text(source_path.name, "source name"),
                    "relative_path": (
                        Path("fuzzing")
                        / job["job_id"]
                        / "crashes"
                        / crash_id
                        / "input.bin"
                    ).as_posix(),
                    "bytes": copied_input["bytes"],
                    "sha256": copied_input["sha256"],
                },
                "engine_report": report_document,
                "triage": {
                    "status": "unreviewed",
                    "confirmed_vulnerability": False,
                },
                "boundary": {
                    "reported_by_external_engine": True,
                    "target_executed_by_twilight": False,
                    "crash_reproduced_by_twilight": False,
                    "vulnerability_confirmed": False,
                    "bucket_is_identity_proof": False,
                },
            }
            _write_json_atomic(temporary / "crash.json", document)
            if destination.exists() or destination.is_symlink():
                raise FuzzingError("fuzz crash destination already exists")
            os.replace(temporary, destination)
            _restrict_directory(destination)
        except Exception:
            _remove_created_tree(temporary)
            raise
        return _load_document(
            destination / "crash.json",
            expected_type=CRASH_DOCUMENT_TYPE,
            max_bytes=MAX_JOB_BYTES,
        )

    def list_jobs(self, *, limit: int = 100) -> list[dict[str, Any]]:
        selected_limit = _list_limit(limit)
        if not self.root.is_dir() or self.root.is_symlink():
            return []
        rows: list[dict[str, Any]] = []
        for path in _bounded_sorted_paths(self.root.iterdir(), MAX_LIST_RECORDS):
            if len(rows) >= selected_limit:
                break
            if path.is_symlink() or not path.is_dir() or not _ID_RE.fullmatch(path.name):
                continue
            try:
                document = _load_document(
                    path / "job.json",
                    expected_type=JOB_DOCUMENT_TYPE,
                    max_bytes=MAX_JOB_BYTES,
                )
                corpus_count = len(
                    self.list_corpus(path.name, limit=MAX_LIST_RECORDS)
                )
                crashes = self.list_crashes(path.name, limit=MAX_LIST_RECORDS)
            except (OSError, FuzzingError):
                continue
            rows.append(
                {
                    **document,
                    "statistics": {
                        "corpus_entries": corpus_count,
                        "crash_records": len(crashes),
                        "unique_crash_buckets": len(
                            {_bucket_id(item) for item in crashes}
                        ),
                    },
                }
            )
        rows.sort(
            key=lambda item: (
                str(item.get("updated_at", "")),
                str(item.get("job_id", "")),
            ),
            reverse=True,
        )
        return rows[:selected_limit]

    def list_corpus(
        self,
        job_id: str,
        *,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        selected_limit = _list_limit(limit)
        root = self._job_root(job_id) / "corpus" / "entries"
        documents = _list_documents(
            root,
            pattern="*.json",
            expected_type=CORPUS_DOCUMENT_TYPE,
            limit=selected_limit,
            sort_field="created_at",
        )
        if any(document["job_id"] != _job_id(job_id) for document in documents):
            raise FuzzingError("corpus entry belongs to a different fuzz job")
        return documents

    def list_crashes(
        self,
        job_id: str,
        *,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        selected_limit = _list_limit(limit)
        root = self._job_root(job_id) / "crashes"
        if not root.is_dir() or root.is_symlink():
            return []
        documents: list[dict[str, Any]] = []
        for path in _bounded_sorted_paths(root.iterdir(), MAX_LIST_RECORDS):
            if path.is_symlink() or not path.is_dir() or not _ID_RE.fullmatch(path.name):
                continue
            try:
                document = _load_document(
                    path / "crash.json",
                    expected_type=CRASH_DOCUMENT_TYPE,
                    max_bytes=MAX_JOB_BYTES,
                )
                if (
                    document["job_id"] != _job_id(job_id)
                    or document["crash_id"] != path.name
                ):
                    raise FuzzingError(
                        "fuzz crash document does not match its directory"
                    )
                documents.append(document)
            except (OSError, FuzzingError):
                continue
        documents.sort(
            key=lambda item: (
                str(item.get("recorded_at", "")),
                str(item.get("crash_id", "")),
            ),
            reverse=True,
        )
        return documents[:selected_limit]

    def verify_job(self, job_id: str) -> dict[str, Any]:
        job = self.load_job(job_id)
        checks: list[dict[str, Any]] = []
        _append_reference_check(
            checks,
            self.workspace,
            "target",
            job.get("target"),
            max_bytes=MAX_TARGET_BYTES,
        )

        root = self._job_root(job_id)
        try:
            for path in _walk_bounded(root, MAX_WORKSPACE_SCAN_ENTRIES):
                if path.is_symlink():
                    checks.append(
                        {
                            "kind": "symbolic-link",
                            "relative_path": _relative_or_name(path, self.workspace),
                            "status": "invalid",
                            "expected_sha256": "",
                            "current_sha256": "",
                            "message": (
                                "symbolic links are outside the fuzzing integrity model"
                            ),
                        }
                    )
        except (FuzzingError, OSError) as exc:
            checks.append(
                {
                    "kind": "workspace",
                    "relative_path": (
                        Path("fuzzing") / str(job["job_id"])
                    ).as_posix(),
                    "status": "invalid",
                    "expected_sha256": "",
                    "current_sha256": "",
                    "message": str(exc),
                }
            )

        corpus_root = root / "corpus" / "entries"
        if corpus_root.is_dir() and not corpus_root.is_symlink():
            for path in _bounded_sorted_paths(
                corpus_root.glob("*.json"),
                MAX_LIST_RECORDS,
            ):
                try:
                    document = _load_document(
                        path,
                        expected_type=CORPUS_DOCUMENT_TYPE,
                        max_bytes=MAX_JOB_BYTES,
                    )
                    _append_reference_check(
                        checks,
                        self.workspace,
                        "corpus",
                        document.get("object"),
                        max_bytes=job["limits"]["max_input_bytes"],
                    )
                except (OSError, FuzzingError) as exc:
                    checks.append(_invalid_check(path, self.workspace, str(exc)))

        crash_root = root / "crashes"
        if crash_root.is_dir() and not crash_root.is_symlink():
            for directory in _bounded_sorted_paths(
                crash_root.iterdir(),
                MAX_LIST_RECORDS,
            ):
                if directory.is_symlink() or not directory.is_dir():
                    continue
                path = directory / "crash.json"
                try:
                    document = _load_document(
                        path,
                        expected_type=CRASH_DOCUMENT_TYPE,
                        max_bytes=MAX_JOB_BYTES,
                    )
                    _append_reference_check(
                        checks,
                        self.workspace,
                        "crash-input",
                        document.get("input"),
                        max_bytes=job["limits"]["max_input_bytes"],
                    )
                    report = document.get("engine_report")
                    if report is not None:
                        _append_reference_check(
                            checks,
                            self.workspace,
                            "engine-report",
                            report,
                            max_bytes=MAX_REPORT_BYTES,
                        )
                except (OSError, FuzzingError) as exc:
                    checks.append(_invalid_check(path, self.workspace, str(exc)))

        counts = {
            "verified": sum(1 for item in checks if item["status"] == "verified"),
            "changed": sum(1 for item in checks if item["status"] == "changed"),
            "missing": sum(1 for item in checks if item["status"] == "missing"),
            "invalid": sum(1 for item in checks if item["status"] == "invalid"),
        }
        healthy = counts["changed"] == counts["missing"] == counts["invalid"] == 0
        return {
            "document_type": VERIFICATION_DOCUMENT_TYPE,
            "schema_version": SCHEMA_VERSION,
            "job_id": job["job_id"],
            "verified_at": _now(),
            "healthy": healthy,
            "counts": counts,
            "checks": checks,
            "boundary": {
                "read_only_verification": True,
                "files_executed": False,
                "files_repaired": False,
                "vulnerability_confirmed": False,
                "point_in_time_hash_check": True,
            },
        }

    def _job_root(self, job_id: str) -> Path:
        selected_id = _job_id(job_id)
        root = self.root / selected_id
        if root.is_symlink() or not root.is_dir():
            raise FuzzingError(f"fuzz job does not exist: {selected_id}")
        resolved = root.resolve()
        if resolved.parent != self.root:
            raise FuzzingError("fuzz job path escapes the workspace")
        return root


def write_fuzz_verification_json(
    document: Mapping[str, Any],
    destination: str | os.PathLike[str],
) -> Path:
    if document.get("document_type") != VERIFICATION_DOCUMENT_TYPE:
        raise FuzzingError("invalid fuzz verification document")
    _validate_document(document, VERIFICATION_DOCUMENT_TYPE)
    path = _source_path(destination)
    if path.suffix.casefold() != ".json":
        path = path.with_suffix(".json")
    if path.is_symlink():
        raise FuzzingError("fuzz verification destination must not be a symbolic link")
    if path.exists():
        _load_document(
            path,
            expected_type=VERIFICATION_DOCUMENT_TYPE,
            max_bytes=MAX_VERIFICATION_BYTES,
        )
    _write_json_atomic(path, document, max_bytes=MAX_VERIFICATION_BYTES)
    return path


def _job_boundary() -> dict[str, bool]:
    return {
        "target_executed_by_twilight": False,
        "execution_approval_stored": False,
        "status_is_reported_not_process_observation": True,
        "source_path_stored": False,
        "target_snapshot_is_authoritative_for_job": True,
        "crash_implies_confirmed_vulnerability": False,
    }


def _limits(job: Mapping[str, Any]) -> dict[str, int]:
    raw = job.get("limits")
    if not isinstance(raw, Mapping):
        raise FuzzingError("fuzz job limits are invalid")
    result = {
        "max_input_bytes": _bounded_int(
            "max_input_bytes", raw.get("max_input_bytes"), 1, 64 * 1024 * 1024
        ),
        "max_corpus_entries": _bounded_int(
            "max_corpus_entries",
            raw.get("max_corpus_entries"),
            1,
            MAX_LIST_RECORDS,
        ),
        "max_crash_records": _bounded_int(
            "max_crash_records",
            raw.get("max_crash_records"),
            1,
            MAX_LIST_RECORDS,
        ),
        "timeout_ms": _bounded_int(
            "timeout_ms", raw.get("timeout_ms"), 1, 300_000
        ),
    }
    return result


def _load_document(
    path: Path,
    *,
    expected_type: str,
    max_bytes: int,
) -> dict[str, Any]:
    document, _digest = _load_document_with_digest(
        path,
        expected_type=expected_type,
        max_bytes=max_bytes,
    )
    return document


def _load_document_with_digest(
    path: Path,
    *,
    expected_type: str,
    max_bytes: int,
) -> tuple[dict[str, Any], str]:
    _regular_file(path, "fuzz metadata")
    raw = path.read_bytes()
    if not 1 <= len(raw) <= max_bytes:
        raise FuzzingError(f"fuzz metadata must be from 1 to {max_bytes} bytes")
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise FuzzingError(f"invalid fuzz metadata JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise FuzzingError("fuzz metadata root must be an object")
    if document.get("document_type") != expected_type:
        raise FuzzingError(f"unexpected fuzz document type: {document.get('document_type')}")
    if document.get("schema_version") != SCHEMA_VERSION:
        raise FuzzingError(
            f"unsupported fuzz document schema: {document.get('schema_version')}"
        )
    _validate_document(document, expected_type)
    return document, hashlib.sha256(raw).hexdigest()


def _write_json_atomic(
    path: Path,
    document: Mapping[str, Any],
    *,
    expected_sha256: str | None = None,
    max_bytes: int = MAX_JOB_BYTES,
) -> None:
    _reject_existing_symlink_ancestors(path.parent)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _reject_existing_symlink_ancestors(path.parent)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise FuzzingError("fuzz metadata destination must be a regular file")
    payload = json.dumps(
        document,
        ensure_ascii=False,
        indent=2,
        sort_keys=True,
    ).encode("utf-8")
    if not 1 <= len(payload) <= max_bytes:
        raise FuzzingError("fuzz metadata exceeds the bounded JSON size")
    temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    try:
        with temporary.open("xb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        _restrict_metadata(temporary)
        if expected_sha256 is not None:
            current = _sha256(path, max_bytes=max_bytes)
            if current != expected_sha256:
                raise FuzzingError(
                    "fuzz job changed concurrently; transition was not written"
                )
        os.replace(temporary, path)
        _restrict_metadata(path)
    finally:
        temporary.unlink(missing_ok=True)


def _validate_document(document: Mapping[str, Any], document_type: str) -> None:
    if (
        document.get("document_type") != document_type
        or document.get("schema_version") != SCHEMA_VERSION
    ):
        raise FuzzingError("fuzz document type or schema is invalid")
    if document_type == JOB_DOCUMENT_TYPE:
        _exact_keys(
            document,
            (
                "document_type",
                "schema_version",
                "job_id",
                "name",
                "engine",
                "harness_profile",
                "status",
                "revision",
                "created_at",
                "updated_at",
                "target",
                "limits",
                "lifecycle",
                "boundary",
            ),
            "fuzz job",
        )
        selected_id = _job_id(document.get("job_id"))
        _stored_text(document.get("name"), "fuzz job name")
        _adapter(document.get("engine"), "engine")
        _adapter(document.get("harness_profile"), "harness_profile")
        if document.get("status") not in _STATUSES:
            raise FuzzingError("fuzz job status is invalid")
        revision = _bounded_revision(document.get("revision"))
        _stored_timestamp(document.get("created_at"), "fuzz job created_at")
        _stored_timestamp(document.get("updated_at"), "fuzz job updated_at")
        target = document.get("target")
        target_reference = _reference(target, maximum=MAX_TARGET_BYTES)
        if not isinstance(target, Mapping):
            raise FuzzingError("fuzz job target is invalid")
        _exact_keys(
            target,
            ("name", "relative_path", "bytes", "sha256"),
            "fuzz job target",
        )
        _stored_text(target.get("name"), "fuzz target name")
        target_parts = PurePosixPath(target_reference["relative_path"]).parts
        if target_parts[:3] != ("fuzzing", selected_id, "target"):
            raise FuzzingError("fuzz target path is outside the fuzzing root")
        _limits(document)
        _exact_keys(
            document["limits"],
            (
                "max_input_bytes",
                "max_corpus_entries",
                "max_crash_records",
                "timeout_ms",
            ),
            "fuzz job limits",
        )
        lifecycle = document.get("lifecycle")
        if (
            not isinstance(lifecycle, list)
            or not 1 <= len(lifecycle) <= MAX_LIFECYCLE_EVENTS
            or revision != len(lifecycle)
        ):
            raise FuzzingError("fuzz job lifecycle is invalid")
        for event in lifecycle:
            if (
                not isinstance(event, Mapping)
                or event.get("status") not in _STATUSES
            ):
                raise FuzzingError("fuzz job lifecycle event is invalid")
            _exact_keys(
                event,
                ("status", "recorded_at", "reason"),
                "fuzz job lifecycle event",
            )
            _stored_timestamp(
                event.get("recorded_at"),
                "fuzz lifecycle recorded_at",
            )
            _stored_text(event.get("reason"), "fuzz lifecycle reason")
        if lifecycle[-1]["status"] != document["status"]:
            raise FuzzingError("fuzz job status does not match its lifecycle")
        _boolean_boundary(document.get("boundary"), _job_boundary())
        return

    if document_type == CORPUS_DOCUMENT_TYPE:
        _exact_keys(
            document,
            (
                "document_type",
                "schema_version",
                "job_id",
                "entry_id",
                "created_at",
                "origin",
                "source_name",
                "object",
                "boundary",
            ),
            "fuzz corpus entry",
        )
        selected_id = _job_id(document.get("job_id"))
        entry_id = document.get("entry_id")
        reference = _reference(
            document.get("object"),
            maximum=64 * 1024 * 1024,
        )
        _exact_keys(
            document["object"],
            ("relative_path", "bytes", "sha256"),
            "fuzz corpus object",
        )
        if (
            not isinstance(entry_id, str)
            or not _SHA256_RE.fullmatch(entry_id)
            or reference["sha256"] != entry_id
            or reference["relative_path"]
            != f"fuzzing/{selected_id}/corpus/objects/{entry_id}.bin"
        ):
            raise FuzzingError("fuzz corpus entry id does not match its object")
        _stored_timestamp(document.get("created_at"), "fuzz corpus created_at")
        _stored_text(document.get("origin"), "fuzz corpus origin")
        _stored_text(document.get("source_name"), "fuzz corpus source_name")
        _boolean_boundary(
            document.get("boundary"),
            {
                "untrusted_input": True,
                "input_executed_by_twilight": False,
                "source_path_stored": False,
                "deduplicated_by_sha256": True,
            },
        )
        return

    if document_type == CRASH_DOCUMENT_TYPE:
        _exact_keys(
            document,
            (
                "document_type",
                "schema_version",
                "job_id",
                "crash_id",
                "recorded_at",
                "engine",
                "bucket",
                "reported_facts",
                "input",
                "engine_report",
                "triage",
                "boundary",
            ),
            "fuzz crash",
        )
        selected_id = _job_id(document.get("job_id"))
        crash_id = _job_id(document.get("crash_id"))
        engine = _adapter(document.get("engine"), "engine")
        _stored_timestamp(document.get("recorded_at"), "fuzz crash recorded_at")
        bucket = document.get("bucket")
        if not isinstance(bucket, Mapping):
            raise FuzzingError("fuzz crash bucket is invalid")
        _exact_keys(
            bucket,
            ("bucket_id", "occurrence", "basis"),
            "fuzz crash bucket",
        )
        bucket_id = bucket.get("bucket_id")
        basis = bucket.get("basis")
        if isinstance(basis, Mapping):
            _exact_keys(
                basis,
                (
                    "engine",
                    "crash_type",
                    "signature",
                    "fault_address",
                    "stack_hash",
                ),
                "fuzz crash bucket basis",
            )
        if (
            not isinstance(bucket_id, str)
            or not _SHA256_RE.fullmatch(bucket_id)
            or not isinstance(basis, Mapping)
            or hashlib.sha256(_canonical_bytes(basis)).hexdigest() != bucket_id
        ):
            raise FuzzingError("fuzz crash bucket digest is invalid")
        if _adapter(basis.get("engine"), "bucket engine") != engine:
            raise FuzzingError("fuzz crash bucket engine does not match the job")
        for field in ("crash_type", "signature"):
            _stored_text(basis.get(field), f"fuzz crash bucket {field}")
        _stored_text(
            basis.get("fault_address"),
            "fuzz crash bucket fault_address",
            allow_empty=True,
        )
        stack_hash = _stored_text(
            basis.get("stack_hash"),
            "fuzz crash bucket stack_hash",
            allow_empty=True,
        )
        if stack_hash and not _STACK_HASH_RE.fullmatch(stack_hash):
            raise FuzzingError("fuzz crash bucket stack_hash is invalid")
        _bounded_int(
            "occurrence",
            bucket.get("occurrence"),
            1,
            MAX_LIST_RECORDS,
        )
        input_reference = document.get("input")
        stored_input = _reference(
            input_reference,
            maximum=64 * 1024 * 1024,
        )
        if not isinstance(input_reference, Mapping):
            raise FuzzingError("fuzz crash input is invalid")
        _exact_keys(
            input_reference,
            ("source_name", "relative_path", "bytes", "sha256"),
            "fuzz crash input",
        )
        if (
            stored_input["relative_path"]
            != f"fuzzing/{selected_id}/crashes/{crash_id}/input.bin"
        ):
            raise FuzzingError("fuzz crash input path is invalid")
        _stored_text(
            input_reference.get("source_name"),
            "fuzz crash input source_name",
        )
        report = document.get("engine_report")
        if report is not None:
            stored_report = _reference(report, maximum=MAX_REPORT_BYTES)
            if not isinstance(report, Mapping):
                raise FuzzingError("fuzz crash engine_report is invalid")
            _exact_keys(
                report,
                ("source_name", "relative_path", "bytes", "sha256"),
                "fuzz crash engine_report",
            )
            if (
                stored_report["relative_path"]
                != (
                    f"fuzzing/{selected_id}/crashes/{crash_id}/"
                    "engine-report.bin"
                )
            ):
                raise FuzzingError("fuzz crash engine_report path is invalid")
            _stored_text(
                report.get("source_name"),
                "fuzz crash report source_name",
            )
        facts = document.get("reported_facts")
        if not isinstance(facts, Mapping):
            raise FuzzingError("fuzz crash reported_facts is invalid")
        _exact_keys(
            facts,
            (
                "crash_type",
                "signature",
                "exit_code",
                "fault_address",
                "stack_hash",
            ),
            "fuzz crash reported_facts",
        )
        for field in ("crash_type", "signature", "fault_address", "stack_hash"):
            if facts.get(field) != basis.get(field):
                raise FuzzingError(
                    f"fuzz crash reported {field} does not match its bucket"
                )
        exit_code = facts.get("exit_code")
        if exit_code is not None:
            _bounded_int("exit_code", exit_code, -(2**31), 2**32 - 1)
        triage = document.get("triage")
        if (
            not isinstance(triage, Mapping)
            or triage.get("status") != "unreviewed"
            or triage.get("confirmed_vulnerability") is not False
        ):
            raise FuzzingError("fuzz crash triage is invalid")
        _exact_keys(
            triage,
            ("status", "confirmed_vulnerability"),
            "fuzz crash triage",
        )
        _boolean_boundary(
            document.get("boundary"),
            {
                "reported_by_external_engine": True,
                "target_executed_by_twilight": False,
                "crash_reproduced_by_twilight": False,
                "vulnerability_confirmed": False,
                "bucket_is_identity_proof": False,
            },
        )
        return

    if document_type == VERIFICATION_DOCUMENT_TYPE:
        _exact_keys(
            document,
            (
                "document_type",
                "schema_version",
                "job_id",
                "verified_at",
                "healthy",
                "counts",
                "checks",
                "boundary",
            ),
            "fuzz verification",
        )
        _job_id(document.get("job_id"))
        _stored_timestamp(
            document.get("verified_at"),
            "fuzz verification verified_at",
        )
        healthy = document.get("healthy")
        counts = document.get("counts")
        checks = document.get("checks")
        if not isinstance(healthy, bool) or not isinstance(counts, Mapping):
            raise FuzzingError("fuzz verification structure is invalid")
        _exact_keys(
            counts,
            ("verified", "changed", "missing", "invalid"),
            "fuzz verification counts",
        )
        if (
            not isinstance(checks, list)
            or len(checks) > MAX_WORKSPACE_SCAN_ENTRIES + MAX_LIST_RECORDS * 3 + 1
        ):
            raise FuzzingError("fuzz verification checks are invalid")
        actual_counts = {
            status: sum(
                1
                for check in checks
                if isinstance(check, Mapping) and check.get("status") == status
            )
            for status in ("verified", "changed", "missing", "invalid")
        }
        for field, actual in actual_counts.items():
            if (
                isinstance(counts.get(field), bool)
                or counts.get(field) != actual
            ):
                raise FuzzingError("fuzz verification counts are invalid")
        if healthy != (
            actual_counts["changed"]
            == actual_counts["missing"]
            == actual_counts["invalid"]
            == 0
        ):
            raise FuzzingError("fuzz verification health is inconsistent")
        for check in checks:
            if not isinstance(check, Mapping):
                raise FuzzingError("fuzz verification check is invalid")
            _exact_keys(
                check,
                (
                    "kind",
                    "relative_path",
                    "status",
                    "expected_sha256",
                    "current_sha256",
                    "message",
                ),
                "fuzz verification check",
            )
            _stored_text(check.get("kind"), "fuzz verification check kind")
            _stored_text(
                check.get("relative_path"),
                "fuzz verification relative_path",
                allow_empty=True,
                maximum=MAX_FIELD_CHARACTERS * 4,
            )
            if check.get("status") not in actual_counts:
                raise FuzzingError("fuzz verification check status is invalid")
            for field in ("expected_sha256", "current_sha256"):
                digest = check.get(field)
                if not isinstance(digest, str) or (
                    digest and not _SHA256_RE.fullmatch(digest)
                ):
                    raise FuzzingError(
                        f"fuzz verification check {field} is invalid"
                    )
            _stored_text(
                check.get("message"),
                "fuzz verification check message",
            )
        _boolean_boundary(
            document.get("boundary"),
            {
                "read_only_verification": True,
                "files_executed": False,
                "files_repaired": False,
                "vulnerability_confirmed": False,
                "point_in_time_hash_check": True,
            },
        )


def _reference(value: object, *, maximum: int) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise FuzzingError("stored fuzz file reference is invalid")
    relative_path = value.get("relative_path")
    size = value.get("bytes")
    digest = value.get("sha256")
    if (
        not isinstance(relative_path, str)
        or not relative_path
        or "\\" in relative_path
        or PurePosixPath(relative_path).is_absolute()
        or ".." in PurePosixPath(relative_path).parts
        or isinstance(size, bool)
        or not isinstance(size, int)
        or not 0 <= size <= maximum
        or not isinstance(digest, str)
        or not _SHA256_RE.fullmatch(digest)
    ):
        raise FuzzingError("stored fuzz file identity is invalid")
    return {
        "relative_path": relative_path,
        "bytes": size,
        "sha256": digest,
    }


def _copy_verified(
    source: Path,
    destination: Path,
    *,
    max_bytes: int,
    final_permissions: bool = True,
) -> dict[str, Any]:
    _regular_file(source, "fuzz input")
    before = source.stat(follow_symlinks=False)
    if before.st_size > max_bytes:
        raise FuzzingError(f"fuzz input exceeds the {max_bytes} byte limit")
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _reject_symlink(destination.parent)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    digest = hashlib.sha256()
    total = 0
    source_fd: int | None = None
    try:
        source_fd = os.open(source, flags)
        opened = os.fstat(source_fd)
        if not stat.S_ISREG(opened.st_mode) or not _same_file(before, opened):
            raise FuzzingError("fuzz input changed before it could be copied")
        with os.fdopen(source_fd, "rb", closefd=True) as input_stream:
            source_fd = None
            with destination.open("xb") as output_stream:
                while chunk := input_stream.read(1024 * 1024):
                    total += len(chunk)
                    if total > max_bytes:
                        raise FuzzingError(
                            f"fuzz input exceeds the {max_bytes} byte limit"
                        )
                    digest.update(chunk)
                    output_stream.write(chunk)
                output_stream.flush()
                os.fsync(output_stream.fileno())
            after_fd = os.fstat(input_stream.fileno())
        after_path = source.stat(follow_symlinks=False)
        if (
            source.is_symlink()
            or not _same_file(before, after_fd)
            or not _same_file(before, after_path)
            or total != before.st_size
        ):
            raise FuzzingError("fuzz input changed while it was being copied")
        if final_permissions:
            _restrict_payload(destination)
        return {"bytes": total, "sha256": digest.hexdigest()}
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    finally:
        if source_fd is not None:
            os.close(source_fd)


def _same_file(left: os.stat_result, right: os.stat_result) -> bool:
    return (
        left.st_dev == right.st_dev
        and left.st_ino == right.st_ino
        and left.st_size == right.st_size
        and left.st_mtime_ns == right.st_mtime_ns
    )


def _list_documents(
    root: Path,
    *,
    pattern: str,
    expected_type: str,
    limit: int,
    sort_field: str,
) -> list[dict[str, Any]]:
    if not root.is_dir() or root.is_symlink():
        return []
    documents: list[dict[str, Any]] = []
    for path in _bounded_sorted_paths(root.glob(pattern), MAX_LIST_RECORDS):
        try:
            documents.append(
                _load_document(
                    path,
                    expected_type=expected_type,
                    max_bytes=MAX_JOB_BYTES,
                )
            )
        except (OSError, FuzzingError):
            continue
    documents.sort(
        key=lambda item: (
            str(item.get(sort_field, "")),
            str(item.get("entry_id", "")),
        ),
        reverse=True,
    )
    return documents[:limit]


def _append_reference_check(
    checks: list[dict[str, Any]],
    workspace: Path,
    kind: str,
    reference: object,
    *,
    max_bytes: int,
) -> None:
    if not isinstance(reference, Mapping):
        checks.append(
            {
                "kind": kind,
                "relative_path": "",
                "status": "invalid",
                "expected_sha256": "",
                "current_sha256": "",
                "message": "stored file reference is invalid",
            }
        )
        return
    relative_path = reference.get("relative_path")
    expected_digest = reference.get("sha256")
    expected_bytes = reference.get("bytes")
    if (
        not isinstance(relative_path, str)
        or not isinstance(expected_digest, str)
        or isinstance(expected_bytes, bool)
        or not isinstance(expected_bytes, int)
    ):
        checks.append(
            {
                "kind": kind,
                "relative_path": str(relative_path or ""),
                "status": "invalid",
                "expected_sha256": str(expected_digest or ""),
                "current_sha256": "",
                "message": "stored file identity is invalid",
            }
        )
        return
    source = _workspace_reference(workspace, relative_path)
    if source is None or not source.exists():
        status = "missing"
        current_digest = ""
        message = "stored fuzzing file is missing"
    elif source.is_symlink() or not source.is_file():
        status = "invalid"
        current_digest = ""
        message = "stored fuzzing file is not a regular file"
    else:
        try:
            current_bytes = source.stat().st_size
            if current_bytes > max_bytes:
                raise FuzzingError(
                    f"stored fuzzing file exceeds the {max_bytes} byte limit"
                )
            current_digest = _sha256(source, max_bytes=max_bytes)
        except (OSError, FuzzingError) as exc:
            status = "invalid"
            current_digest = ""
            message = f"stored fuzzing file could not be read: {exc}"
        else:
            status = (
                "verified"
                if current_bytes == expected_bytes
                and current_digest == expected_digest
                else "changed"
            )
            message = (
                "stored fuzzing file matches its recorded identity"
                if status == "verified"
                else "stored fuzzing file differs from its recorded identity"
            )
    checks.append(
        {
            "kind": kind,
            "relative_path": relative_path,
            "status": status,
            "expected_sha256": expected_digest,
            "current_sha256": current_digest,
            "message": message,
        }
    )


def _workspace_reference(workspace: Path, relative_path: str) -> Path | None:
    relative = Path(relative_path)
    if relative.is_absolute():
        return None
    candidate = workspace / relative
    try:
        resolved = candidate.resolve(strict=False)
    except OSError:
        return None
    if resolved != workspace and workspace not in resolved.parents:
        return None
    return candidate


def _source_path(value: str | os.PathLike[str]) -> Path:
    path = Path(value).expanduser()
    return Path(os.path.abspath(path))


def _require_same_object(document: Mapping[str, Any], object_path: Path) -> None:
    reference = document.get("object")
    if not isinstance(reference, Mapping):
        raise FuzzingError("existing corpus entry has invalid object metadata")
    _verify_file_identity(
        object_path,
        reference.get("bytes"),
        reference.get("sha256"),
    )


def _verify_file_identity(path: Path, size: object, digest: object) -> None:
    _regular_file(path, "stored fuzz object")
    if (
        not isinstance(size, int)
        or not isinstance(digest, str)
        or path.stat().st_size != size
        or _sha256(path) != digest
    ):
        raise FuzzingError("stored fuzz object does not match its metadata")


def _bounded_sorted_paths(paths: Iterable[Path], limit: int) -> list[Path]:
    selected: list[Path] = []
    for path in paths:
        if len(selected) >= limit:
            break
        selected.append(path)
    return sorted(selected, key=lambda item: item.name)


def _walk_bounded(root: Path, limit: int) -> Iterable[Path]:
    count = 0
    stack = [root]
    while stack:
        directory = stack.pop()
        if directory.is_symlink() or not directory.is_dir():
            continue
        for path in directory.iterdir():
            count += 1
            if count > limit:
                raise FuzzingError(f"fuzz workspace scan exceeded {limit} entries")
            yield path
            if path.is_dir() and not path.is_symlink():
                stack.append(path)


def _bounded_child_count(root: Path, *, maximum: int) -> int:
    if not root.is_dir() or root.is_symlink():
        return 0
    count = 0
    for path in root.iterdir():
        if path.name.startswith("."):
            continue
        count += 1
        if count >= maximum:
            return count
    return count


def _invalid_check(path: Path, workspace: Path, message: str) -> dict[str, Any]:
    return {
        "kind": "metadata",
        "relative_path": _relative_or_name(path, workspace),
        "status": "invalid",
        "expected_sha256": "",
        "current_sha256": "",
        "message": message,
    }


def _relative_or_name(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _remove_created_tree(root: Path) -> None:
    if not root.exists() or root.is_symlink():
        return
    paths = sorted(root.rglob("*"), key=lambda item: len(item.parts), reverse=True)
    for path in paths:
        try:
            if path.is_dir() and not path.is_symlink():
                path.rmdir()
            else:
                path.unlink()
        except OSError:
            pass
    try:
        root.rmdir()
    except OSError:
        pass


def _regular_file(path: Path, label: str) -> None:
    try:
        result = path.stat(follow_symlinks=False)
    except OSError as exc:
        raise FuzzingError(f"{label} is unavailable: {exc}") from exc
    if path.is_symlink() or not stat.S_ISREG(result.st_mode):
        raise FuzzingError(f"{label} must be a regular non-symbolic-link file")


def _reject_symlink(path: Path) -> None:
    if path.is_symlink():
        raise FuzzingError(f"fuzz workspace path must not be a symbolic link: {path}")


def _require_managed_path(path: Path, boundary: Path) -> None:
    try:
        resolved_path = path.resolve(strict=False)
        resolved_boundary = boundary.resolve(strict=True)
    except OSError as exc:
        raise FuzzingError(f"fuzz workspace path is unavailable: {exc}") from exc
    if (
        resolved_path != resolved_boundary
        and resolved_boundary not in resolved_path.parents
    ):
        raise FuzzingError("fuzz workspace path escapes its managed job directory")
    current = path
    while True:
        if current.is_symlink():
            raise FuzzingError(
                f"fuzz workspace path must not be a symbolic link: {current}"
            )
        if current == boundary:
            return
        parent = current.parent
        if parent == current:
            raise FuzzingError("fuzz workspace boundary could not be reached")
        current = parent


def _reject_existing_symlink_ancestors(path: Path) -> None:
    current = path
    while True:
        if current.is_symlink():
            raise FuzzingError(
                f"fuzz metadata path must not contain a symbolic link: {current}"
            )
        parent = current.parent
        if parent == current:
            return
        current = parent


def _job_id(value: object) -> str:
    text = str(value).strip().casefold()
    if not _ID_RE.fullmatch(text):
        raise FuzzingError("fuzz job id must be a lowercase UUID")
    return text


def _adapter(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise FuzzingError(f"{field} must be a string")
    text = value.strip()
    if not _ADAPTER_RE.fullmatch(text):
        raise FuzzingError(
            f"{field} must use 1-128 letters, digits, dot, underscore, plus, or hyphen"
        )
    return text


def _stored_text(
    value: object,
    field: str,
    *,
    allow_empty: bool = False,
    maximum: int = MAX_FIELD_CHARACTERS,
) -> str:
    if not isinstance(value, str):
        raise FuzzingError(f"{field} must be a string")
    if (not allow_empty and not value.strip()) or len(value) > maximum:
        raise FuzzingError(f"{field} is empty or exceeds {maximum} characters")
    return value


def _stored_timestamp(value: object, field: str) -> str:
    text = _stored_text(value, field, maximum=128)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FuzzingError(f"{field} is not an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise FuzzingError(f"{field} must include a timezone")
    return text


def _boolean_boundary(
    value: object,
    required_fields: Mapping[str, bool],
) -> None:
    if not isinstance(value, Mapping):
        raise FuzzingError("fuzz document boundary is invalid")
    _exact_keys(value, tuple(required_fields), "fuzz document boundary")
    if any(
        not isinstance(value.get(field), bool)
        or value.get(field) != expected
        for field, expected in required_fields.items()
    ):
        raise FuzzingError("fuzz document boundary is invalid")


def _exact_keys(
    value: Mapping[str, Any],
    expected: tuple[str, ...],
    field: str,
) -> None:
    if set(value) != set(expected):
        raise FuzzingError(f"{field} fields do not match schema {SCHEMA_VERSION}")


def _text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FuzzingError(f"{field} must be a non-empty string")
    return value.strip()[:MAX_FIELD_CHARACTERS]


def _optional_text(value: object) -> str:
    return str(value or "").strip()[:MAX_FIELD_CHARACTERS]


def _bounded_int(field: str, value: object, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise FuzzingError(f"{field} must be an integer")
    if not minimum <= value <= maximum:
        raise FuzzingError(f"{field} must be from {minimum} to {maximum}")
    return value


def _bounded_revision(value: object) -> int:
    return _bounded_int("revision", value, 1, 2**31 - 2)


def _list_limit(limit: object) -> int:
    return _bounded_int("limit", limit, 0, MAX_LIST_RECORDS)


def _safe_suffix(path: Path) -> str:
    suffix = path.suffix.casefold()
    return suffix if re.fullmatch(r"\.[a-z0-9]{1,10}", suffix) else ".bin"


def _bucket_id(document: Mapping[str, Any]) -> str:
    bucket = document.get("bucket")
    if not isinstance(bucket, Mapping):
        return ""
    value = bucket.get("bucket_id")
    return value if isinstance(value, str) else ""


def _canonical_bytes(document: Mapping[str, Any]) -> bytes:
    return json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _sha256(path: Path, *, max_bytes: int | None = None) -> str:
    _regular_file(path, "fuzz file")
    before = path.stat(follow_symlinks=False)
    if max_bytes is not None and before.st_size > max_bytes:
        raise FuzzingError(f"fuzz file exceeds the {max_bytes} byte limit")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    digest = hashlib.sha256()
    total = 0
    descriptor: int | None = None
    try:
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or not _same_file(before, opened):
            raise FuzzingError("fuzz file changed before it could be hashed")
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            descriptor = None
            while chunk := stream.read(1024 * 1024):
                total += len(chunk)
                if max_bytes is not None and total > max_bytes:
                    raise FuzzingError(
                        f"fuzz file exceeds the {max_bytes} byte limit"
                    )
                digest.update(chunk)
            after_fd = os.fstat(stream.fileno())
        after_path = path.stat(follow_symlinks=False)
        if (
            path.is_symlink()
            or not _same_file(before, after_fd)
            or not _same_file(before, after_path)
            or total != before.st_size
        ):
            raise FuzzingError("fuzz file changed while it was being hashed")
    finally:
        if descriptor is not None:
            os.close(descriptor)
    return digest.hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _restrict_payload(path: Path) -> None:
    if os.name == "nt":
        return
    try:
        path.chmod(0o400)
    except OSError:
        pass


def _restrict_metadata(path: Path) -> None:
    if os.name == "nt":
        return
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _restrict_directory(path: Path) -> None:
    if os.name == "nt":
        return
    try:
        path.chmod(0o700)
    except OSError:
        pass
