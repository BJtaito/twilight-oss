from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Mapping


PLAN_DOCUMENT_TYPE = "twilight-workspace-retention-plan"
RESULT_DOCUMENT_TYPE = "twilight-workspace-retention-result"
SCHEMA_VERSION = "1.0"
MAX_PLAN_BYTES = 16 * 1024 * 1024
MAX_HISTORY_BYTES = 16 * 1024 * 1024
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_SCAN_ENTRIES = 100_000
MAX_ENTRIES_PER_CANDIDATE = 10_000
MANAGED_ROOTS = frozenset({"history", "runs", "dynamic"})
PROTECTED_ROOTS = ("fuzzing", "cases", "reports", "exports")


class WorkspaceRetentionError(ValueError):
    """Raised when a retention plan cannot be created or applied safely."""


@dataclass(frozen=True, slots=True)
class RetentionPolicy:
    temporary_min_age_hours: int = 24
    terminal_history_min_age_days: int = 30
    run_min_age_days: int = 30
    dynamic_min_age_days: int = 30
    max_candidates: int = 1_000

    def __post_init__(self) -> None:
        _bounded_int(
            "temporary_min_age_hours", self.temporary_min_age_hours, 1, 24 * 365
        )
        _bounded_int(
            "terminal_history_min_age_days",
            self.terminal_history_min_age_days,
            1,
            3650,
        )
        _bounded_int("run_min_age_days", self.run_min_age_days, 1, 3650)
        _bounded_int("dynamic_min_age_days", self.dynamic_min_age_days, 1, 3650)
        _bounded_int("max_candidates", self.max_candidates, 1, 5_000)

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


@dataclass(slots=True)
class _ScanBudget:
    entries: int = 0

    def consume(self) -> None:
        self.entries += 1
        if self.entries > MAX_SCAN_ENTRIES:
            raise WorkspaceRetentionError(
                f"workspace scan exceeded {MAX_SCAN_ENTRIES:,} entries"
            )


def build_retention_plan(
    workspace: str | os.PathLike[str],
    *,
    policy: RetentionPolicy | None = None,
    now: datetime | None = None,
) -> dict[str, object]:
    root = _workspace_root(workspace)
    selected = policy or RetentionPolicy()
    current = _utc_now(now)
    budget = _ScanBudget()
    candidates: list[dict[str, object]] = []
    skipped: list[dict[str, str]] = []
    counts = {
        "terminal_history_scanned": 0,
        "run_directories_scanned": 0,
        "dynamic_directories_scanned": 0,
        "temporary_files_scanned": 0,
        "invalid_history": 0,
        "unverifiable": 0,
    }

    history_root = root / "history"
    if history_root.is_dir() and not history_root.is_symlink():
        for path in sorted(history_root.iterdir(), key=lambda item: item.name):
            budget.consume()
            if len(candidates) >= selected.max_candidates:
                break
            if path.is_symlink() or not path.is_file():
                if path.is_symlink():
                    _skip(skipped, path, root, "symbolic links are never cleanup candidates")
                    counts["unverifiable"] += 1
                continue
            try:
                if _is_temporary(path):
                    counts["temporary_files_scanned"] += 1
                    candidate = _file_candidate(
                        path,
                        root,
                        kind="incomplete-temporary",
                        reason="incomplete temporary workspace file",
                        minimum_age_seconds=selected.temporary_min_age_hours * 3600,
                        now=current,
                    )
                elif path.suffix.casefold() == ".json":
                    counts["terminal_history_scanned"] += 1
                    status = _terminal_history_status(path)
                    if status is None:
                        if path.stat().st_size > MAX_HISTORY_BYTES:
                            counts["unverifiable"] += 1
                            _skip(
                                skipped,
                                path,
                                root,
                                "history JSON is too large to classify safely",
                            )
                        elif not _valid_history_json(path):
                            counts["invalid_history"] += 1
                        continue
                    candidate = _file_candidate(
                        path,
                        root,
                        kind=f"{status}-history",
                        reason=f"terminal {status} analysis history",
                        minimum_age_seconds=selected.terminal_history_min_age_days
                        * 86400,
                        now=current,
                    )
                else:
                    continue
            except (OSError, WorkspaceRetentionError) as exc:
                counts["unverifiable"] += 1
                _skip(skipped, path, root, str(exc))
                continue
            if candidate is not None:
                candidates.append(candidate)

    for directory_name, kind, minimum_days, count_key in (
        ("runs", "plugin-run", selected.run_min_age_days, "run_directories_scanned"),
        (
            "dynamic",
            "dynamic-session",
            selected.dynamic_min_age_days,
            "dynamic_directories_scanned",
        ),
    ):
        managed_root = root / directory_name
        if not managed_root.is_dir() or managed_root.is_symlink():
            continue
        for path in sorted(managed_root.iterdir(), key=lambda item: item.name):
            budget.consume()
            counts[count_key] += 1
            if len(candidates) >= selected.max_candidates:
                break
            if path.is_symlink():
                counts["unverifiable"] += 1
                _skip(skipped, path, root, "symbolic links are never cleanup candidates")
                continue
            if not path.is_dir():
                continue
            try:
                snapshot = _directory_snapshot(path, budget)
            except WorkspaceRetentionError as exc:
                counts["unverifiable"] += 1
                _skip(skipped, path, root, str(exc))
                continue
            age_seconds = _age_seconds(snapshot["modified_ns"], current)
            if age_seconds < minimum_days * 86400:
                continue
            candidates.append(
                _candidate_document(
                    path,
                    root,
                    kind=kind,
                    reason=(
                        "isolated plugin execution artifacts"
                        if kind == "plugin-run"
                        else "completed disposable Sandbox session artifacts"
                    ),
                    expected_type="directory",
                    age_seconds=age_seconds,
                    snapshot=snapshot,
                )
            )

    candidates.sort(key=lambda row: (str(row["kind"]), str(row["relative_path"])))
    total_bytes = sum(int(row["size_bytes"]) for row in candidates)
    plan: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "document_type": PLAN_DOCUMENT_TYPE,
        "generated_at": current.isoformat(),
        "workspace": {
            "name": root.name or "TWILIGHT Workspace",
            "fingerprint": _workspace_fingerprint(root),
            "exists": True,
        },
        "policy": selected.to_dict(),
        "scan": {
            **counts,
            "entries_scanned": budget.entries,
            "candidate_count": len(candidates),
            "candidate_bytes": total_bytes,
            "candidate_limit_reached": len(candidates) >= selected.max_candidates,
            "skipped": skipped[:500],
        },
        "protected": {
            "roots": list(PROTECTED_ROOTS),
            "history_statuses": ["completed", "unrecognized", "invalid"],
            "workspace_metadata": True,
        },
        "candidates": candidates,
        "approval": {
            "cleanup_approved": False,
            "fresh_confirmation_required": True,
            "changed_candidates_are_skipped": True,
        },
        "boundary": (
            "This plan is a read-only cleanup preview. Cases, reports, exports, "
            "completed history, workspace metadata, symbolic links, and unrecognized "
            "paths are protected. Applying it requires fresh explicit approval and "
            "revalidates every candidate immediately before deletion. Directory digests "
            "cover names, types, sizes, and modification times; they are race guards, "
            "not content-integrity or chain-of-custody proof."
        ),
    }
    plan["plan_digest"] = _plan_digest(plan)
    return plan


def load_retention_plan(path: str | os.PathLike[str]) -> dict[str, object]:
    source = Path(path).expanduser()
    if source.is_symlink():
        raise WorkspaceRetentionError("symbolic-link retention plans are not opened")
    try:
        info = source.stat()
    except OSError as exc:
        raise WorkspaceRetentionError(f"retention plan was not found: {source}") from exc
    if not source.is_file() or info.st_size <= 0 or info.st_size > MAX_PLAN_BYTES:
        raise WorkspaceRetentionError(
            "retention plan must be a regular JSON file between 1 byte and 16 MiB"
        )
    try:
        document = json.loads(source.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise WorkspaceRetentionError(f"retention plan is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise WorkspaceRetentionError("retention plan root must be an object")
    validate_retention_plan(document)
    return document


def validate_retention_plan(plan: Mapping[str, object]) -> None:
    if plan.get("document_type") != PLAN_DOCUMENT_TYPE:
        raise WorkspaceRetentionError("retention plan document_type is not recognized")
    if plan.get("schema_version") != SCHEMA_VERSION:
        raise WorkspaceRetentionError(
            f"unsupported retention plan schema: {plan.get('schema_version')!r}"
        )
    workspace = plan.get("workspace")
    if not isinstance(workspace, Mapping) or not _sha256(workspace.get("fingerprint")):
        raise WorkspaceRetentionError("retention plan workspace fingerprint is invalid")
    policy = plan.get("policy")
    if not isinstance(policy, Mapping):
        raise WorkspaceRetentionError("retention plan policy is missing")
    selected_policy = _policy_from_mapping(policy)
    candidates = plan.get("candidates")
    if not isinstance(candidates, list) or len(candidates) > 5_000:
        raise WorkspaceRetentionError("retention plan candidates are invalid")
    approval = plan.get("approval")
    if (
        not isinstance(approval, Mapping)
        or approval.get("cleanup_approved") is not False
        or approval.get("fresh_confirmation_required") is not True
        or approval.get("changed_candidates_are_skipped") is not True
    ):
        raise WorkspaceRetentionError(
            "retention plans cannot store cleanup approval"
        )
    seen: set[str] = set()
    for row in candidates:
        if not isinstance(row, Mapping):
            raise WorkspaceRetentionError("retention candidate must be an object")
        relative = _validated_relative_path(row.get("relative_path"))
        if relative.as_posix() in seen:
            raise WorkspaceRetentionError("retention plan contains duplicate paths")
        seen.add(relative.as_posix())
        if row.get("expected_type") not in {"file", "directory"}:
            raise WorkspaceRetentionError("retention candidate type is invalid")
        kind = row.get("kind")
        expected_shape = {
            "incomplete-temporary": ("history", "file"),
            "failed-history": ("history", "file"),
            "cancelled-history": ("history", "file"),
            "plugin-run": ("runs", "directory"),
            "dynamic-session": ("dynamic", "directory"),
        }.get(kind)
        if expected_shape != (relative.parts[0], row.get("expected_type")):
            raise WorkspaceRetentionError(
                "retention candidate kind, path, and type do not match"
            )
        if not _sha256(row.get("snapshot_digest")):
            raise WorkspaceRetentionError("retention candidate digest is invalid")
        for key in ("size_bytes", "entry_count", "modified_ns"):
            value = row.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise WorkspaceRetentionError(
                    f"retention candidate {key} is invalid"
                )
        age_seconds = row.get("age_seconds")
        if (
            isinstance(age_seconds, bool)
            or not isinstance(age_seconds, int)
            or age_seconds < _minimum_age_seconds(str(kind), selected_policy)
        ):
            raise WorkspaceRetentionError(
                "retention candidate does not meet its policy age"
            )
    supplied = plan.get("plan_digest")
    if not _sha256(supplied) or supplied != _plan_digest(plan):
        raise WorkspaceRetentionError("retention plan digest does not match its content")


def apply_retention_plan(
    workspace: str | os.PathLike[str],
    plan: Mapping[str, object],
    *,
    approve_cleanup: bool,
) -> dict[str, object]:
    if not approve_cleanup:
        raise WorkspaceRetentionError("cleanup requires fresh explicit approval")
    validate_retention_plan(plan)
    root = _workspace_root(workspace)
    workspace_info = plan["workspace"]
    assert isinstance(workspace_info, Mapping)
    if workspace_info.get("fingerprint") != _workspace_fingerprint(root):
        raise WorkspaceRetentionError(
            "retention plan belongs to a different workspace"
        )
    policy_info = plan["policy"]
    assert isinstance(policy_info, Mapping)
    selected_policy = _policy_from_mapping(policy_info)
    current_time = datetime.now(timezone.utc)

    entries: list[dict[str, object]] = []
    budget = _ScanBudget()
    for raw in plan["candidates"]:
        assert isinstance(raw, Mapping)
        relative = _validated_relative_path(raw.get("relative_path"))
        target = root.joinpath(*relative.parts)
        row = {
            "candidate_id": str(raw.get("candidate_id") or ""),
            "kind": str(raw.get("kind") or ""),
            "relative_path": relative.as_posix(),
            "status": "skipped",
            "message": "",
        }
        try:
            current = _current_candidate_snapshot(
                target, str(raw["expected_type"]), budget
            )
            if current is None:
                row["status"] = "missing"
                row["message"] = "candidate no longer exists"
            else:
                _revalidate_candidate_semantics(target, relative, raw)
            if (
                current is not None
                and _age_seconds(current["modified_ns"], current_time)
                < _minimum_age_seconds(str(raw["kind"]), selected_policy)
            ):
                row["status"] = "changed"
                row["message"] = "candidate no longer meets the approved age policy"
            elif current is not None and not _snapshot_matches(raw, current):
                row["status"] = "changed"
                row["message"] = "candidate changed after the preview and was not removed"
            elif current is not None and str(raw["expected_type"]) == "file":
                target.unlink()
                row["status"] = "removed"
                row["message"] = "verified file removed"
            elif current is not None:
                _remove_verified_tree(target)
                row["status"] = "removed"
                row["message"] = "verified directory removed"
        except (OSError, WorkspaceRetentionError) as exc:
            row["status"] = "blocked"
            row["message"] = str(exc)
        entries.append(row)

    statuses = {name: 0 for name in ("removed", "changed", "missing", "blocked")}
    for row in entries:
        status_name = str(row["status"])
        statuses[status_name] = statuses.get(status_name, 0) + 1
    return {
        "schema_version": SCHEMA_VERSION,
        "document_type": RESULT_DOCUMENT_TYPE,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "workspace": {
            "name": root.name or "TWILIGHT Workspace",
            "fingerprint": _workspace_fingerprint(root),
        },
        "source_plan_digest": plan["plan_digest"],
        "approval": {
            "cleanup_approved": True,
            "approval_not_persisted": True,
        },
        "counts": {"total": len(entries), **statuses},
        "entries": entries,
        "boundary": (
            "Only unchanged candidates from the approved plan were removed. Missing, "
            "changed, linked, reparse, special, protected, or unverifiable paths were "
            "not removed. This result records cleanup mechanics, not evidence disposal "
            "authority, malware safety, or chain-of-custody status."
        ),
    }


def write_retention_json(
    document: Mapping[str, object],
    destination: str | os.PathLike[str],
) -> Path:
    path = Path(destination).expanduser()
    if path.suffix.casefold() != ".json":
        path = path.with_suffix(".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(dict(document), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    os.replace(temporary, path)
    return path.resolve()


def _workspace_root(workspace: str | os.PathLike[str]) -> Path:
    supplied = Path(workspace).expanduser()
    if supplied.is_symlink():
        raise WorkspaceRetentionError("workspace root must not be a symbolic link")
    try:
        root = supplied.resolve(strict=True)
    except OSError as exc:
        raise WorkspaceRetentionError(f"workspace was not found: {supplied}") from exc
    if not root.is_dir():
        raise WorkspaceRetentionError("workspace root must be an existing directory")
    return root


def _terminal_history_status(path: Path) -> str | None:
    try:
        info = path.stat()
        if info.st_size <= 0 or info.st_size > MAX_HISTORY_BYTES:
            return None
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    if not isinstance(document, Mapping):
        return None
    status_name = document.get("status")
    return status_name if status_name in {"failed", "cancelled"} else None


def _valid_history_json(path: Path) -> bool:
    try:
        info = path.stat()
        if info.st_size <= 0 or info.st_size > MAX_HISTORY_BYTES:
            return False
        return isinstance(json.loads(path.read_text(encoding="utf-8")), Mapping)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return False


def _file_candidate(
    path: Path,
    root: Path,
    *,
    kind: str,
    reason: str,
    minimum_age_seconds: int,
    now: datetime,
) -> dict[str, object] | None:
    snapshot = _file_snapshot(path)
    age_seconds = _age_seconds(snapshot["modified_ns"], now)
    if age_seconds < minimum_age_seconds:
        return None
    return _candidate_document(
        path,
        root,
        kind=kind,
        reason=reason,
        expected_type="file",
        age_seconds=age_seconds,
        snapshot=snapshot,
    )


def _candidate_document(
    path: Path,
    root: Path,
    *,
    kind: str,
    reason: str,
    expected_type: str,
    age_seconds: int,
    snapshot: Mapping[str, int | str],
) -> dict[str, object]:
    relative = path.relative_to(root).as_posix()
    identity = hashlib.sha256(
        (
            relative
            + "\0"
            + str(snapshot["digest"])
            + "\0"
            + expected_type
        ).encode("utf-8")
    ).hexdigest()[:20]
    return {
        "candidate_id": identity,
        "kind": kind,
        "relative_path": relative,
        "expected_type": expected_type,
        "reason": reason,
        "age_seconds": age_seconds,
        "last_modified_at": datetime.fromtimestamp(
            int(snapshot["modified_ns"]) / 1_000_000_000,
            tz=timezone.utc,
        ).isoformat(),
        "modified_ns": int(snapshot["modified_ns"]),
        "size_bytes": int(snapshot["size_bytes"]),
        "entry_count": int(snapshot["entry_count"]),
        "snapshot_digest": str(snapshot["digest"]),
    }


def _current_candidate_snapshot(
    path: Path, expected_type: str, budget: _ScanBudget
) -> dict[str, int | str] | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if _is_link_or_reparse(info):
        raise WorkspaceRetentionError("linked or reparse candidates are not removed")
    if expected_type == "file":
        if not stat.S_ISREG(info.st_mode):
            raise WorkspaceRetentionError("candidate is no longer a regular file")
        return _file_snapshot(path)
    if not stat.S_ISDIR(info.st_mode):
        raise WorkspaceRetentionError("candidate is no longer a directory")
    return _directory_snapshot(path, budget)


def _revalidate_candidate_semantics(
    target: Path,
    relative: PurePosixPath,
    candidate: Mapping[str, object],
) -> None:
    kind = candidate.get("kind")
    if kind == "incomplete-temporary":
        if relative.parts[0] != "history" or not _is_temporary(target):
            raise WorkspaceRetentionError(
                "temporary candidate no longer matches the protected policy"
            )
    elif kind in {"failed-history", "cancelled-history"}:
        required_status = str(kind).removesuffix("-history")
        if (
            relative.parts[0] != "history"
            or _terminal_history_status(target) != required_status
        ):
            raise WorkspaceRetentionError(
                "terminal history candidate no longer has its recorded status"
            )
    elif kind == "plugin-run":
        if relative.parts[0] != "runs":
            raise WorkspaceRetentionError("plugin run candidate is outside runs")
    elif kind == "dynamic-session":
        if relative.parts[0] != "dynamic":
            raise WorkspaceRetentionError(
                "dynamic candidate is outside dynamic sessions"
            )
    else:
        raise WorkspaceRetentionError("retention candidate kind is not supported")


def _file_snapshot(path: Path) -> dict[str, int | str]:
    info = path.lstat()
    if _is_link_or_reparse(info) or not stat.S_ISREG(info.st_mode):
        raise WorkspaceRetentionError("candidate is not a regular unlinked file")
    if info.st_size > MAX_FILE_BYTES:
        raise WorkspaceRetentionError(
            f"single cleanup file exceeds {MAX_FILE_BYTES // (1024 * 1024)} MiB"
        )
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    after = path.lstat()
    if (
        after.st_size != info.st_size
        or after.st_mtime_ns != info.st_mtime_ns
        or after.st_ino != info.st_ino
    ):
        raise WorkspaceRetentionError("candidate changed while it was inspected")
    return {
        "size_bytes": info.st_size,
        "entry_count": 1,
        "modified_ns": info.st_mtime_ns,
        "digest": digest.hexdigest(),
    }


def _directory_snapshot(
    root: Path, budget: _ScanBudget
) -> dict[str, int | str]:
    base_info = root.lstat()
    if _is_link_or_reparse(base_info) or not stat.S_ISDIR(base_info.st_mode):
        raise WorkspaceRetentionError("candidate directory is linked or invalid")
    inventory: list[str] = []
    size_bytes = 0
    entry_count = 0
    newest_ns = base_info.st_mtime_ns

    def walk(current: Path) -> None:
        nonlocal size_bytes, entry_count, newest_ns
        try:
            with os.scandir(current) as scanner:
                entries = sorted(scanner, key=lambda item: item.name)
        except OSError as exc:
            raise WorkspaceRetentionError(
                f"candidate directory could not be inspected: {exc}"
            ) from exc
        for entry in entries:
            budget.consume()
            entry_count += 1
            if entry_count > MAX_ENTRIES_PER_CANDIDATE:
                raise WorkspaceRetentionError(
                    f"candidate directory exceeds {MAX_ENTRIES_PER_CANDIDATE:,} entries"
                )
            info = entry.stat(follow_symlinks=False)
            if _is_link_or_reparse(info):
                raise WorkspaceRetentionError(
                    "candidate directory contains a link or reparse point"
                )
            path = Path(entry.path)
            relative = path.relative_to(root).as_posix()
            newest_ns = max(newest_ns, info.st_mtime_ns)
            if stat.S_ISDIR(info.st_mode):
                inventory.append(
                    f"d\0{relative}\0{info.st_mtime_ns}"
                )
                walk(path)
            elif stat.S_ISREG(info.st_mode):
                size_bytes += info.st_size
                inventory.append(
                    f"f\0{relative}\0{info.st_size}\0{info.st_mtime_ns}"
                )
            else:
                raise WorkspaceRetentionError(
                    "candidate directory contains a special file"
                )

    walk(root)
    return {
        "size_bytes": size_bytes,
        "entry_count": entry_count,
        "modified_ns": newest_ns,
        "digest": hashlib.sha256(
            "\n".join(inventory).encode("utf-8")
        ).hexdigest(),
    }


def _snapshot_matches(
    recorded: Mapping[str, object],
    current: Mapping[str, int | str],
) -> bool:
    return all(
        recorded.get(key) == current.get(mapped)
        for key, mapped in (
            ("snapshot_digest", "digest"),
            ("size_bytes", "size_bytes"),
            ("entry_count", "entry_count"),
            ("modified_ns", "modified_ns"),
        )
    )


def _remove_verified_tree(root: Path) -> None:
    with os.scandir(root) as scanner:
        entries = sorted(scanner, key=lambda item: item.name)
    for entry in entries:
        info = entry.stat(follow_symlinks=False)
        if _is_link_or_reparse(info):
            raise WorkspaceRetentionError(
                "candidate changed to include a link or reparse point"
            )
        path = Path(entry.path)
        if stat.S_ISDIR(info.st_mode):
            _remove_verified_tree(path)
        elif stat.S_ISREG(info.st_mode):
            path.unlink()
        else:
            raise WorkspaceRetentionError(
                "candidate changed to include a special file"
            )
    root.rmdir()


def _validated_relative_path(value: object) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value:
        raise WorkspaceRetentionError("retention candidate path is invalid")
    relative = PurePosixPath(value)
    if (
        relative.is_absolute()
        or not relative.parts
        or any(part in {"", ".", ".."} for part in relative.parts)
        or relative.parts[0] not in MANAGED_ROOTS
    ):
        raise WorkspaceRetentionError("retention candidate escapes managed roots")
    if relative.parts[0] == "history" and len(relative.parts) != 2:
        raise WorkspaceRetentionError("history cleanup candidates must be direct files")
    if relative.parts[0] in {"runs", "dynamic"} and len(relative.parts) != 2:
        raise WorkspaceRetentionError(
            "run and dynamic cleanup candidates must be direct session directories"
        )
    return relative


def _workspace_fingerprint(root: Path) -> str:
    normalized = os.path.normcase(str(root))
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _plan_digest(plan: Mapping[str, object]) -> str:
    canonical = {key: value for key, value in plan.items() if key != "plan_digest"}
    return hashlib.sha256(
        json.dumps(
            canonical,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


def _age_seconds(modified_ns: int | str, now: datetime) -> int:
    modified = datetime.fromtimestamp(int(modified_ns) / 1_000_000_000, timezone.utc)
    return max(0, int((now - modified).total_seconds()))


def _utc_now(now: datetime | None) -> datetime:
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        raise WorkspaceRetentionError("retention clock must include a timezone")
    return current.astimezone(timezone.utc)


def _is_temporary(path: Path) -> bool:
    folded = path.name.casefold()
    return folded.endswith((".tmp", ".partial", ".incomplete"))


def _is_link_or_reparse(info: os.stat_result) -> bool:
    attributes = getattr(info, "st_file_attributes", 0)
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return stat.S_ISLNK(info.st_mode) or bool(attributes & reparse)


def _skip(
    skipped: list[dict[str, str]], path: Path, root: Path, reason: str
) -> None:
    try:
        relative = path.relative_to(root).as_posix()
    except ValueError:
        relative = "(outside workspace)"
    skipped.append({"relative_path": relative, "reason": reason})


def _policy_int(policy: Mapping[str, object], key: str) -> int:
    value = policy.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise WorkspaceRetentionError(f"retention policy {key} is invalid")
    return value


def _policy_from_mapping(policy: Mapping[str, object]) -> RetentionPolicy:
    return RetentionPolicy(
        temporary_min_age_hours=_policy_int(policy, "temporary_min_age_hours"),
        terminal_history_min_age_days=_policy_int(
            policy, "terminal_history_min_age_days"
        ),
        run_min_age_days=_policy_int(policy, "run_min_age_days"),
        dynamic_min_age_days=_policy_int(policy, "dynamic_min_age_days"),
        max_candidates=_policy_int(policy, "max_candidates"),
    )


def _minimum_age_seconds(kind: str, policy: RetentionPolicy) -> int:
    if kind == "incomplete-temporary":
        return policy.temporary_min_age_hours * 3600
    if kind in {"failed-history", "cancelled-history"}:
        return policy.terminal_history_min_age_days * 86400
    if kind == "plugin-run":
        return policy.run_min_age_days * 86400
    if kind == "dynamic-session":
        return policy.dynamic_min_age_days * 86400
    raise WorkspaceRetentionError("retention candidate kind is not supported")


def _bounded_int(name: str, value: int, minimum: int, maximum: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise WorkspaceRetentionError(f"{name} must be an integer")
    if value < minimum or value > maximum:
        raise WorkspaceRetentionError(
            f"{name} must be between {minimum} and {maximum}"
        )


def _sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )
