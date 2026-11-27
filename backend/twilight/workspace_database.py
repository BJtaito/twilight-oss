from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from collections import Counter
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping


DATABASE_NAME = "workspace.sqlite3"
SCHEMA_VERSION = 2
SUPPORTED_SCHEMA_VERSIONS = frozenset({1, SCHEMA_VERSION})
APPLICATION_ID = 0x54574C54
DEFAULT_MAX_RECORDS = 10_000
MAX_INDEX_RECORDS = 100_000
MAX_DATABASE_BYTES = 512 * 1024 * 1024
MAX_METADATA_BYTES = 64 * 1024 * 1024
MAX_FIELD_CHARACTERS = 2_048
_KINDS = frozenset(
    {
        "history",
        "run",
        "dynamic",
        "fuzz-job",
        "fuzz-corpus",
        "fuzz-crash",
        "case",
        "report",
        "export",
    }
)


class WorkspaceDatabaseError(RuntimeError):
    """Raised when a workspace catalog cannot be created or trusted."""


@dataclass(frozen=True, slots=True)
class WorkspaceRecord:
    kind: str
    relative_path: str
    record_id: str
    title: str
    target: str
    status: str
    created_at: str
    summary: str
    source_size_bytes: int
    source_modified_ns: int
    source_sha256: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class WorkspaceIndexStatus:
    database_path: str
    exists: bool
    healthy: bool
    fresh: bool
    database_schema_version: int | None
    record_count: int
    counts: dict[str, int]
    indexed_at: str
    catalog_digest: str
    verified_count: int
    changed_count: int
    missing_count: int
    message: str

    def to_dict(self) -> dict[str, object]:
        return {
            "document_type": "twilight-workspace-index-status",
            "schema_version": "1.0",
            **asdict(self),
        }


class WorkspaceDatabase:
    """Rebuildable SQLite catalog for authoritative workspace artifacts."""

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root).expanduser().resolve()
        self.path = self.root / DATABASE_NAME

    def initialize(self) -> WorkspaceIndexStatus:
        self.root.mkdir(parents=True, exist_ok=True)
        self._reject_database_symlink()
        preexisting = self.path.exists() and self.path.stat().st_size > 0
        try:
            with closing(self._connect()) as connection:
                version = _user_version(connection)
                application_id = _application_id(connection)
                if preexisting and (
                    version not in SUPPORTED_SCHEMA_VERSIONS
                    or application_id != APPLICATION_ID
                ):
                    raise WorkspaceDatabaseError(
                        "existing workspace.sqlite3 is not a supported TWILIGHT catalog"
                    )
                if not preexisting:
                    _create_schema(connection)
                    _set_metadata(
                        connection,
                        {
                            "indexed_at": "",
                            "catalog_digest": _catalog_digest(()),
                            "record_count": "0",
                        },
                    )
                    connection.commit()
                elif version not in SUPPORTED_SCHEMA_VERSIONS:
                    raise WorkspaceDatabaseError(
                        f"unsupported workspace database schema: {version}"
                    )
        except sqlite3.DatabaseError as exc:
            raise WorkspaceDatabaseError(
                f"workspace database could not be initialized: {exc}"
            ) from exc
        _restrict_permissions(self.path)
        return self.inspect()

    def rebuild(
        self,
        *,
        max_records: int = DEFAULT_MAX_RECORDS,
        replace_invalid: bool = False,
    ) -> WorkspaceIndexStatus:
        if (
            isinstance(max_records, bool)
            or not 1 <= max_records <= MAX_INDEX_RECORDS
        ):
            raise WorkspaceDatabaseError(
                f"workspace index max_records must be from 1 to {MAX_INDEX_RECORDS}"
            )
        self.root.mkdir(parents=True, exist_ok=True)
        self._reject_database_symlink()
        current = self.inspect()
        if current.exists and not current.healthy and not replace_invalid:
            raise WorkspaceDatabaseError(
                "existing workspace SQLite index is invalid; move it aside or "
                "explicitly approve invalid-index replacement"
            )
        records = tuple(self._scan(max_records=max_records))
        temporary = self.root / f".{DATABASE_NAME}.{uuid.uuid4().hex}.tmp"
        try:
            with closing(self._connect(path=temporary)) as connection:
                _create_schema(connection)
                connection.executemany(
                    """
                    INSERT INTO records (
                        kind, relative_path, record_id, title, target, status,
                        created_at, summary, source_size_bytes,
                        source_modified_ns, source_sha256
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        (
                            record.kind,
                            record.relative_path,
                            record.record_id,
                            record.title,
                            record.target,
                            record.status,
                            record.created_at,
                            record.summary,
                            record.source_size_bytes,
                            record.source_modified_ns,
                            record.source_sha256,
                        )
                        for record in records
                    ),
                )
                _set_metadata(
                    connection,
                    {
                        "indexed_at": _now(),
                        "catalog_digest": _catalog_digest(records),
                        "record_count": str(len(records)),
                    },
                )
                connection.commit()
            _restrict_permissions(temporary)
            os.replace(temporary, self.path)
            _restrict_permissions(self.path)
        except (OSError, sqlite3.DatabaseError) as exc:
            raise WorkspaceDatabaseError(
                f"workspace index rebuild failed: {exc}"
            ) from exc
        finally:
            for candidate in (
                temporary,
                temporary.with_name(f"{temporary.name}-journal"),
                temporary.with_name(f"{temporary.name}-shm"),
                temporary.with_name(f"{temporary.name}-wal"),
            ):
                try:
                    candidate.unlink()
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
        return self.inspect()

    def inspect(self, *, verify_sources: bool = False) -> WorkspaceIndexStatus:
        if not self.path.exists():
            return WorkspaceIndexStatus(
                database_path=str(self.path),
                exists=False,
                healthy=False,
                fresh=False,
                database_schema_version=None,
                record_count=0,
                counts={},
                indexed_at="",
                catalog_digest="",
                verified_count=0,
                changed_count=0,
                missing_count=0,
                message="workspace SQLite index has not been created",
            )
        if self.path.is_symlink() or not self.path.is_file():
            return WorkspaceIndexStatus(
                database_path=str(self.path),
                exists=True,
                healthy=False,
                fresh=False,
                database_schema_version=None,
                record_count=0,
                counts={},
                indexed_at="",
                catalog_digest="",
                verified_count=0,
                changed_count=0,
                missing_count=0,
                message="workspace SQLite index must be a regular non-symbolic-link file",
            )
        try:
            database_size = self.path.stat().st_size
        except OSError as exc:
            return _invalid_status(
                self.path,
                None,
                f"workspace SQLite index could not be inspected: {exc}",
            )
        if database_size > MAX_DATABASE_BYTES:
            return _invalid_status(
                self.path,
                None,
                f"workspace SQLite index exceeds the {MAX_DATABASE_BYTES} byte limit",
            )
        try:
            with closing(self._connect(read_only=True)) as connection:
                version = _user_version(connection)
                application_id = _application_id(connection)
                quick_check = connection.execute("PRAGMA quick_check").fetchone()
                if (
                    version not in SUPPORTED_SCHEMA_VERSIONS
                    or application_id != APPLICATION_ID
                    or quick_check is None
                    or quick_check[0] != "ok"
                ):
                    reason = (
                        f"unsupported schema {version}"
                        if version not in SUPPORTED_SCHEMA_VERSIONS
                        else "SQLite application_id does not identify a TWILIGHT catalog"
                        if application_id != APPLICATION_ID
                        else "SQLite quick_check failed"
                    )
                    return _invalid_status(self.path, version, reason)
                record_count = int(
                    connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]
                )
                if record_count > MAX_INDEX_RECORDS:
                    return _invalid_status(
                        self.path,
                        version,
                        (
                            "workspace SQLite index exceeds the "
                            f"{MAX_INDEX_RECORDS} record limit"
                        ),
                    )
                metadata = _metadata(connection)
                rows = connection.execute(
                    """
                    SELECT kind, relative_path, record_id, title, target, status,
                           created_at, summary, source_size_bytes,
                           source_modified_ns, source_sha256
                    FROM records
                    ORDER BY kind, relative_path
                    """
                ).fetchall()
        except (OSError, sqlite3.DatabaseError) as exc:
            return _invalid_status(
                self.path,
                None,
                f"workspace SQLite index could not be read: {exc}",
            )

        try:
            records = tuple(_record_from_row(row) for row in rows)
        except (TypeError, ValueError, OverflowError) as exc:
            return _invalid_status(
                self.path,
                version,
                f"workspace SQLite index contains invalid record values: {exc}",
            )
        counts = dict(sorted(Counter(record.kind for record in records).items()))
        recorded_digest = metadata.get("catalog_digest", "")
        digest_matches = recorded_digest == _catalog_digest(records)
        recorded_count_matches = metadata.get("record_count") == str(len(records))
        if not digest_matches or not recorded_count_matches:
            return WorkspaceIndexStatus(
                database_path=str(self.path),
                exists=True,
                healthy=False,
                fresh=False,
                database_schema_version=version,
                record_count=len(records),
                counts=counts,
                indexed_at=metadata.get("indexed_at", ""),
                catalog_digest=recorded_digest,
                verified_count=0,
                changed_count=0,
                missing_count=0,
                message="workspace SQLite catalog metadata does not match its records",
            )

        verified = changed = missing = 0
        for record in records:
            source = self._source_path(record.relative_path)
            if source is None or not source.is_file() or source.is_symlink():
                missing += 1
                continue
            try:
                stat_result = source.stat()
            except OSError:
                missing += 1
                continue
            if (
                stat_result.st_size != record.source_size_bytes
                or stat_result.st_mtime_ns != record.source_modified_ns
            ):
                changed += 1
                continue
            if verify_sources:
                try:
                    digest = _sha256(source)
                except OSError:
                    missing += 1
                    continue
                if digest != record.source_sha256:
                    changed += 1
                else:
                    verified += 1
        fresh = (
            changed == 0
            and missing == 0
            and version == SCHEMA_VERSION
        )
        message = (
            (
                f"workspace SQLite schema {version} is readable but requires "
                f"a rebuild to schema {SCHEMA_VERSION}"
            )
            if version != SCHEMA_VERSION
            else
            f"workspace SQLite index is healthy; {verified} source records verified"
            if verify_sources and fresh
            else (
                "workspace SQLite index is healthy but source records changed or are missing"
                if not fresh
                else (
                    "workspace SQLite index metadata is fresh; source hashes were not rechecked"
                )
            )
        )
        return WorkspaceIndexStatus(
            database_path=str(self.path),
            exists=True,
            healthy=True,
            fresh=fresh,
            database_schema_version=version,
            record_count=len(records),
            counts=counts,
            indexed_at=metadata.get("indexed_at", ""),
            catalog_digest=recorded_digest,
            verified_count=verified,
            changed_count=changed,
            missing_count=missing,
            message=message,
        )

    def list_records(
        self,
        *,
        kinds: Iterable[str] = (),
        limit: int = 500,
    ) -> list[WorkspaceRecord]:
        if isinstance(limit, bool) or not 0 <= limit <= 10_000:
            raise WorkspaceDatabaseError("workspace record limit must be from 0 to 10000")
        selected = tuple(dict.fromkeys(str(kind) for kind in kinds))
        unknown = set(selected) - _KINDS
        if unknown:
            raise WorkspaceDatabaseError(
                f"unknown workspace record kinds: {', '.join(sorted(unknown))}"
            )
        status = self.inspect()
        if not status.healthy:
            raise WorkspaceDatabaseError(status.message)
        if limit == 0:
            return []
        query = (
            """
            SELECT kind, relative_path, record_id, title, target, status,
                   created_at, summary, source_size_bytes,
                   source_modified_ns, source_sha256
            FROM records
            """
        )
        parameters: list[object] = []
        if selected:
            query += f" WHERE kind IN ({','.join('?' for _ in selected)})"
            parameters.extend(selected)
        query += " ORDER BY created_at DESC, kind, relative_path LIMIT ?"
        parameters.append(limit)
        try:
            with closing(self._connect(read_only=True)) as connection:
                rows = connection.execute(query, parameters).fetchall()
        except sqlite3.DatabaseError as exc:
            raise WorkspaceDatabaseError(
                f"workspace SQLite records could not be read: {exc}"
            ) from exc
        return [_record_from_row(row) for row in rows]

    def _scan(self, *, max_records: int) -> Iterable[WorkspaceRecord]:
        count = 0
        for kind, source in self._candidate_paths():
            count += 1
            if count > max_records:
                raise WorkspaceDatabaseError(
                    f"workspace contains more than the {max_records} record limit"
                )
            yield self._record(kind, source)

    def _candidate_paths(self) -> Iterable[tuple[str, Path]]:
        for path in _regular_files(self.root / "history", "*.json"):
            yield "history", path
        for directory in _regular_directories(self.root / "runs"):
            source = directory / "run.json"
            if source.is_file() and not source.is_symlink():
                yield "run", source
        for directory in _regular_directories(self.root / "dynamic"):
            vm_result = directory / "result.json"
            result = directory / "output" / "result.json"
            session = directory / "session.json"
            if vm_result.is_file() and not vm_result.is_symlink():
                yield "dynamic", vm_result
            elif result.is_file() and not result.is_symlink():
                yield "dynamic", result
            elif session.is_file() and not session.is_symlink():
                yield "dynamic", session
        for directory in _regular_directories(self.root / "fuzzing"):
            job = directory / "job.json"
            if job.is_file() and not job.is_symlink():
                yield "fuzz-job", job
            for path in _regular_files(
                directory / "corpus" / "entries",
                "*.json",
            ):
                yield "fuzz-corpus", path
            for crash_directory in _regular_directories(directory / "crashes"):
                crash = crash_directory / "crash.json"
                if crash.is_file() and not crash.is_symlink():
                    yield "fuzz-crash", crash
        for path in _regular_files(self.root / "cases", "*.json"):
            yield "case", path
        for path in _recursive_regular_files(self.root / "reports"):
            yield "report", path
        for path in _recursive_regular_files(self.root / "exports"):
            yield "export", path

    def _record(self, kind: str, source: Path) -> WorkspaceRecord:
        relative_path = source.relative_to(self.root).as_posix()
        stat_result = source.stat()
        digest = _sha256(source)
        document: Mapping[str, Any] = {}
        invalid_message = ""
        if kind in {
            "history",
            "run",
            "dynamic",
            "fuzz-job",
            "fuzz-corpus",
            "fuzz-crash",
            "case",
        }:
            try:
                document = _load_bounded_json(source)
            except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
                invalid_message = str(exc)
        if invalid_message:
            return WorkspaceRecord(
                kind=kind,
                relative_path=relative_path,
                record_id="",
                title=source.name,
                target="",
                status="invalid",
                created_at=_mtime_iso(stat_result.st_mtime),
                summary=_bounded_text(invalid_message),
                source_size_bytes=stat_result.st_size,
                source_modified_ns=stat_result.st_mtime_ns,
                source_sha256=digest,
            )
        values = _record_values(kind, document, source, stat_result.st_mtime)
        return WorkspaceRecord(
            kind=kind,
            relative_path=relative_path,
            source_size_bytes=stat_result.st_size,
            source_modified_ns=stat_result.st_mtime_ns,
            source_sha256=digest,
            **values,
        )

    def _source_path(self, relative_path: str) -> Path | None:
        candidate = self.root / Path(relative_path)
        try:
            resolved = candidate.resolve(strict=False)
        except OSError:
            return None
        if resolved != self.root and self.root not in resolved.parents:
            return None
        return candidate

    def _connect(
        self,
        *,
        path: Path | None = None,
        read_only: bool = False,
    ) -> sqlite3.Connection:
        target = self.path if path is None else path
        if read_only:
            connection = sqlite3.connect(
                f"{target.as_uri()}?mode=ro",
                uri=True,
                timeout=5.0,
            )
        else:
            connection = sqlite3.connect(target, timeout=5.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        connection.execute("PRAGMA trusted_schema = OFF")
        if not read_only:
            connection.execute("PRAGMA journal_mode = DELETE")
            connection.execute("PRAGMA synchronous = FULL")
        return connection

    def _reject_database_symlink(self) -> None:
        if self.path.is_symlink():
            raise WorkspaceDatabaseError(
                "workspace SQLite index must not be a symbolic link"
            )
        if self.path.exists() and not self.path.is_file():
            raise WorkspaceDatabaseError(
                "workspace SQLite index path must be a regular file"
            )


def _create_schema(connection: sqlite3.Connection) -> None:
    connection.executescript(
        f"""
        PRAGMA application_id = {APPLICATION_ID};
        PRAGMA user_version = {SCHEMA_VERSION};
        CREATE TABLE IF NOT EXISTS metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS records (
            kind TEXT NOT NULL CHECK (
                kind IN (
                    'history', 'run', 'dynamic',
                    'fuzz-job', 'fuzz-corpus', 'fuzz-crash',
                    'case', 'report', 'export'
                )
            ),
            relative_path TEXT PRIMARY KEY,
            record_id TEXT NOT NULL,
            title TEXT NOT NULL,
            target TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            summary TEXT NOT NULL,
            source_size_bytes INTEGER NOT NULL CHECK (source_size_bytes >= 0),
            source_modified_ns INTEGER NOT NULL CHECK (source_modified_ns >= 0),
            source_sha256 TEXT NOT NULL CHECK (
                length(source_sha256) = 64
                AND source_sha256 NOT GLOB '*[^0-9a-f]*'
            )
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS records_created
            ON records(created_at DESC, kind, relative_path);
        CREATE INDEX IF NOT EXISTS records_kind
            ON records(kind, created_at DESC);
        """
    )


def _set_metadata(
    connection: sqlite3.Connection,
    values: Mapping[str, str],
) -> None:
    connection.executemany(
        """
        INSERT INTO metadata (key, value) VALUES (?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value
        """,
        sorted(values.items()),
    )


def _metadata(connection: sqlite3.Connection) -> dict[str, str]:
    return {
        str(row["key"]): str(row["value"])
        for row in connection.execute(
            "SELECT key, value FROM metadata ORDER BY key"
        )
    }


def _user_version(connection: sqlite3.Connection) -> int:
    row = connection.execute("PRAGMA user_version").fetchone()
    return int(row[0]) if row is not None else 0


def _application_id(connection: sqlite3.Connection) -> int:
    row = connection.execute("PRAGMA application_id").fetchone()
    return int(row[0]) if row is not None else 0


def _record_from_row(row: sqlite3.Row) -> WorkspaceRecord:
    return WorkspaceRecord(
        kind=str(row["kind"]),
        relative_path=str(row["relative_path"]),
        record_id=str(row["record_id"]),
        title=str(row["title"]),
        target=str(row["target"]),
        status=str(row["status"]),
        created_at=str(row["created_at"]),
        summary=str(row["summary"]),
        source_size_bytes=int(row["source_size_bytes"]),
        source_modified_ns=int(row["source_modified_ns"]),
        source_sha256=str(row["source_sha256"]),
    )


def _record_values(
    kind: str,
    document: Mapping[str, Any],
    source: Path,
    modified_at: float,
) -> dict[str, str]:
    fallback_time = _mtime_iso(modified_at)
    if kind == "history":
        return {
            "record_id": _text(document.get("id")),
            "title": _text(document.get("target"), source.name),
            "target": _text(document.get("target")),
            "status": _text(document.get("status"), "unknown"),
            "created_at": _text(document.get("created_at"), fallback_time),
            "summary": _bounded_text(_text(document.get("summary"))),
        }
    if kind == "run":
        return {
            "record_id": _text(document.get("run_id")),
            "title": _text(document.get("plugin_id"), source.parent.name),
            "target": _text(document.get("target")),
            "status": _text(document.get("status"), "unknown"),
            "created_at": _text(document.get("started_at"), fallback_time),
            "summary": _bounded_text(_text(document.get("message"))),
        }
    if kind == "dynamic":
        backend = _text(document.get("backend"), "windows-sandbox")
        return {
            "record_id": _text(document.get("session_id"), source.parent.name),
            "title": (
                "VM Agent ETW session"
                if backend == "vm-agent-etw"
                else "Windows Sandbox session"
            ),
            "target": _text(
                document.get("target_source") or document.get("target_sha256")
            ),
            "status": _text(document.get("status"), "recorded"),
            "created_at": _text(document.get("started_at"), fallback_time),
            "summary": _bounded_text(_text(document.get("message"))),
        }
    if kind == "fuzz-job":
        target = document.get("target")
        limits = document.get("limits")
        target_name = (
            _text(target.get("name"))
            if isinstance(target, Mapping)
            else ""
        )
        max_input = (
            limits.get("max_input_bytes")
            if isinstance(limits, Mapping)
            else 0
        )
        return {
            "record_id": _text(document.get("job_id")),
            "title": _text(document.get("name"), source.parent.name),
            "target": target_name,
            "status": _text(document.get("status"), "unknown"),
            "created_at": _text(document.get("updated_at"), fallback_time),
            "summary": _bounded_text(
                f"{_text(document.get('engine'), 'unknown engine')} · "
                f"max input {max_input} bytes"
            ),
        }
    if kind == "fuzz-corpus":
        stored = document.get("object")
        size = stored.get("bytes") if isinstance(stored, Mapping) else 0
        return {
            "record_id": _text(document.get("entry_id")),
            "title": _text(document.get("source_name"), source.name),
            "target": _text(document.get("job_id")),
            "status": "stored",
            "created_at": _text(document.get("created_at"), fallback_time),
            "summary": _bounded_text(
                f"{_text(document.get('origin'), 'unknown origin')} · {size} bytes"
            ),
        }
    if kind == "fuzz-crash":
        facts = document.get("reported_facts")
        bucket = document.get("bucket")
        crash_type = (
            _text(facts.get("crash_type"))
            if isinstance(facts, Mapping)
            else ""
        )
        bucket_id = (
            _text(bucket.get("bucket_id"))
            if isinstance(bucket, Mapping)
            else ""
        )
        return {
            "record_id": _text(document.get("crash_id")),
            "title": crash_type or "externally reported crash",
            "target": _text(document.get("job_id")),
            "status": "unreviewed",
            "created_at": _text(document.get("recorded_at"), fallback_time),
            "summary": _bounded_text(f"bucket {bucket_id[:16]}"),
        }
    if kind == "case":
        analyses = document.get("analyses")
        analysis_count = len(analyses) if isinstance(analyses, list) else 0
        return {
            "record_id": _text(document.get("id")),
            "title": _text(document.get("name"), source.stem),
            "target": "",
            "status": "active",
            "created_at": _text(
                document.get("updated_at") or document.get("created_at"),
                fallback_time,
            ),
            "summary": f"stored investigation case · {analysis_count} analyses",
        }
    return {
        "record_id": "",
        "title": source.name,
        "target": "",
        "status": "available",
        "created_at": fallback_time,
        "summary": f"{kind} artifact · {source.stat().st_size} bytes",
    }


def _regular_files(root: Path, pattern: str) -> Iterable[Path]:
    if not root.is_dir() or root.is_symlink():
        return
    for path in root.glob(pattern):
        if path.is_file() and not path.is_symlink():
            yield path


def _regular_directories(root: Path) -> Iterable[Path]:
    if not root.is_dir() or root.is_symlink():
        return
    for path in root.iterdir():
        if path.is_dir() and not path.is_symlink():
            yield path


def _recursive_regular_files(root: Path) -> Iterable[Path]:
    if not root.is_dir() or root.is_symlink():
        return
    for path in root.rglob("*"):
        try:
            relative_parts = path.relative_to(root).parts
        except ValueError:
            continue
        if any((root.joinpath(*relative_parts[:index])).is_symlink()
               for index in range(1, len(relative_parts) + 1)):
            continue
        if path.is_file() and not path.is_symlink():
            yield path


def _load_bounded_json(path: Path) -> Mapping[str, Any]:
    size = path.stat().st_size
    if size <= 0 or size > MAX_METADATA_BYTES:
        raise ValueError(
            f"metadata JSON must be from 1 byte to {MAX_METADATA_BYTES} bytes"
        )
    document = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(document, Mapping):
        raise ValueError("metadata JSON root must be an object")
    return document


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _catalog_digest(records: Iterable[WorkspaceRecord]) -> str:
    rows = [
        record.to_dict()
        for record in sorted(
            records,
            key=lambda item: (item.kind, item.relative_path),
        )
    ]
    payload = json.dumps(
        rows,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _invalid_status(
    path: Path,
    version: int | None,
    message: str,
) -> WorkspaceIndexStatus:
    return WorkspaceIndexStatus(
        database_path=str(path),
        exists=True,
        healthy=False,
        fresh=False,
        database_schema_version=version,
        record_count=0,
        counts={},
        indexed_at="",
        catalog_digest="",
        verified_count=0,
        changed_count=0,
        missing_count=0,
        message=message,
    )


def _text(value: object, fallback: str = "") -> str:
    selected = value if isinstance(value, str) and value else fallback
    return selected[:MAX_FIELD_CHARACTERS]


def _bounded_text(value: str, limit: int = MAX_FIELD_CHARACTERS) -> str:
    return value[:limit]


def _mtime_iso(value: float) -> str:
    return datetime.fromtimestamp(value, timezone.utc).isoformat()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _restrict_permissions(path: Path) -> None:
    if os.name == "nt":
        return
    try:
        path.chmod(0o600)
    except OSError:
        pass
