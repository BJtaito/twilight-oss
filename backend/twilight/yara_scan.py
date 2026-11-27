from __future__ import annotations

import hashlib
import math
import os
import stat
import time
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass
from itertools import islice
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING, Literal

from twilight.local_file import LocalFileError, LocalFileTooLarge, is_link, read_local_file, resolve_local_path

if TYPE_CHECKING:
    import yara_x


MAX_YARA_FILE_BYTES = 32 * 1024 * 1024
MAX_YARA_RULE_BYTES = 64 * 1024
YARA_SCAN_SECONDS = 5
MAX_YARA_MATCH_ROWS = 256
MAX_YARA_FOLDER_FILES = 256
MAX_YARA_FOLDER_ENTRIES = 4096
MAX_YARA_FOLDER_DEPTH = 8
MAX_YARA_FOLDER_BYTES = 256 * 1024 * 1024
YARA_FOLDER_SECONDS = 30


class YaraScanError(ValueError):
    """A local file or rule could not be checked."""


def _yara_x() -> ModuleType:
    # YARA-X is a compiled extension. Import it only when a scan runs, so a
    # missing or blocked wheel disables this check instead of the whole CLI/GUI.
    try:
        import yara_x
    except ImportError as exc:
        raise YaraScanError(
            "YARA-X is not available. Install the yara-x package to use YARA checks."
        ) from exc
    return yara_x


@dataclass(frozen=True, slots=True)
class YaraRuleMatch:
    namespace: str
    name: str


@dataclass(frozen=True, slots=True)
class YaraFileResult:
    file_name: str
    bytes_read: int
    file_sha256: str
    rule_name: str
    rule_sha256: str
    match_count: int
    matches: tuple[YaraRuleMatch, ...]


@dataclass(frozen=True, slots=True)
class YaraFolderEntry:
    relative_path: str
    status: Literal["matched", "no-match", "excluded", "skipped", "error"]
    detail: str = ""
    bytes_read: int | None = None
    file_sha256: str | None = None
    match_count: int = 0
    matches: tuple[YaraRuleMatch, ...] = ()


@dataclass(frozen=True, slots=True)
class YaraFolderResult:
    folder_name: str
    recursive: bool
    rule_name: str
    rule_sha256: str
    entries: tuple[YaraFolderEntry, ...]
    limit_reasons: tuple[str, ...]

    @property
    def files_scanned(self) -> int:
        return sum(row.status in ("matched", "no-match") for row in self.entries)

    @property
    def files_matched(self) -> int:
        return sum(row.status == "matched" for row in self.entries)

    @property
    def not_scanned(self) -> int:
        return sum(row.status in ("skipped", "error") for row in self.entries)

    @property
    def complete(self) -> bool:
        return not self.limit_reasons and self.not_scanned == 0


def yara_result_document(result: YaraFileResult | YaraFolderResult) -> dict:
    document = asdict(result)
    if isinstance(result, YaraFolderResult):
        document.update(
            complete=result.complete, files_scanned=result.files_scanned,
            files_matched=result.files_matched, not_scanned=result.not_scanned,
        )
    return document


@dataclass(frozen=True, slots=True)
class _RuleFile:
    path: Path
    sha256: str
    scanner: yara_x.Scanner


class _ReadLimitError(YaraScanError):
    def __init__(self, label: str, limit: int, size: int) -> None:
        super().__init__(f"{label} exceeds the {limit:,}-byte limit.")
        self.size = size


def scan_yara_file(target: Path, rules: Path) -> YaraFileResult:
    """Match one read-only snapshot against a single local rule file."""
    prepared = _load_rules(rules)
    data = _read_file(target, MAX_YARA_FILE_BYTES, "Selected file")
    count, matches = _match(prepared.scanner, data, YARA_SCAN_SECONDS)
    return YaraFileResult(
        target.name, len(data), hashlib.sha256(data).hexdigest(),
        prepared.path.name, prepared.sha256, count, matches,
    )


def scan_yara_folder(
    folder: Path, rules: Path, *, recursive: bool = False, cancelled: Callable[[], bool] | None = None,
) -> YaraFolderResult:
    """Check regular files in a selected folder with one set of compiled rules."""
    root = _local_path(folder, "Selected folder", directory=True)
    prepared = _load_rules(rules)
    directories = deque([(root, 0)])
    rows: list[YaraFolderEntry] = []
    limits: set[str] = set()
    entries_left, files_left = MAX_YARA_FOLDER_ENTRIES, MAX_YARA_FOLDER_FILES
    bytes_left = MAX_YARA_FOLDER_BYTES
    deadline = time.monotonic() + YARA_FOLDER_SECONDS
    stop = False

    def stop_reason() -> str | None:
        if cancelled is not None and cancelled():
            return "cancelled"
        return "time" if time.monotonic() >= deadline else None

    while directories and not stop:
        if reason := stop_reason():
            limits.add(reason)
            break
        if not entries_left:
            limits.add("entries")
            break
        directory, depth = directories.popleft()
        try:
            local = _local_path(directory, "Folder", directory=True, within=root)
            with os.scandir(local) as listing:
                children = list(islice(listing, entries_left + 1))
        except (OSError, YaraScanError) as exc:
            if directory == root:
                raise YaraScanError("The selected folder could not be listed.") from exc
            rows.append(YaraFolderEntry(directory.relative_to(root).as_posix(), "error", "Folder could not be listed."))
            continue
        if len(children) > entries_left:
            limits.add("entries")
            children = children[:entries_left]
        entries_left -= len(children)

        for child in sorted(children, key=lambda item: (item.name.casefold(), item.name)):
            if reason := stop_reason():
                limits.add(reason)
                stop = True
                break
            path = Path(child.path)
            relative = path.relative_to(root).as_posix()
            try:
                info = child.stat(follow_symlinks=False)
            except OSError:
                rows.append(YaraFolderEntry(relative, "error", "File type could not be read."))
                continue
            if is_link(info):
                rows.append(YaraFolderEntry(relative, "excluded", "Link or reparse point."))
                continue
            if stat.S_ISDIR(info.st_mode):
                if recursive:
                    if depth < MAX_YARA_FOLDER_DEPTH:
                        directories.append((path, depth + 1))
                    else:
                        limits.add("depth")
                        rows.append(YaraFolderEntry(relative, "skipped", "Folder depth limit."))
                continue
            if not stat.S_ISREG(info.st_mode) or path == prepared.path:
                reason = "Selected rule file." if path == prepared.path else "Not a regular file."
                rows.append(YaraFolderEntry(relative, "excluded", reason))
                continue
            if not files_left:
                limits.add("files")
                rows.append(YaraFolderEntry(relative, "skipped", "Folder file count limit."))
                stop = True
                break
            files_left -= 1
            try:
                data = _read_file(path, min(bytes_left, MAX_YARA_FILE_BYTES), "File", within=root)
            except _ReadLimitError as exc:
                if exc.size > MAX_YARA_FILE_BYTES:
                    detail = "Per-file size limit."
                else:
                    limits.add("bytes")
                    detail = "Folder byte limit."
                rows.append(YaraFolderEntry(relative, "skipped", detail))
                continue
            except YaraScanError as exc:
                rows.append(YaraFolderEntry(relative, "error", str(exc)))
                continue
            bytes_left -= len(data)
            remaining = math.ceil(deadline - time.monotonic())
            if (reason := stop_reason()) or remaining <= 0:
                limits.add(reason or "time")
                detail = "Folder scan stopped." if reason == "cancelled" else "Folder time limit."
                rows.append(YaraFolderEntry(relative, "skipped", detail))
                stop = True
                break
            digest = hashlib.sha256(data).hexdigest()
            try:
                count, matches = _match(prepared.scanner, data, min(YARA_SCAN_SECONDS, remaining))
            except YaraScanError as exc:
                rows.append(YaraFolderEntry(relative, "error", str(exc), len(data), digest))
                continue
            rows.append(YaraFolderEntry(
                relative, "matched" if count else "no-match", bytes_read=len(data),
                file_sha256=digest, match_count=count, matches=matches,
            ))

    return YaraFolderResult(
        root.name or str(root.anchor), recursive, prepared.path.name, prepared.sha256,
        tuple(rows), tuple(sorted(limits)),
    )


def _load_rules(rules: Path) -> _RuleFile:
    if rules.suffix.lower() not in (".yar", ".yara"):
        raise YaraScanError("Choose a .yar or .yara rule file.")
    rules = _local_path(rules, "Rule file")
    rule_bytes = _read_file(rules, MAX_YARA_RULE_BYTES, "Rule file")
    try:
        source = rule_bytes.decode("utf-8-sig")
    except UnicodeError as exc:
        raise YaraScanError("The rule file must be UTF-8.") from exc
    if not source.strip():
        raise YaraScanError("The rule file is empty.")

    yara_x = _yara_x()
    compiler = yara_x.Compiler()
    compiler.enable_includes(False)
    try:
        compiler.add_source(source)
        compiled = compiler.build()
    except yara_x.CompileError as exc:
        raise YaraScanError(f"YARA-X could not compile the rules: {str(exc)[:1000]}") from exc

    return _RuleFile(rules, hashlib.sha256(rule_bytes).hexdigest(), yara_x.Scanner(compiled))


def _match(scanner: yara_x.Scanner, data: bytes, timeout: int) -> tuple[int, tuple[YaraRuleMatch, ...]]:
    yara_x = _yara_x()
    scanner.set_timeout(timeout)
    try:
        matches = scanner.scan(data).matching_rules
    except yara_x.TimeoutError as exc:
        raise YaraScanError(f"YARA-X reached its {timeout}-second scan limit.") from exc
    except yara_x.ScanError as exc:
        raise YaraScanError(f"YARA-X could not scan the file: {str(exc)[:400]}") from exc

    return len(matches), tuple(
        YaraRuleMatch(match.namespace, match.identifier) for match in matches[:MAX_YARA_MATCH_ROWS]
    )


def _local_path(path: Path, label: str, *, directory: bool = False, within: Path | None = None) -> Path:
    try:
        return resolve_local_path(path, label, directory=directory, within=within)
    except LocalFileError as exc:
        raise YaraScanError(str(exc)) from exc


def _read_file(path: Path, limit: int, label: str, *, within: Path | None = None) -> bytes:
    try:
        return read_local_file(path, limit, label, within=within)
    except LocalFileTooLarge as exc:
        raise _ReadLimitError(label, limit, exc.size) from exc
    except LocalFileError as exc:
        raise YaraScanError(str(exc)) from exc
