from __future__ import annotations

import os
from pathlib import Path
import stat


class LocalFileError(ValueError):
    """A selected path could not be read as a bounded local input."""


class LocalFileTooLarge(LocalFileError):
    def __init__(self, label: str, limit: int, size: int) -> None:
        super().__init__(f"{label} exceeds the {limit:,}-byte limit.")
        self.size = size


def is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def resolve_local_path(
    path: Path, label: str, *, directory: bool = False, within: Path | None = None,
) -> Path:
    try:
        path = path.expanduser()
        if str(path).startswith(("//", "\\\\")):
            raise LocalFileError(f"{label} must be local.")
        info = path.lstat()
        correct_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
        if is_link(info) or not correct_type:
            raise LocalFileError(f"{label} must be a regular local {'folder' if directory else 'file'}.")
        resolved = path.resolve(strict=True)
    except LocalFileError:
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        raise LocalFileError(f"{label} could not be accessed.") from exc
    if str(resolved).startswith(("//", "\\\\")) or (within is not None and not resolved.is_relative_to(within)):
        raise LocalFileError(f"{label} resolves outside the selected local location.")
    return resolved


def read_local_file(path: Path, limit: int, label: str, *, within: Path | None = None) -> bytes:
    path = resolve_local_path(path, label, within=within)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        before = path.lstat()
        if is_link(before) or not stat.S_ISREG(before.st_mode):
            raise LocalFileError(f"{label} changed before it could be read.")
        with os.fdopen(os.open(path, flags), "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or not os.path.samestat(before, info):
                raise LocalFileError(f"{label} changed before it could be read.")
            if info.st_size > limit:
                raise LocalFileTooLarge(label, limit, info.st_size)
            data = source.read(limit + 1)
    except OSError as exc:
        raise LocalFileError(f"{label} could not be read.") from exc
    if len(data) > limit:
        raise LocalFileTooLarge(label, limit, len(data))
    return data
