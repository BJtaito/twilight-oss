"""Read an oasdiff changelog that compares two versions of the same API spec.

Run ``oasdiff changelog old.yaml new.yaml --format json > changes.json`` on two
local specs yourself, then import the result; Twilight does not run oasdiff.
Each change keeps its id, level, method, path and description, ordered so that
changes to declared security requirements come first. Token-like strings in a
description are masked, and the source location of each spec is dropped.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
from typing import Any

from twilight.local_file import read_local_file
from twilight.web.har_common import redacted_path

MAX_REPORT_BYTES = 32 * 1024 * 1024
MAX_CHANGES = 20_000
_CHANGE_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,127}$")
_METHODS = {"GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE", "QUERY", ""}
_LEVELS = {1: "info", 2: "warning", 3: "breaking", "info": "info", "warn": "warning", "warning": "warning",
           "error": "breaking", "err": "breaking", "breaking": "breaking"}
LEVEL_LABELS = {"breaking": "깨짐", "warning": "경고", "info": "정보"}
_TOKENISH = re.compile(r"[A-Za-z0-9_\-]{32,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")
API_CHANGE_HEADERS = ("관찰", "수준", "변경", "메서드", "경로", "설명")


class ApiChangeError(ValueError):
    """The file is not an oasdiff changelog. Never quotes report values."""


@dataclass(frozen=True, slots=True)
class ApiChange:
    change_id: str
    level: str
    method: str
    path: str
    text: str
    security: bool

    def row(self) -> tuple[str, ...]:
        return ("보안 요구 변경" if self.security else "", LEVEL_LABELS[self.level], self.change_id,
                self.method or "-", self.path or "-", self.text)


@dataclass(frozen=True, slots=True)
class ApiChangeReport:
    report_name: str
    changes: tuple[ApiChange, ...]
    levels: tuple[tuple[str, int], ...]
    notes: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {"schema_version": 1, **asdict(self)}

    def display_text(self) -> str:
        summary = ", ".join(f"{LEVEL_LABELS[level]} {count}" for level, count in self.levels) or "변경 없음"
        lines = [f"{self.report_name}: {len(self.changes)} change(s) ({summary})", "", "\t".join(API_CHANGE_HEADERS)]
        lines += ["\t".join(item.row()) for item in self.changes]
        lines += ["", *[f"Note: {note}" for note in self.notes]]
        return "\n".join(lines).rstrip() + "\n"


def _text(value: object, number: int, name: str, limit: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str) or len(value) > limit or any(ord(c) < 0x20 and c not in "\t" for c in value):
        raise ApiChangeError(f"item {number}: {name} is invalid.")
    return value


def load_api_changes(path: Path) -> ApiChangeReport:
    raw = read_local_file(Path(path), MAX_REPORT_BYTES, "oasdiff changelog")
    name = Path(path).name
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ApiChangeError(f"{name} is not an oasdiff JSON changelog.") from None
    if isinstance(document, dict) and isinstance(document.get("changes"), list):
        document = document["changes"]
    if not isinstance(document, list):
        raise ApiChangeError(f"{name} is not an oasdiff JSON changelog (no change list).")
    if len(document) > MAX_CHANGES:
        raise ApiChangeError(f"{name} has more than {MAX_CHANGES} changes.")
    changes = []
    for number, item in enumerate(document, 1):
        if not isinstance(item, dict):
            raise ApiChangeError(f"item {number}: not an object.")
        change_id = item.get("id")
        if not isinstance(change_id, str) or not _CHANGE_ID.match(change_id):
            raise ApiChangeError(f"item {number}: id is missing or invalid.")
        raw_level = item.get("level")
        level = None
        if isinstance(raw_level, str):
            level = _LEVELS.get(raw_level.lower())
        elif isinstance(raw_level, int) and not isinstance(raw_level, bool):
            level = _LEVELS.get(raw_level)
        if level is None:
            raise ApiChangeError(f"item {number}: level is missing or invalid.")
        method = _text(item.get("operation"), number, "operation", 16).upper()
        if method not in _METHODS:
            raise ApiChangeError(f"item {number}: operation is not an HTTP method.")
        api_path = _text(item.get("path"), number, "path", 2048)
        description = _text(item.get("text"), number, "text", 4096)
        changes.append(ApiChange(
            change_id, level, method, redacted_path(api_path) if api_path else "",
            _TOKENISH.sub("<redacted>", description), "security" in change_id,
        ))  # source, section and comments are dropped
    order = {"breaking": 0, "warning": 1, "info": 2}
    changes.sort(key=lambda item: (not item.security, order[item.level], item.path, item.method, item.change_id))
    levels = Counter(item.level for item in changes)
    notes = [
        "These are declared changes between two spec files, not observed behavior; confirm in your own tools.",
        "Security requirement changes are listed first; spec source locations were not imported.",
    ]
    return ApiChangeReport(
        name, tuple(changes), tuple((level, levels[level]) for level in ("breaking", "warning", "info") if levels[level]),
        tuple(notes),
    )
