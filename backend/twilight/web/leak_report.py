"""Read a gitleaks JSON report made on a copy prepared for submission.

Run ``gitleaks dir <copy> --report-format json --report-path report.json``
yourself, then import the report. Twilight does not run gitleaks. Only the rule
that matched, the file (relative to the scanned copy) and the line numbers are
kept; ``Secret``, ``Match``, ``Fingerprint``, commit and author fields are
dropped as soon as each item is read and never appear in output or errors.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
import json
import ntpath
import posixpath
from pathlib import Path
import re
from typing import Any

from twilight.local_file import read_local_file

MAX_REPORT_BYTES = 32 * 1024 * 1024
MAX_FINDINGS = 10_000
_RULE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
LEAK_HEADERS = ("규칙", "파일", "줄")


class LeakReportError(ValueError):
    """The report is not a gitleaks JSON report. Never quotes report values."""


@dataclass(frozen=True, slots=True)
class LeakFinding:
    rule_id: str
    file: str
    start_line: int
    end_line: int

    def row(self) -> tuple[str, str, str]:
        lines = str(self.start_line) if self.end_line == self.start_line else f"{self.start_line}-{self.end_line}"
        return (self.rule_id, self.file, lines)


@dataclass(frozen=True, slots=True)
class LeakReport:
    report_name: str
    findings: tuple[LeakFinding, ...]
    rules: tuple[tuple[str, int], ...]
    notes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def clean(self) -> bool:
        return not self.findings

    def to_dict(self) -> dict[str, Any]:
        return {"schema_version": 1, "clean": self.clean, **asdict(self)}

    def display_text(self) -> str:
        if self.clean:
            lines = [f"{self.report_name}: gitleaks reported no suspected leaks."]
        else:
            lines = [f"{self.report_name}: {len(self.findings)} suspected leak(s)",
                     "  " + ", ".join(f"{rule} {count}" for rule, count in self.rules), "",
                     "\t".join(LEAK_HEADERS)]
            lines += ["\t".join(item.row()) for item in self.findings]
        lines += ["", *[f"Note: {note}" for note in self.notes]]
        return "\n".join(lines).rstrip() + "\n"


def _line(value: object, name: str, number: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 100_000_000:
        raise LeakReportError(f"item {number}: {name} is not a line number.")
    return value


def _relative(paths: list[str]) -> list[str]:
    """Show files relative to the scanned copy so home folders do not leak."""
    normalized = [path.replace("\\", "/") for path in paths]
    if len(normalized) == 1:
        return [posixpath.basename(normalized[0]) or normalized[0]]
    try:
        root = posixpath.commonpath(normalized)
    except ValueError:  # mixed absolute and relative paths
        root = ""
    if root and all(path != root for path in normalized):
        return [posixpath.relpath(path, root) for path in normalized]
    return [ntpath.basename(path) or path for path in normalized]


def load_leak_report(path: Path) -> LeakReport:
    raw = read_local_file(Path(path), MAX_REPORT_BYTES, "gitleaks report")
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise LeakReportError(f"{Path(path).name} is not a gitleaks JSON report.") from None
    if not isinstance(document, list):
        raise LeakReportError(f"{Path(path).name} is not a gitleaks JSON report (the root is not a list).")
    if len(document) > MAX_FINDINGS:
        raise LeakReportError(f"{Path(path).name} has more than {MAX_FINDINGS} findings.")
    kept: list[tuple[str, str, int, int]] = []
    for number, item in enumerate(document, 1):
        if not isinstance(item, dict):
            raise LeakReportError(f"item {number}: not an object.")
        rule, file = item.get("RuleID"), item.get("File")
        if not isinstance(rule, str) or not _RULE_ID.match(rule):
            raise LeakReportError(f"item {number}: RuleID is missing or invalid.")
        if not isinstance(file, str) or not 1 <= len(file) <= 4096 or any(ord(c) < 0x20 for c in file):
            raise LeakReportError(f"item {number}: File is missing or invalid.")
        start = _line(item.get("StartLine"), "StartLine", number)
        end = _line(item.get("EndLine", start), "EndLine", number)
        if end < start:
            raise LeakReportError(f"item {number}: EndLine is before StartLine.")
        kept.append((rule, file, start, end))  # every other field is dropped here
    files = _relative([file for _, file, _, _ in kept])
    findings = tuple(sorted(
        (LeakFinding(rule, shown, start, end) for (rule, _, start, end), shown in zip(kept, files)),
        key=lambda item: (item.file, item.start_line, item.rule_id),
    ))
    notes = [
        "Values were dropped on import; open the file at the listed line to see what matched.",
        "A clean report covers only what gitleaks scanned with its rules; review the copy before submitting.",
    ]
    return LeakReport(
        Path(path).name, findings, tuple(sorted(Counter(item.rule_id for item in findings).items())), tuple(notes),
    )
