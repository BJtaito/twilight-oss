from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import ntpath
from pathlib import Path

from twilight.local_file import read_local_file

MAX_CASR_REPORT_BYTES = 2 * 1024 * 1024
MAX_CASR_FRAMES = 64


class CasrReportError(ValueError):
    """The selected file does not contain a supported CASR report."""


@dataclass(frozen=True, slots=True)
class CasrReport:
    report_name: str
    report_sha256: str
    program: str | None
    reported_type: str | None
    frame_count: int
    frames: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "report_format": "CASR",
            "report_name": self.report_name,
            "report_sha256": self.report_sha256,
            "program": self.program,
            "reported_type": self.reported_type,
            "frame_count": self.frame_count,
            "frames": list(self.frames),
        }

    def display_text(self) -> str:
        lines = [
            f"CASR: {self.report_name}",
            f"SHA-256: {self.report_sha256}",
            f"프로그램: {self.program or '—'}",
            f"보고된 유형: {self.reported_type or '—'}",
            f"스택 프레임: {len(self.frames)}/{self.frame_count}",
        ]
        return "\n".join(lines + list(self.frames))


def load_casr_report(path: Path) -> CasrReport:
    """Read an existing CASR JSON report without following its file references."""

    raw = read_local_file(path, MAX_CASR_REPORT_BYTES, "CASR report")
    try:
        report = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise CasrReportError("Expected a UTF-8 CASR JSON report.") from exc
    if not isinstance(report, dict) or not (
        "CrashSeverity" in report or "ExecutablePath" in report
    ):
        raise CasrReportError("CASR report fields were not found.")
    stacktrace = report.get("Stacktrace")
    if not isinstance(stacktrace, list) or not all(isinstance(frame, str) for frame in stacktrace):
        raise CasrReportError("CASR Stacktrace must be an array of strings.")
    executable = report.get("ExecutablePath")
    crash_type = report.get("CrashSeverity")
    return CasrReport(
        report_name=_plain_text(path.name, 240) or "CASR report",
        report_sha256=sha256(raw).hexdigest(),
        program=_plain_text(ntpath.basename(executable), 240) if isinstance(executable, str) else None,
        reported_type=(
            _plain_text(crash_type.get("ShortDescription"), 160) if isinstance(crash_type, dict) else None
        ),
        frame_count=len(stacktrace),
        frames=tuple(_plain_text(frame, 512) or "—" for frame in stacktrace[:MAX_CASR_FRAMES]),
    )


def _plain_text(value: object, limit: int) -> str | None:
    if not isinstance(value, str):
        return None
    return "".join(char if char.isprintable() else " " for char in value[:limit]).strip() or None
