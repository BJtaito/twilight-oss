"""Classify and group existing sanitizer and libFuzzer reports.

The signature uses the first user frames and their source lines when present,
without relying on runtime addresses. A shared signature is a review clue;
it does not establish a root cause.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from hashlib import sha256
import json
import ntpath
from pathlib import Path

from twilight.local_file import LocalFileError, read_local_file

MAX_TRIAGE_REPORT_BYTES = 1024 * 1024
MAX_TRIAGE_REPORT_FILES = 32

# Compare up to three user frames without relying on runtime addresses.
_SIGNATURE_FRAME_COUNT = 3
_MAX_RETAINED_FRAMES = 32
_RUNTIME_PREFIXES = (
    "__sanitizer_", "__asan_", "__ubsan_", "__lsan_", "__interceptor_", "___interceptor_",
    "__sanitizer::", "__asan::", "__ubsan::", "__lsan::", "fuzzer::",
)
_ASSERTION_SYMBOLS = frozenset({
    "__assert_fail", "__assert_fail_base", "__assert_perror_fail", "__assert", "__assert_func",
    "__assert_rtn", "__assert2", "_assert", "_wassert",
})
_RUNTIME_SYMBOLS = _ASSERTION_SYMBOLS | {
    "raise", "_raise", "abort", "_abort", "gsignal", "pthread_kill", "__pthread_kill",
    "__pthread_kill_implementation", "__pthread_kill_internal", "__libc_start_main",
    "__libc_start_call_main", "__scrt_common_main_seh", "LLVMFuzzerRunDriver",
}

# ASan error kind -> (canonical crash type, suspected CWE). Access direction
# refines some of these below.
_ASAN_TYPES = {
    "heap-buffer-overflow": ("heap-buffer-overflow", "CWE-122"),
    "stack-buffer-overflow": ("stack-buffer-overflow", "CWE-121"),
    "global-buffer-overflow": ("global-buffer-overflow", "CWE-787"),
    "stack-buffer-underflow": ("stack-buffer-underflow", "CWE-124"),
    "heap-use-after-free": ("heap-use-after-free", "CWE-416"),
    "stack-use-after-return": ("stack-use-after-return", "CWE-562"),
    "stack-use-after-scope": ("stack-use-after-scope", "CWE-562"),
    "use-after-poison": ("use-after-poison", "CWE-416"),
    "double-free": ("double-free", "CWE-415"),
    "bad-free": ("bad-free", "CWE-590"),
    "alloc-dealloc-mismatch": ("alloc-dealloc-mismatch", "CWE-762"),
    "attempting-free-on-address-which-was-not-malloc": ("bad-free", "CWE-590"),
    "dynamic-stack-buffer-overflow": ("dynamic-stack-buffer-overflow", "CWE-121"),
    "negative-size-param": ("negative-size-param", "CWE-131"),
    "requested-allocation-size-exceeds": ("allocation-size-too-big", "CWE-789"),
}
# UBSan "runtime error: <phrase>" -> (crash type, CWE). Matched by prefix.
_UBSAN_TYPES = (
    ("signed integer overflow", ("signed-integer-overflow", "CWE-190")),
    ("unsigned integer overflow", ("unsigned-integer-overflow", "CWE-190")),
    ("division by zero", ("division-by-zero", "CWE-369")),
    ("shift exponent", ("invalid-shift", "CWE-758")),
    ("load of null pointer", ("null-dereference", "CWE-476")),
    ("member access within null pointer", ("null-dereference", "CWE-476")),
    ("reference binding to null pointer", ("null-dereference", "CWE-476")),
    ("null pointer passed as argument", ("null-dereference", "CWE-476")),
    ("index ", ("out-of-bounds-index", "CWE-125")),
    ("variable length array bound", ("vla-bound", "CWE-129")),
    ("pointer index outside", ("pointer-overflow", "CWE-823")),
)

_FRAME = re.compile(r"^\s*#(\d+)\s+0x[0-9a-fA-F]+(?:[ \t]+(.*))?$")
_UNKNOWN_SYMBOLS = frozenset({"?", "??", "<unknown>", "???"})
_SOURCE_LOCATION = re.compile(r"(.+?):([1-9][0-9]{0,8})(?::[0-9]{1,9})?")
_ASAN_ERROR = re.compile(r"ERROR:\s*AddressSanitizer:\s*([a-zA-Z0-9\-]+)")
_LSAN_ERROR = re.compile(r"ERROR:\s*LeakSanitizer:")
_LIBFUZZER_ERROR = re.compile(r"ERROR:\s*libFuzzer:\s*(.+)")
_UBSAN_LINE = re.compile(r"runtime error:\s*(.+)")
_ACCESS = re.compile(r"\b(READ|WRITE)\b of size")
_SEGV_NULL = re.compile(r"SEGV on unknown address 0x0*(?:\b|\s)")
_ASSERTION_FAILURE = re.compile(
    r"\bassertion[ \t]+(?:[\x60'\"][^\r\n]{1,512}?[\x60'\"][ \t]+)?failed\b", re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class CrashReport:
    crash_type: str
    signature: str
    suspected_cwe: str | None
    summary: str
    frames: tuple[str, ...] = field(default_factory=tuple)
    access: str | None = None  # "READ" or "WRITE" when the report states it
    user_frames: tuple[str, ...] = ()
    source_name: str | None = None

    def record_crash_kwargs(self) -> dict[str, str]:
        """Keyword arguments for ``FuzzingWorkspace.record_crash``."""
        return {"crash_type": self.crash_type, "signature": self.signature}


@dataclass(frozen=True, slots=True)
class _StackTrace:
    frames: tuple[str, ...]
    user_frames: tuple[str, ...]
    assertion_frame: bool


def _read_stack(text: str) -> _StackTrace:
    frames: list[str] = []
    user_frames: list[str] = []
    assertion_frame = False
    started = False
    for line in text.splitlines():
        match = _FRAME.match(line)
        if match is None:
            continue
        index, body = match.groups()
        if started and index == "0":
            break  # Stop before an allocation/free stack or a second trace.
        started = True
        fields = (body or "").split(maxsplit=2)
        if len(fields) < 2 or fields[0] != "in" or fields[1] in _UNKNOWN_SYMBOLS:
            continue
        symbol = fields[1]
        if len(frames) < _MAX_RETAINED_FRAMES:
            frames.append(symbol)
        name = symbol.rsplit("!", 1)[-1].partition("(")[0].partition("@")[0].partition("+0x")[0]
        name = name.removeprefix("__GI_").removesuffix(".cold")
        assertion_frame |= name in _ASSERTION_SYMBOLS
        if len(user_frames) < _SIGNATURE_FRAME_COUNT and not (
            name in _RUNTIME_SYMBOLS or name.startswith(_RUNTIME_PREFIXES)
        ):
            source = _SOURCE_LOCATION.fullmatch(fields[2].strip()) if len(fields) == 3 else None
            # Include the source line when available, without exposing parent directories.
            if source and (file_name := ntpath.basename(source.group(1))):
                symbol = f"{symbol} ({file_name}:{source.group(2)})"
            user_frames.append(symbol)
        if len(frames) == _MAX_RETAINED_FRAMES and len(user_frames) == _SIGNATURE_FRAME_COUNT:
            break
    return _StackTrace(tuple(frames), tuple(user_frames), assertion_frame)


def _signature(
    crash_type: str, user_frames: tuple[str, ...], text: str, access: str | None = None,
) -> str:
    if not user_frames:
        # A stack of runtime frames alone does not identify a user crash location.
        return f"{crash_type}|text:{sha256(text.encode('utf-8')).hexdigest()}"
    key = json.dumps((crash_type, access, user_frames), ensure_ascii=True)
    return f"{crash_type}|stack:{sha256(key.encode('ascii')).hexdigest()}"


def parse_sanitizer_report(text: str) -> CrashReport | None:
    """Classify a single sanitizer or libFuzzer report, or None if unrecognized."""

    if not text:
        return None
    stack = _read_stack(text)
    access_match = _ACCESS.search(text)
    access = access_match.group(1) if access_match else None

    asan = _ASAN_ERROR.search(text)
    if asan:
        kind = asan.group(1).lower()[:64]
        if kind == "segv":
            # A SEGV at (or near) a null address is a null dereference; a wild
            # address is an out-of-bounds access whose CWE follows its direction.
            if _SEGV_NULL.search(text):
                crash_type, cwe = "null-dereference", "CWE-476"
            else:
                crash_type = "segv"
                cwe = "CWE-125" if access == "READ" else "CWE-787" if access == "WRITE" else None
        else:
            crash_type, cwe = _ASAN_TYPES.get(kind, (kind, None))
        # An overflow's CWE depends on whether it was a read or a write.
        if cwe in {"CWE-122", "CWE-787"} and access == "READ":
            cwe = "CWE-125"
        summary = f"AddressSanitizer: {crash_type}"
        if access:
            summary += f" ({access.lower()})"
        return CrashReport(
            crash_type=crash_type,
            signature=_signature(crash_type, stack.user_frames, text, access),
            suspected_cwe=cwe,
            summary=summary,
            frames=stack.frames,
            access=access,
            user_frames=stack.user_frames,
        )

    ubsan = _UBSAN_LINE.search(text)
    if ubsan:
        phrase = ubsan.group(1).strip()
        crash_type, cwe = "undefined-behavior", "CWE-758"
        for prefix, (mapped_type, mapped_cwe) in _UBSAN_TYPES:
            if phrase.startswith(prefix) or (prefix == "index " and phrase.startswith("index")):
                crash_type, cwe = mapped_type, mapped_cwe
                break
        return CrashReport(
            crash_type=crash_type,
            signature=_signature(crash_type, stack.user_frames, text),
            suspected_cwe=cwe,
            summary=f"UndefinedBehaviorSanitizer: {crash_type}",
            frames=stack.frames,
            user_frames=stack.user_frames,
        )

    if _LSAN_ERROR.search(text):
        return CrashReport(
            crash_type="memory-leak",
            signature=_signature("memory-leak", stack.user_frames, text),
            suspected_cwe="CWE-401",
            summary="LeakSanitizer: detected memory leak",
            frames=stack.frames,
            user_frames=stack.user_frames,
        )

    libfuzzer = _LIBFUZZER_ERROR.search(text)
    if libfuzzer:
        detail = libfuzzer.group(1).strip()
        if "out-of-memory" in detail:
            crash_type, cwe = "out-of-memory", "CWE-400"
        elif "timeout" in detail:
            crash_type, cwe = "timeout", "CWE-834"
        elif "deadly signal" in detail:
            asserted = stack.assertion_frame or _ASSERTION_FAILURE.search(text) is not None
            crash_type, cwe = "fatal-signal", "CWE-617" if asserted else None
        elif _SEGV_NULL.search(text):
            crash_type, cwe = "null-dereference", "CWE-476"
        else:
            crash_type, cwe = "libfuzzer-" + re.sub(r"[^a-z0-9]+", "-", detail.lower())[:32], None
        return CrashReport(
            crash_type=crash_type,
            signature=_signature(crash_type, stack.user_frames, text),
            suspected_cwe=cwe,
            summary=f"libFuzzer: {crash_type}",
            frames=stack.frames,
            user_frames=stack.user_frames,
        )

    return None


@dataclass(frozen=True, slots=True)
class CrashBucket:
    signature: str
    crash_type: str
    suspected_cwe: str | None
    count: int
    representative: CrashReport

    @property
    def representative_file(self) -> str | None:
        return self.representative.source_name

    @property
    def user_frames(self) -> tuple[str, ...]:
        return self.representative.user_frames


def deduplicate_reports(reports: list[CrashReport]) -> list[CrashBucket]:
    """Collapse reports sharing a signature into buckets, most frequent first."""

    order: list[str] = []
    buckets: dict[str, list[CrashReport]] = {}
    for report in reports:
        if report.signature not in buckets:
            buckets[report.signature] = []
            order.append(report.signature)
        buckets[report.signature].append(report)
    result = [
        CrashBucket(
            signature=signature,
            crash_type=buckets[signature][0].crash_type,
            suspected_cwe=buckets[signature][0].suspected_cwe,
            count=len(buckets[signature]),
            representative=buckets[signature][0],
        )
        for signature in order
    ]
    result.sort(key=lambda bucket: (-bucket.count, bucket.signature))
    return result


class CrashTriageError(ValueError):
    """A selected report could not be classified."""


@dataclass(frozen=True, slots=True)
class CrashReportSnapshot:
    source_name: str
    data: bytes


def read_report_snapshot(path: Path, *, limit: int = MAX_TRIAGE_REPORT_BYTES) -> CrashReportSnapshot:
    return CrashReportSnapshot(path.name, read_local_file(path, limit, "Selected crash report"))


def classify_report_snapshot(snapshot: CrashReportSnapshot) -> CrashReport | None:
    if len(snapshot.data) > MAX_TRIAGE_REPORT_BYTES:
        raise CrashTriageError(f"Report classification is limited to {MAX_TRIAGE_REPORT_BYTES:,} bytes.")
    if snapshot.data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            content = snapshot.data.decode("utf-16")
        except UnicodeDecodeError as exc:
            raise CrashTriageError("Report contains malformed UTF-16 text.") from exc
    else:
        # Preserve diagnostic markers in logs containing paths in a local code page.
        content = snapshot.data.decode("utf-8-sig", errors="replace")
    if "\0" in content:
        raise CrashTriageError("Report contains binary data.")
    classification = parse_sanitizer_report(content)
    return replace(classification, source_name=snapshot.source_name) if classification is not None else None


def crash_record_fields(
    snapshot: CrashReportSnapshot | None, *, crash_type: str | None, signature: str | None,
) -> dict[str, str]:
    if crash_type is not None and signature is not None:
        return {"crash_type": crash_type, "signature": signature}
    if snapshot is None:
        raise CrashTriageError("Provide a recognized --report or both --crash-type and --signature.")
    report = classify_report_snapshot(snapshot)
    if report is None:
        raise CrashTriageError("Report was not recognized; provide both --crash-type and --signature.")
    fields = report.record_crash_kwargs()
    if crash_type is not None:
        fields["crash_type"] = crash_type
    if signature is not None:
        fields["signature"] = signature
    return fields


@dataclass(frozen=True, slots=True)
class CrashReportRow:
    file_name: str
    status: str
    detail: str = ""
    snapshot: CrashReportSnapshot | None = field(default=None, repr=False)
    classification: CrashReport | None = None


@dataclass(frozen=True, slots=True)
class CrashTriageResult:
    reports: tuple[CrashReportRow, ...]
    buckets: tuple[CrashBucket, ...]

    @property
    def classified_count(self) -> int:
        return sum(bucket.count for bucket in self.buckets)

    @property
    def complete(self) -> bool:
        return self.classified_count == len(self.reports)

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "classified_count": self.classified_count,
            "complete": self.complete,
            "buckets": [
                {
                    "signature": bucket.signature, "crash_type": bucket.crash_type,
                    "suspected_cwe": bucket.suspected_cwe, "count": bucket.count,
                    "representative_file": bucket.representative_file,
                    "user_frames": list(bucket.user_frames),
                }
                for bucket in self.buckets
            ],
            "reports": [
                {
                    "file_name": row.file_name,
                    "status": row.status,
                    "detail": row.detail,
                    "signature": row.classification.signature if row.classification else None,
                }
                for row in self.reports
            ],
        }


def triage_report_files(paths: Sequence[Path]) -> CrashTriageResult:
    if not 1 <= len(paths) <= MAX_TRIAGE_REPORT_FILES:
        raise CrashTriageError(f"Select between 1 and {MAX_TRIAGE_REPORT_FILES} crash reports.")
    rows: list[CrashReportRow] = []
    parsed: list[CrashReport] = []
    for path in paths:
        try:
            snapshot = read_report_snapshot(path)
            report = classify_report_snapshot(snapshot)
        except (LocalFileError, CrashTriageError) as exc:
            rows.append(CrashReportRow(path.name, "error", str(exc)))
            continue
        if report is None:
            rows.append(CrashReportRow(path.name, "unrecognized", "No supported report was found."))
            continue
        parsed.append(report)
        rows.append(CrashReportRow(path.name, "classified", report.summary, snapshot, report))
    return CrashTriageResult(tuple(rows), tuple(deduplicate_reports(parsed)))
