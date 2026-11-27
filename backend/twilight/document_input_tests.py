from __future__ import annotations

import csv
import io
from collections.abc import Callable
from decimal import DecimalException
from pathlib import Path
from types import ModuleType

from twilight.input_test_result import InputTestResult
from twilight.local_file import LocalFileError, LocalFileTooLarge, read_local_file


DOCUMENT_INPUT_FORMATS = ("json", "jsonl", "csv", "tsv")
SECLISTS_TABLE_EXAMPLE = "seclists-html-table"
SECLISTS_TABLE_SOURCE = (
    "https://github.com/danielmiessler/SecLists/blob/64e7d0b910015fa4e8dffa9fed7aba7d73e4673d/"
    "Miscellaneous/Web/html-tags.txt"
)
DOCUMENT_INPUT_EXAMPLES = ("default", SECLISTS_TABLE_EXAMPLE)
MAX_DOCUMENT_SAMPLE_BYTES = 64 * 1024
_MAX_JSON_DEPTH = 32
_UTF8_BOM = b"\xef\xbb\xbf"
_EXAMPLES = {
    "json": '{"name":"황혼","active":false,"sizes":[1,2,3]}'.encode(),
    "jsonl": '{"name":"황혼","active":false}\n{"sizes":[1,2,3]}\n'.encode(),
    "csv": 'name,note\r\n황혼,"one,two"\r\n'.encode(),
    "tsv": 'name\tnote\r\n황혼\t"one\ttwo"\r\n'.encode(),
}
# The table-related names present in the pinned SecLists file. They are read as
# ordinary text values in the two document formats.
_SECLISTS_TABLE_TAGS = ("caption", "col", "colgroup", "table", "tbody", "td", "tfoot", "th", "thead")


class DocumentInputError(ValueError):
    """The selected sample is outside the supported document format."""


def _simplejson() -> ModuleType:
    # Only the JSON and JSONL checks need simplejson. Importing it here keeps
    # the CSV/TSV checks and every other CLI/GUI command available without it.
    try:
        import simplejson
    except ImportError as exc:
        raise DocumentInputError(
            "simplejson is not available. Install it to run JSON input tests."
        ) from exc
    return simplejson


def run_document_input_tests(
    kind: str, sample_path: Path | None = None, *, example: str = "default",
) -> tuple[InputTestResult, ...]:
    """Check built-in document codecs, using only bounded text samples as data."""
    if kind not in DOCUMENT_INPUT_FORMATS:
        raise DocumentInputError("Choose JSON, JSONL, CSV, or TSV.")
    if example not in DOCUMENT_INPUT_EXAMPLES:
        raise DocumentInputError("Choose a supported example.")
    sample_name = "Original sample"
    if sample_path is not None:
        if example != "default":
            raise DocumentInputError("Choose a local sample or a built-in example.")
        sample = _read_sample(sample_path, kind)
    elif example == SECLISTS_TABLE_EXAMPLE:
        if kind == "json":
            sample = _json_bytes({"table_tags": list(_SECLISTS_TABLE_TAGS)})
        elif kind == "jsonl":
            sample = _jsonl_bytes([{"tag": tag} for tag in _SECLISTS_TABLE_TAGS])
        else:
            sample = _csv_bytes([["tag"], *([tag] for tag in _SECLISTS_TABLE_TAGS)], delimiter=_delimiter(kind))
        sample_name = "SecLists HTML table names (9)"
    else:
        sample = _EXAMPLES[kind]
    reference_checks: tuple[InputTestResult, ...] = ()
    if kind == "json":
        normalize = _normalize_json
        document = _parse_json(sample)
        canonical = _json_bytes(document)
        valid = (
            ("UTF-8 BOM", _UTF8_BOM + canonical),
            ("Leading and trailing whitespace", b" \r\n" + canonical + b"\r\n\t"),
            ("Escaped and indented JSON", _json_bytes(document, indent=2)),
        )
        invalid = (
            ("Incomplete JSON document", b"[" + canonical),
            ("Second JSON document", canonical + b"\nnull"),
        )
        # Compare with the original digits to catch rounding before normalization.
        exact_decimal = b"0.12345678901234567890123456"
        reference_checks = (_check("High-precision decimal", exact_decimal, exact_decimal, normalize),)
    elif kind == "jsonl":
        normalize = _normalize_jsonl
        records = _parse_jsonl(sample)
        canonical = _jsonl_bytes(records)
        valid = (
            ("UTF-8 BOM", _UTF8_BOM + canonical),
            ("CRLF line endings", _jsonl_bytes(records, newline=b"\r\n")),
            ("No final newline", canonical[:-1]),
        )
        invalid = (
            ("Blank record", canonical + b"\n"),
            ("Incomplete JSON record", canonical + b"{\n"),
        )
    else:
        delimiter = _delimiter(kind)
        normalize = _normalize_csv if kind == "csv" else _normalize_tsv
        rows = _parse_csv(sample, delimiter=delimiter)
        canonical = _csv_bytes(rows, delimiter=delimiter)
        valid = (
            ("UTF-8 BOM", _UTF8_BOM + canonical),
            ("LF line endings", _csv_bytes(rows, delimiter=delimiter, newline="\n")),
            ("CRLF line endings", canonical),
        )
        invalid = (
            (f"Unclosed {kind.upper()} field", b'"sample'),
            ("Different column counts", f"one{delimiter}two\r\nthree\r\n".encode()),
        )

    invalid += (("Empty input", b""), ("Invalid UTF-8", b"\xff"))
    return (
        InputTestResult(sample_name, "accepted", "accepted"),
        *(_check(name, data, canonical, normalize) for name, data in valid),
        *reference_checks,
        *(_check(name, data, None, normalize) for name, data in invalid),
    )


def _read_sample(path: Path, kind: str) -> bytes:
    try:
        path = path.expanduser()
    except RuntimeError as exc:
        raise DocumentInputError("The sample path could not be resolved.") from exc
    if path.suffix.lower() != f".{kind}":
        raise DocumentInputError(f"Choose a .{kind} sample.")
    if str(path).startswith(("//", "\\\\")):
        raise DocumentInputError("Choose a file on a local drive.")
    # Use the shared bounded reader: it rejects links and non-regular files and
    # re-checks the opened file's identity, so a swap after the check (including
    # to a FIFO that would block the read) is refused.
    try:
        return read_local_file(path, MAX_DOCUMENT_SAMPLE_BYTES, "The sample")
    except LocalFileTooLarge as exc:
        raise DocumentInputError("The sample must be 64 KiB or smaller.") from exc
    except LocalFileError as exc:
        raise DocumentInputError(str(exc)) from exc


def _check(
    name: str, data: bytes, expected_value: bytes | None, normalize: Callable[[bytes], bytes],
) -> InputTestResult:
    expected = "rejected" if expected_value is None else "accepted"
    try:
        value = normalize(data)
    except DocumentInputError as exc:
        return InputTestResult(name, expected, "rejected", str(exc) if expected_value is not None else "")
    except Exception as exc:
        return InputTestResult(name, expected, "error", type(exc).__name__)
    if expected_value is not None and expected_value != value:
        return InputTestResult(name, expected, "changed", "Parsed content differs from the original sample.")
    return InputTestResult(name, expected, "accepted")


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeError as exc:
        raise DocumentInputError("The document must be valid UTF-8.") from exc


def _parse_json(data: bytes) -> object:
    return _parse_json_text(_decode(data))


def _parse_json_text(text: str) -> object:
    simplejson = _simplejson()
    try:
        value = simplejson.loads(
            text, object_pairs_hook=_unique_keys, use_decimal=True, allow_nan=False,
        )
    except DocumentInputError:
        raise
    except simplejson.JSONDecodeError as exc:
        raise DocumentInputError(f"Invalid JSON at line {exc.lineno}, column {exc.colno}.") from exc
    except (ValueError, RecursionError, DecimalException) as exc:
        raise DocumentInputError("The JSON number or nesting exceeds the supported limits.") from exc
    pending = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        if isinstance(item, (list, dict)):
            if depth >= _MAX_JSON_DEPTH:
                raise DocumentInputError("The JSON nesting exceeds 32 levels.")
            children = item.values() if isinstance(item, dict) else item
            pending.extend((child, depth + 1) for child in children)
    return value


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    values = dict(pairs)
    if len(pairs) != len(values):
        raise DocumentInputError("Duplicate JSON keys are not supported.")
    return values


def _json_bytes(value: object, *, indent: int | None = None) -> bytes:
    return _simplejson().dumps(
        value, sort_keys=True, ensure_ascii=True, use_decimal=True, allow_nan=False, indent=indent,
    ).encode("utf-8")


def _normalize_json(data: bytes) -> bytes:
    return _json_bytes(_parse_json(data))


def _parse_jsonl(data: bytes) -> list[object]:
    records = _decode(data).removesuffix("\n").split("\n")
    values = []
    for index, line in enumerate(records, 1):
        if not line.strip():
            raise DocumentInputError(f"JSONL line {index} is empty.")
        # JSON samples accept a BOM only at the very start of the entire file.
        if line.startswith("\ufeff"):
            raise DocumentInputError(f"JSONL line {index} has an unexpected BOM.")
        try:
            values.append(_parse_json_text(line))
        except DocumentInputError as exc:
            raise DocumentInputError(f"JSONL line {index}: {exc}") from exc
    return values


def _jsonl_bytes(records: list[object], *, newline: bytes = b"\n") -> bytes:
    return newline.join(_json_bytes(record) for record in records) + newline


def _normalize_jsonl(data: bytes) -> bytes:
    return _jsonl_bytes(_parse_jsonl(data))


def _delimiter(kind: str) -> str:
    return "\t" if kind == "tsv" else ","


def _parse_csv(data: bytes, *, delimiter: str = ",") -> list[list[str]]:
    kind = "TSV" if delimiter == "\t" else "CSV"
    text = _decode(data)
    if "\x00" in text:
        raise DocumentInputError(f"{kind} cannot contain NUL characters.")
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True)
    try:
        rows = list(reader)
    except csv.Error as exc:
        raise DocumentInputError(f"Invalid {kind} at line {reader.line_num}.") from exc
    if not rows or not rows[0]:
        raise DocumentInputError(f"{kind} must contain at least one row and one column.")
    width = len(rows[0])
    for record, row in enumerate(rows, 1):
        if len(row) != width:
            raise DocumentInputError(f"{kind} record {record} has a different column count.")
    return rows


def _csv_bytes(rows: list[list[str]], *, delimiter: str = ",", newline: str = "\r\n") -> bytes:
    output = io.StringIO(newline="")
    csv.writer(output, delimiter=delimiter, lineterminator=newline, quoting=csv.QUOTE_ALL).writerows(rows)
    return output.getvalue().encode()


def _normalize_csv(data: bytes) -> bytes:
    return _csv_bytes(_parse_csv(data))


def _normalize_tsv(data: bytes) -> bytes:
    return _csv_bytes(_parse_csv(data, delimiter="\t"), delimiter="\t")
