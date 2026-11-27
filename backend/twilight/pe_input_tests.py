from __future__ import annotations

import struct

from twilight.input_test_result import InputTestResult
from twilight.pe_check import check_pe_snapshot
from twilight.pe_metadata import PeMetadataError, read_pe_headers


_PE_OFFSET = 0x80
_HEADER_SIZE = 0x200


def _data_image(*, pe32_plus: bool) -> bytes:
    """Make a header fixture in memory: no code, execute flag, or entry point."""
    payload = bytearray(2 * _HEADER_SIZE)
    payload[:2] = b"MZ"
    struct.pack_into("<I", payload, 0x3C, _PE_OFFSET)
    optional_size = 0xF0 if pe32_plus else 0xE0
    payload[_PE_OFFSET:_PE_OFFSET + 4] = b"PE\0\0"
    struct.pack_into(
        "<HHIIIHH", payload, _PE_OFFSET + 4,
        0x8664 if pe32_plus else 0x14C, 1, 0, 0, 0, optional_size, 0,
    )
    optional = _PE_OFFSET + 24
    struct.pack_into("<H", payload, optional, 0x20B if pe32_plus else 0x10B)
    if pe32_plus:
        struct.pack_into("<Q", payload, optional + 24, 0x140000000)
    else:
        struct.pack_into("<I", payload, optional + 28, 0x400000)
    struct.pack_into("<II", payload, optional + 32, 0x1000, _HEADER_SIZE)
    struct.pack_into("<II", payload, optional + 56, 0x2000, _HEADER_SIZE)
    struct.pack_into("<H", payload, optional + 68, 3)
    message = b"Twilight header test data"
    struct.pack_into(
        "<8sIIIIIIHHI", payload, optional + optional_size,
        b".rdata", len(message), 0x1000, _HEADER_SIZE, _HEADER_SIZE,
        0, 0, 0, 0, 0x40000040,
    )
    payload[_HEADER_SIZE:_HEADER_SIZE + len(message)] = message
    return bytes(payload)


def run_pe_input_tests() -> tuple[InputTestResult, ...]:
    pe32 = _data_image(pe32_plus=False)
    pe32_plus = _data_image(pe32_plus=True)
    results = []
    for name, payload in (("PE32 data header", pe32), ("PE32+ data header", pe32_plus)):
        outcome = check_pe_snapshot(payload, file_name=name)
        if outcome.status == "agree":
            result = InputTestResult(name, "accepted", "accepted", "Twilight and pefile agree on header and section fields.")
        else:
            actual = "rejected" if outcome.twilight.status == "rejected" else (
                "changed" if outcome.status == "different" else "error"
            )
            result = InputTestResult(
                name, "accepted", actual,
                f"Comparison: {outcome.status}; Twilight: {outcome.twilight.status}; pefile: {outcome.pefile.status}.",
            )
        results.append(result)
    for name, payload in (
        ("Empty input", b""),
        ("Plain text", b"Ordinary text used for a local input check.\n" * 2),
        ("Truncated DOS header", pe32[:0x3F]),
        ("Truncated COFF header", pe32[:_PE_OFFSET + 23]),
        ("Truncated optional header", pe32[:_PE_OFFSET + 24 + 0xE0 - 1]),
        ("Truncated section header", pe32[:_PE_OFFSET + 24 + 0xE0 + 39]),
        ("Truncated section data", pe32[:-1]),
    ):
        try:
            read_pe_headers(payload)
        except PeMetadataError as exc:
            result = InputTestResult(name, "rejected", "rejected", str(exc))
        except Exception as exc:
            result = InputTestResult(name, "rejected", "error", f"Unexpected parser error: {type(exc).__name__}")
        else:
            result = InputTestResult(name, "rejected", "accepted", "Twilight accepted an incomplete header or section.")
        results.append(result)
    return tuple(results)
