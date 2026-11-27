from __future__ import annotations

import struct
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


MACHINE_AMD64 = 0x8664
PE32_PLUS_MAGIC = 0x20B
EXCEPTION_DIRECTORY_INDEX = 3


class PeRuntimeError(ValueError):
    """Raised when the PE exception directory cannot be parsed safely."""


@dataclass(frozen=True, slots=True)
class RuntimeFunction:
    start: int
    end: int
    unwind_info: int
    name: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class _Section:
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int


def parse_runtime_functions(
    path: str | Path, *, max_functions: int = 100_000
) -> tuple[RuntimeFunction, ...]:
    if not 1 <= max_functions <= 1_000_000:
        raise ValueError("max_functions must be from 1 to 1000000")
    payload = Path(path).expanduser().resolve().read_bytes()
    (
        machine,
        optional_magic,
        optional,
        optional_size,
        image_base,
        image_size,
        header_size,
        directory,
        directory_count,
        sections,
    ) = _headers(payload)
    if machine != MACHINE_AMD64:
        return ()
    if optional_magic != PE32_PLUS_MAGIC:
        raise PeRuntimeError("AMD64 image does not use the PE32+ optional header")
    if directory_count <= EXCEPTION_DIRECTORY_INDEX:
        return ()
    exception_entry = directory + EXCEPTION_DIRECTORY_INDEX * 8
    if exception_entry + 8 > optional + optional_size:
        raise PeRuntimeError("exception data-directory entry is truncated")
    table_rva, table_size = struct.unpack_from("<II", payload, exception_entry)
    if not table_rva or not table_size:
        return ()
    if table_size % 12:
        raise PeRuntimeError("exception directory size is not aligned to RUNTIME_FUNCTION entries")
    count = table_size // 12
    if count > max_functions:
        raise PeRuntimeError(f"runtime function count exceeds limit of {max_functions}")
    offset = _rva_span_to_offset(
        table_rva,
        table_size,
        sections,
        header_size,
        len(payload),
    )
    result: list[RuntimeFunction] = []
    previous_end = 0
    for index in range(count):
        begin_rva, end_rva, unwind_rva = struct.unpack_from("<III", payload, offset + index * 12)
        if begin_rva >= end_rva:
            raise PeRuntimeError(f"runtime function {index} has an invalid range")
        if begin_rva < previous_end:
            raise PeRuntimeError(f"runtime function {index} overlaps or is unsorted")
        if end_rva > image_size:
            raise PeRuntimeError(f"runtime function {index} range exceeds the PE image")
        if not unwind_rva or unwind_rva >= image_size:
            raise PeRuntimeError(f"runtime function {index} unwind RVA is outside the PE image")
        previous_end = end_rva
        start, end = image_base + begin_rva, image_base + end_rva
        result.append(RuntimeFunction(start, end, image_base + unwind_rva, f"sub_{start:x}"))
    return tuple(result)


def _headers(payload: bytes):
    if len(payload) < 0x40 or payload[:2] != b"MZ":
        raise PeRuntimeError("target is not a DOS/PE image")
    pe = _u32(payload, 0x3C)
    if pe > len(payload) - 24 or payload[pe : pe + 4] != b"PE\0\0":
        raise PeRuntimeError("PE signature is missing or truncated")
    machine = _u16(payload, pe + 4)
    count, optional_size = _u16(payload, pe + 6), _u16(payload, pe + 20)
    optional = pe + 24
    if optional + optional_size > len(payload):
        raise PeRuntimeError("optional header is truncated")
    magic = _u16(payload, optional)
    if magic == PE32_PLUS_MAGIC:
        if optional_size < 112:
            raise PeRuntimeError("PE32+ optional header does not contain the data-directory count")
        image_base, directory = _u64(payload, optional + 24), optional + 112
        directory_count_offset = optional + 108
    elif magic == 0x10B:
        if optional_size < 96:
            raise PeRuntimeError("PE32 optional header does not contain the data-directory count")
        image_base, directory = _u32(payload, optional + 28), optional + 96
        directory_count_offset = optional + 92
    else:
        raise PeRuntimeError(f"unsupported optional header magic: 0x{magic:04x}")
    image_size = _u32(payload, optional + 56)
    header_size = _u32(payload, optional + 60)
    directory_count = _u32(payload, directory_count_offset)
    table = optional + optional_size
    if count > 96 or table + count * 40 > len(payload):
        raise PeRuntimeError("PE section table is truncated or unreasonable")
    sections = []
    for index in range(count):
        pos = table + index * 40
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", payload, pos + 8)
        sections.append(_Section(virtual_address, virtual_size, raw_offset, raw_size))
    return (
        machine,
        magic,
        optional,
        optional_size,
        image_base,
        image_size,
        header_size,
        directory,
        directory_count,
        tuple(sections),
    )


def _rva_span_to_offset(
    rva: int,
    size: int,
    sections: tuple[_Section, ...],
    header_size: int,
    file_size: int,
) -> int:
    end_rva = rva + size
    if rva < header_size:
        if end_rva <= header_size and end_rva <= file_size:
            return rva
        raise PeRuntimeError("exception directory crosses the PE header boundary")
    for section in sections:
        section_rva_end = section.virtual_address + max(
            section.virtual_size,
            section.raw_size,
        )
        if section.virtual_address <= rva < section_rva_end:
            delta = rva - section.virtual_address
            if delta + size <= section.raw_size and section.raw_offset + delta + size <= file_size:
                return section.raw_offset + delta
            raise PeRuntimeError("exception directory crosses its section raw-data boundary")
    raise PeRuntimeError(f"RVA 0x{rva:x} does not map to raw data")


def _u16(payload: bytes, offset: int) -> int:
    if offset + 2 > len(payload):
        raise PeRuntimeError("PE field is truncated")
    return struct.unpack_from("<H", payload, offset)[0]


def _u32(payload: bytes, offset: int) -> int:
    if offset + 4 > len(payload):
        raise PeRuntimeError("PE field is truncated")
    return struct.unpack_from("<I", payload, offset)[0]


def _u64(payload: bytes, offset: int) -> int:
    if offset + 8 > len(payload):
        raise PeRuntimeError("PE field is truncated")
    return struct.unpack_from("<Q", payload, offset)[0]
