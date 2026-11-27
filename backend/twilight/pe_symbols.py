from __future__ import annotations

import struct
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


class PeSymbolError(ValueError):
    """Raised when bounded PE symbol extraction cannot safely continue."""


@dataclass(frozen=True, slots=True)
class PeExport:
    name: str | None
    ordinal: int
    address: int
    forwarded_to: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class PeString:
    value: str
    address: int
    offset: int
    encoding: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class _Section:
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int


def parse_pe_exports(path: str | Path, *, max_exports: int = 20_000) -> tuple[PeExport, ...]:
    if not 1 <= max_exports <= 100_000:
        raise ValueError("max_exports must be from 1 to 100000")
    payload = Path(path).expanduser().resolve().read_bytes()
    optional, optional_size, image_base, directory, sections = _headers(payload)
    if directory + 8 > optional + optional_size:
        return ()
    export_rva, export_size = struct.unpack_from("<II", payload, directory)
    if not export_rva or not export_size:
        return ()
    offset = _rva_to_offset(export_rva, sections, len(payload))
    if offset + 40 > len(payload):
        raise PeSymbolError("export directory is truncated")
    _, _, _, _, _, ordinal_base, function_count, name_count, functions_rva, names_rva, ordinals_rva = struct.unpack_from(
        "<IIHHIIIIIII", payload, offset
    )
    if function_count > max_exports or name_count > max_exports:
        raise PeSymbolError(f"export count exceeds limit of {max_exports}")
    functions = _u32_array(payload, functions_rva, function_count, sections)
    names = _u32_array(payload, names_rva, name_count, sections)
    ordinals = _u16_array(payload, ordinals_rva, name_count, sections)
    names_by_index: dict[int, str] = {}
    for name_rva, index in zip(names, ordinals):
        if index >= function_count:
            raise PeSymbolError("export name ordinal is out of range")
        names_by_index[index] = _ascii(payload, name_rva, sections)
    result = []
    export_end = export_rva + export_size
    for index, function_rva in enumerate(functions):
        if not function_rva:
            continue
        forwarded = _ascii(payload, function_rva, sections) if export_rva <= function_rva < export_end else None
        result.append(PeExport(names_by_index.get(index), ordinal_base + index, image_base + function_rva, forwarded))
    return tuple(result)


def extract_pe_strings(
    path: str | Path,
    *,
    min_length: int = 4,
    max_strings: int = 20_000,
    max_bytes: int = 16 * 1024 * 1024,
) -> tuple[PeString, ...]:
    if not 4 <= min_length <= 64:
        raise ValueError("min_length must be from 4 to 64")
    if not 1 <= max_strings <= 100_000 or not 4096 <= max_bytes <= 256 * 1024 * 1024:
        raise ValueError("string extraction limits are out of range")
    payload = Path(path).expanduser().resolve().read_bytes()
    _, _, image_base, _, sections = _headers(payload)
    result: list[PeString] = []
    considered = 0
    for section in sections:
        size = min(section.raw_size, len(payload) - section.raw_offset, max_bytes - considered)
        if size <= 0:
            continue
        data = payload[section.raw_offset : section.raw_offset + size]
        considered += size
        for start, end in _ascii_runs(data, min_length):
            result.append(PeString(data[start:end].decode("ascii"), image_base + section.virtual_address + start, section.raw_offset + start, "ascii"))
            if len(result) >= max_strings:
                return tuple(result)
        for start, end in _utf16_runs(data, min_length):
            result.append(PeString(data[start:end].decode("utf-16le"), image_base + section.virtual_address + start, section.raw_offset + start, "utf-16le"))
            if len(result) >= max_strings:
                return tuple(result)
        if considered >= max_bytes:
            break
    return tuple(sorted(result, key=lambda item: (item.address, item.encoding)))


def _headers(payload: bytes) -> tuple[int, int, int, int, tuple[_Section, ...]]:
    if len(payload) < 0x40 or payload[:2] != b"MZ":
        raise PeSymbolError("target is not a DOS/PE image")
    pe = _u32(payload, 0x3C)
    if pe > len(payload) - 24 or payload[pe : pe + 4] != b"PE\0\0":
        raise PeSymbolError("PE signature is missing or truncated")
    count, optional_size = _u16(payload, pe + 6), _u16(payload, pe + 20)
    optional = pe + 24
    if optional + optional_size > len(payload):
        raise PeSymbolError("optional header is truncated")
    magic = _u16(payload, optional)
    if magic == 0x20B:
        image_base, directory = _u64(payload, optional + 24), optional + 112
    elif magic == 0x10B:
        image_base, directory = _u32(payload, optional + 28), optional + 96
    else:
        raise PeSymbolError(f"unsupported optional header magic: 0x{magic:04x}")
    table = optional + optional_size
    if count > 96 or table + count * 40 > len(payload):
        raise PeSymbolError("PE section table is truncated or unreasonable")
    sections = []
    for index in range(count):
        pos = table + index * 40
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", payload, pos + 8)
        sections.append(_Section(virtual_address, virtual_size, raw_offset, raw_size))
    return optional, optional_size, image_base, directory, tuple(sections)


def _rva_to_offset(rva: int, sections: tuple[_Section, ...], file_size: int) -> int:
    for section in sections:
        if section.virtual_address <= rva < section.virtual_address + max(section.virtual_size, section.raw_size):
            delta = rva - section.virtual_address
            if delta >= section.raw_size or section.raw_offset + delta >= file_size:
                break
            return section.raw_offset + delta
    if rva < file_size:
        return rva
    raise PeSymbolError(f"RVA 0x{rva:x} does not map to raw data")


def _ascii(payload: bytes, rva: int, sections: tuple[_Section, ...]) -> str:
    start = _rva_to_offset(rva, sections, len(payload))
    end = payload.find(b"\0", start, min(len(payload), start + 1024))
    if end < 0:
        raise PeSymbolError(f"unterminated string at RVA 0x{rva:x}")
    return payload[start:end].decode("ascii", "replace")


def _u32_array(payload: bytes, rva: int, count: int, sections: tuple[_Section, ...]) -> tuple[int, ...]:
    if not count:
        return ()
    start = _rva_to_offset(rva, sections, len(payload))
    if start + count * 4 > len(payload):
        raise PeSymbolError("export array is truncated")
    return struct.unpack_from(f"<{count}I", payload, start)


def _u16_array(payload: bytes, rva: int, count: int, sections: tuple[_Section, ...]) -> tuple[int, ...]:
    if not count:
        return ()
    start = _rva_to_offset(rva, sections, len(payload))
    if start + count * 2 > len(payload):
        raise PeSymbolError("export ordinal array is truncated")
    return struct.unpack_from(f"<{count}H", payload, start)


def _ascii_runs(data: bytes, minimum: int):
    start = None
    for index, value in enumerate(data + b"\0"):
        if 0x20 <= value <= 0x7E:
            start = index if start is None else start
        elif start is not None:
            if index - start >= minimum:
                yield start, index
            start = None


def _utf16_runs(data: bytes, minimum: int):
    for parity in (0, 1):
        start = None
        index = parity
        while index + 1 < len(data):
            valid = 0x20 <= data[index] <= 0x7E and data[index + 1] == 0
            if valid:
                start = index if start is None else start
            elif start is not None:
                if (index - start) // 2 >= minimum:
                    yield start, index
                start = None
            index += 2
        if start is not None and (index - start) // 2 >= minimum:
            yield start, index


def _u16(payload: bytes, offset: int) -> int:
    if offset + 2 > len(payload):
        raise PeSymbolError("PE field is truncated")
    return struct.unpack_from("<H", payload, offset)[0]


def _u32(payload: bytes, offset: int) -> int:
    if offset + 4 > len(payload):
        raise PeSymbolError("PE field is truncated")
    return struct.unpack_from("<I", payload, offset)[0]


def _u64(payload: bytes, offset: int) -> int:
    if offset + 8 > len(payload):
        raise PeSymbolError("PE field is truncated")
    return struct.unpack_from("<Q", payload, offset)[0]
