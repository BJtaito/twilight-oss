from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from twilight._pefile_ordinal_names import PEFILE_ORDINAL_NAMES

# pefile reads at most 0x200 bytes of a name, and beyond 0x1000 import symbols it
# hashes only a prefix; mirror both so the import hash either matches pefile or
# is withheld with a reason rather than silently diverging.
_PEFILE_MAX_NAME_BYTES = 0x200
_PEFILE_MAX_IMPORT_SYMBOLS = 0x1000
# Character sets pefile accepts for DLL and function names; other bytes make
# pefile substitute or truncate, so the retained rows would not be faithful.
_PEFILE_DLL_NAME = re.compile(r"^[A-Za-z0-9!#$%&'()\-@^_`{}~+,.;=\[\]:\\/]+$")
_PEFILE_FUNCTION_NAME = re.compile(r"^[A-Za-z0-9._?@$()<>]+$")


class PeImportError(ValueError):
    """Raised when a PE import table cannot be parsed within safe bounds."""


@dataclass(frozen=True, slots=True)
class PeImport:
    dll: str
    name: str | None
    ordinal: int | None
    iat_rva: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class Imphash:
    """A pefile-compatible import hash, or a reason it was withheld.

    ``md5`` is the hex digest when the parsed rows are the exact sequence pefile
    hashes; otherwise it is ``None`` and ``reason`` says why, so a possibly wrong
    hash is never presented as this image's import hash.
    """

    algorithm: str
    md5: str | None
    reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class _Section:
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int


def parse_pe_imports(path: str | Path, *, max_imports: int = 20_000) -> tuple[PeImport, ...]:
    if not 1 <= max_imports <= 100_000:
        raise ValueError("max_imports must be from 1 to 100000")
    payload = Path(path).expanduser().resolve().read_bytes()
    optional, optional_size, sections = _headers(payload)
    magic = _u16(payload, optional)
    if magic == 0x20B:
        directory_offset, thunk_size, ordinal_mask = optional + 112, 8, 1 << 63
    elif magic == 0x10B:
        directory_offset, thunk_size, ordinal_mask = optional + 96, 4, 1 << 31
    else:
        raise PeImportError(f"unsupported optional header magic: 0x{magic:04x}")
    if directory_offset + 16 > optional + optional_size:
        raise PeImportError("optional header has no complete import data directory")
    import_rva, import_size = struct.unpack_from("<II", payload, directory_offset + 8)
    if import_rva == 0 or import_size == 0:
        return ()
    descriptor_offset = _rva_to_offset(import_rva, sections, len(payload))
    descriptor_limit = min(len(payload), descriptor_offset + import_size)
    imports: list[PeImport] = []
    for descriptor_index in range(4096):
        offset = descriptor_offset + descriptor_index * 20
        if offset + 20 > descriptor_limit:
            break
        lookup_rva, timestamp, forwarder, name_rva, iat_rva = struct.unpack_from(
            "<IIIII", payload, offset
        )
        if not any((lookup_rva, timestamp, forwarder, name_rva, iat_rva)):
            break
        dll = _ascii_at_rva(payload, name_rva, sections)
        table_rva = lookup_rva or iat_rva
        table_offset = _rva_to_offset(table_rva, sections, len(payload))
        for thunk_index in range(max_imports - len(imports)):
            thunk_offset = table_offset + thunk_index * thunk_size
            if thunk_offset + thunk_size > len(payload):
                raise PeImportError("import lookup table is truncated")
            value = _u64(payload, thunk_offset) if thunk_size == 8 else _u32(payload, thunk_offset)
            if value == 0:
                break
            slot_rva = iat_rva + thunk_index * thunk_size
            if value & ordinal_mask:
                imports.append(PeImport(dll, None, value & 0xFFFF, slot_rva))
            else:
                name = _ascii_at_rva(payload, value + 2, sections)
                imports.append(PeImport(dll, name, None, slot_rva))
            if len(imports) >= max_imports:
                raise PeImportError(f"import count exceeds limit of {max_imports}")
    return tuple(imports)


def _strip_import_extension(name: str) -> str:
    lower = name.lower()
    for extension in (".dll", ".sys", ".ocx"):
        if lower.endswith(extension):
            return lower[: -len(extension)]
    return lower


def _ordinal_name(dll: str, ordinal: int) -> str:
    names = PEFILE_ORDINAL_NAMES.get(dll.lower())
    if names is not None and ordinal in names:
        return names[ordinal]
    return f"ord{ordinal}"


def compute_imphash(imports: tuple[PeImport, ...]) -> Imphash:
    """Compute the pefile-compatible import hash of parsed standard imports.

    Two samples that resolve the same imports in the same order share an
    ``imphash``, which makes it a strong triage and clustering signal. The
    digest is withheld with a reason whenever the parsed rows might not be the
    exact sequence pefile hashes, so a divergent value is never mistaken for it.

    The hashing rule (standard import table only, ``dll.function`` tokens
    lowercased with the DLL extension stripped, ordinals resolved through
    pefile's ordinal-name tables) is ported from morluto/rea (MIT), which tracks
    pefile 2024.8.26 (c) Ero Carrera (MIT). One rare pefile divergence — an
    ordinal thunk whose reserved bits make pefile discard the table — cannot be
    seen from the already-masked rows and is not detected here.
    """

    if not imports:
        return Imphash(
            "pefile", None, "IMAGE_DIRECTORY_ENTRY_IMPORT is absent or empty."
        )
    if len(imports) > _PEFILE_MAX_IMPORT_SYMBOLS:
        return Imphash(
            "pefile",
            None,
            f"The import table exceeds pefile's {_PEFILE_MAX_IMPORT_SYMBOLS}-symbol "
            "cap, so pefile hashes only a prefix.",
        )
    parts: list[str] = []
    for entry in imports:
        # U+FFFD marks a byte the parser could not decode as ASCII; pefile would
        # substitute or truncate there, so the retained rows are not faithful.
        if not entry.dll or "�" in entry.dll or not _PEFILE_DLL_NAME.match(entry.dll):
            return Imphash(
                "pefile", None, "A DLL name is not byte-compatible with pefile."
            )
        library = _strip_import_extension(entry.dll)
        if entry.name is not None:
            if "�" in entry.name or not _PEFILE_FUNCTION_NAME.match(entry.name):
                return Imphash(
                    "pefile", None, "A function name is not byte-compatible with pefile."
                )
            function_name = entry.name
        elif entry.ordinal is not None:
            function_name = _ordinal_name(entry.dll, entry.ordinal)
        else:
            return Imphash(
                "pefile", None, "An import row has neither a name nor an ordinal."
            )
        parts.append(f"{library}.{function_name.lower()}")
    digest = hashlib.md5(",".join(parts).encode("utf-8")).hexdigest()
    return Imphash("pefile", digest, None)


def parse_tls_callbacks(path: str | Path, *, max_callbacks: int = 256) -> tuple[int, ...]:
    if not 1 <= max_callbacks <= 4096:
        raise ValueError("max_callbacks must be from 1 to 4096")
    payload = Path(path).expanduser().resolve().read_bytes()
    optional, optional_size, sections = _headers(payload)
    magic = _u16(payload, optional)
    if magic == 0x20B:
        directory_offset, pointer_size = optional + 112, 8
        image_base = _u64(payload, optional + 24)
        callbacks_field = 24
    elif magic == 0x10B:
        directory_offset, pointer_size = optional + 96, 4
        image_base = _u32(payload, optional + 28)
        callbacks_field = 12
    else:
        raise PeImportError(f"unsupported optional header magic: 0x{magic:04x}")
    tls_directory_entry = directory_offset + 9 * 8
    if tls_directory_entry + 8 > optional + optional_size:
        return ()
    tls_rva, tls_size = struct.unpack_from("<II", payload, tls_directory_entry)
    if tls_rva == 0 or tls_size == 0:
        return ()
    tls_offset = _rva_to_offset(tls_rva, sections, len(payload))
    required = callbacks_field + pointer_size
    if tls_size < required or tls_offset + required > len(payload):
        raise PeImportError("TLS directory is truncated")
    callbacks_va = (
        _u64(payload, tls_offset + callbacks_field)
        if pointer_size == 8
        else _u32(payload, tls_offset + callbacks_field)
    )
    if callbacks_va == 0:
        return ()
    if callbacks_va < image_base:
        raise PeImportError("TLS callback array VA is below the image base")
    array_offset = _rva_to_offset(callbacks_va - image_base, sections, len(payload))
    callbacks = []
    for index in range(max_callbacks):
        offset = array_offset + index * pointer_size
        value = _u64(payload, offset) if pointer_size == 8 else _u32(payload, offset)
        if value == 0:
            return tuple(callbacks)
        callbacks.append(value)
    raise PeImportError(f"TLS callback count exceeds limit of {max_callbacks}")


def _headers(payload: bytes) -> tuple[int, int, tuple[_Section, ...]]:
    if len(payload) < 0x40 or payload[:2] != b"MZ":
        raise PeImportError("target is not a DOS/PE image")
    pe = _u32(payload, 0x3C)
    if pe > len(payload) - 24 or payload[pe : pe + 4] != b"PE\0\0":
        raise PeImportError("PE signature is missing or truncated")
    count = _u16(payload, pe + 6)
    optional_size = _u16(payload, pe + 20)
    optional = pe + 24
    section_table = optional + optional_size
    if count > 96 or section_table + count * 40 > len(payload):
        raise PeImportError("PE section table is truncated or unreasonable")
    sections = []
    for index in range(count):
        offset = section_table + index * 40
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
            "<IIII", payload, offset + 8
        )
        sections.append(_Section(virtual_address, virtual_size, raw_offset, raw_size))
    return optional, optional_size, tuple(sections)


def _rva_to_offset(rva: int, sections: tuple[_Section, ...], file_size: int) -> int:
    for section in sections:
        span = max(section.virtual_size, section.raw_size)
        if section.virtual_address <= rva < section.virtual_address + span:
            delta = rva - section.virtual_address
            if delta >= section.raw_size:
                raise PeImportError(f"RVA 0x{rva:x} is not backed by section raw data")
            offset = section.raw_offset + delta
            if offset >= file_size:
                raise PeImportError(f"RVA 0x{rva:x} maps outside the file")
            return offset
    if rva < file_size:
        return rva
    raise PeImportError(f"RVA 0x{rva:x} does not map to the file")


def _ascii_at_rva(payload: bytes, rva: int, sections: tuple[_Section, ...]) -> str:
    offset = _rva_to_offset(rva, sections, len(payload))
    end = payload.find(b"\0", offset, min(len(payload), offset + 512))
    if end < 0:
        raise PeImportError(f"unterminated import string at RVA 0x{rva:x}")
    return payload[offset:end].decode("ascii", "replace")


def _u16(payload: bytes, offset: int) -> int:
    if offset + 2 > len(payload):
        raise PeImportError("PE field is truncated")
    return struct.unpack_from("<H", payload, offset)[0]


def _u32(payload: bytes, offset: int) -> int:
    if offset + 4 > len(payload):
        raise PeImportError("PE field is truncated")
    return struct.unpack_from("<I", payload, offset)[0]


def _u64(payload: bytes, offset: int) -> int:
    if offset + 8 > len(payload):
        raise PeImportError("PE field is truncated")
    return struct.unpack_from("<Q", payload, offset)[0]
