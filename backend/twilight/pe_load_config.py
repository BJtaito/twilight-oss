"""Bounded PE Load Config directory inspection (CFG / SafeSEH / stack cookie).

Twilight reports the DLL characteristics flags (NX, ASLR, Guard CF) but not the
Load Config directory those flags refer to. That directory holds the concrete
exploit-mitigation facts a reverse engineer wants: the stack security cookie,
the SafeSEH handler table and its size, the Control Flow Guard function table
and flags, and the newer EH-continuation table. A missing or empty table is as
telling as a present one, so each is reported as a fact or an explicit absence.

The parsing is pure Python and memory safe: every field is read only when it
lies within both the directory's declared size and the file. Targets are read,
never executed.

The IMAGE_LOAD_CONFIG_DIRECTORY32/64 member offsets are transcribed from the
PE/COFF specification, cross-checked against the morluto/rea project (MIT),
whose `PeLoadConfigParser` keeps the same independent offset table.
"""

from __future__ import annotations

import struct
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from twilight.pe_imports import PeImportError, _headers, _rva_to_offset

# IMAGE_GUARD_* flag bits carried in the Load Config GuardFlags field.
_GUARD_FLAGS = (
    (0x00000100, "CF_INSTRUMENTED"),
    (0x00000200, "CFW_INSTRUMENTED"),
    (0x00000400, "CF_FUNCTION_TABLE_PRESENT"),
    (0x00000800, "SECURITY_COOKIE_UNUSED"),
    (0x00001000, "PROTECT_DELAYLOAD_IAT"),
    (0x00002000, "DELAYLOAD_IAT_IN_OWN_SECTION"),
    (0x00004000, "CF_EXPORT_SUPPRESSION_INFO_PRESENT"),
    (0x00008000, "CF_ENABLE_EXPORT_SUPPRESSION"),
    (0x00010000, "CF_LONGJUMP_TABLE_PRESENT"),
    (0x00020000, "RF_INSTRUMENTED"),
    (0x00040000, "RF_ENABLE"),
    (0x00080000, "RF_STRICT"),
    (0x00100000, "RETPOLINE_PRESENT"),
    (0x00400000, "EH_CONTINUATION_TABLE_PRESENT"),
    (0x00800000, "XFG_ENABLED"),
)
# High nibble encodes extra bytes per Guard CF function-table entry.
_GUARD_CF_FUNCTION_TABLE_SIZE_MASK = 0xF0000000
_GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT = 28

# (name, offset, width) per bitness, from the PE/COFF spec. Offsets not read
# here (dynamic reloc, CHPE, XFG pointer) are omitted; absence of a field in a
# shorter directory is reported rather than guessed.
_FIELDS32 = {
    "security_cookie": (60, 4),
    "se_handler_table": (64, 4),
    "se_handler_count": (68, 4),
    "guard_cf_function_table": (80, 4),
    "guard_cf_function_count": (84, 4),
    "guard_flags": (88, 4),
    "guard_eh_continuation_table": (164, 4),
    "guard_eh_continuation_count": (168, 4),
}
_FIELDS64 = {
    "security_cookie": (88, 8),
    "se_handler_table": (96, 8),
    "se_handler_count": (104, 8),
    "guard_cf_function_table": (128, 8),
    "guard_cf_function_count": (136, 8),
    "guard_flags": (144, 4),
    "guard_eh_continuation_table": (264, 8),
    "guard_eh_continuation_count": (272, 8),
}


@dataclass(frozen=True, slots=True)
class GuardFlags:
    raw: int
    names: tuple[str, ...]
    cf_function_table_stride: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class LoadConfig:
    present: bool
    size: int | None = None
    security_cookie: int | None = None
    se_handler_table: int | None = None
    se_handler_count: int | None = None
    guard_cf_function_table: int | None = None
    guard_cf_function_count: int | None = None
    guard_flags: GuardFlags | None = None
    guard_eh_continuation_table: int | None = None
    guard_eh_continuation_count: int | None = None
    truncated_fields: tuple[str, ...] = field(default_factory=tuple)

    @property
    def safe_seh(self) -> bool:
        return bool(self.se_handler_table)

    @property
    def control_flow_guard(self) -> bool:
        return bool(self.guard_flags and (self.guard_flags.raw & 0x00000100))

    @property
    def stack_cookie(self) -> bool:
        return bool(self.security_cookie)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["safe_seh"] = self.safe_seh
        data["control_flow_guard"] = self.control_flow_guard
        data["stack_cookie"] = self.stack_cookie
        return data


def _u16(payload: bytes, offset: int) -> int:
    return struct.unpack_from("<H", payload, offset)[0]


def _u32(payload: bytes, offset: int) -> int:
    return struct.unpack_from("<I", payload, offset)[0]


def parse_pe_load_config(path: str | Path) -> LoadConfig | None:
    """Parse the Load Config directory of a PE.

    Returns None when the bytes are not a PE. Returns ``LoadConfig(present=False)``
    when the image declares no Load Config directory, and otherwise a populated
    record; a field beyond the directory's declared size is left ``None`` and
    named in ``truncated_fields`` rather than read out of bounds.
    """

    payload = Path(path).expanduser().resolve().read_bytes()
    try:
        optional, optional_size, sections = _headers(payload)
    except PeImportError:
        return None
    if optional + 2 > len(payload):
        return None
    magic = _u16(payload, optional)
    if magic == 0x20B:
        directory_base, fields = optional + 112, _FIELDS64
    elif magic == 0x10B:
        directory_base, fields = optional + 96, _FIELDS32
    else:
        return None

    entry = directory_base + 10 * 8  # data_directory[10] = Load Config
    if entry + 8 > optional + optional_size or entry + 8 > len(payload):
        return LoadConfig(present=False)
    config_rva, config_size = struct.unpack_from("<II", payload, entry)
    if config_rva == 0 or config_size == 0:
        return LoadConfig(present=False)

    try:
        base = _rva_to_offset(config_rva, sections, len(payload))
    except PeImportError:
        return LoadConfig(present=False)
    if base + 4 > len(payload):
        return LoadConfig(present=False)

    # The structure's own Size field bounds how many members are present; clamp
    # it to the directory size and the file so no field is read out of bounds.
    declared_size = _u32(payload, base)
    available = min(declared_size, config_size, len(payload) - base)

    values: dict[str, int | None] = {}
    truncated: list[str] = []
    for name, (offset, width) in fields.items():
        if offset + width > available:
            values[name] = None
            truncated.append(name)
        elif width == 8:
            values[name] = struct.unpack_from("<Q", payload, base + offset)[0]
        else:
            values[name] = struct.unpack_from("<I", payload, base + offset)[0]

    guard_flags = None
    raw_flags = values["guard_flags"]
    if raw_flags is not None:
        names = tuple(label for bit, label in _GUARD_FLAGS if raw_flags & bit)
        stride = (
            raw_flags & _GUARD_CF_FUNCTION_TABLE_SIZE_MASK
        ) >> _GUARD_CF_FUNCTION_TABLE_SIZE_SHIFT
        guard_flags = GuardFlags(raw=raw_flags, names=names, cf_function_table_stride=stride)

    return LoadConfig(
        present=True,
        size=declared_size,
        security_cookie=values["security_cookie"],
        se_handler_table=values["se_handler_table"],
        se_handler_count=values["se_handler_count"],
        guard_cf_function_table=values["guard_cf_function_table"],
        guard_cf_function_count=values["guard_cf_function_count"],
        guard_flags=guard_flags,
        guard_eh_continuation_table=values["guard_eh_continuation_table"],
        guard_eh_continuation_count=values["guard_eh_continuation_count"],
        truncated_fields=tuple(truncated),
    )
