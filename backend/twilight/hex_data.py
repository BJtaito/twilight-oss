from __future__ import annotations

from dataclasses import asdict, dataclass
import os
from pathlib import Path
import struct
from typing import Any


MAX_HEX_VIEW_BYTES = 64 * 1024
DEFAULT_HEX_VIEW_BYTES = 1024
MAX_PE_HEADER_BYTES = 4 * 1024 * 1024


class HexDataError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class PeSectionMapping:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int

    @property
    def readable(self) -> bool:
        return bool(self.characteristics & 0x40000000)

    @property
    def writable(self) -> bool:
        return bool(self.characteristics & 0x80000000)

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & 0x20000000)


@dataclass(frozen=True, slots=True)
class AddressMapping:
    file_offset: int
    rva: int | None
    va: int | None
    section: str


@dataclass(frozen=True, slots=True)
class HexRow:
    file_offset: int
    rva: int | None
    va: int | None
    section: str
    bytes_hex: str
    ascii: str
    interpretation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class HexView:
    path: str
    image_base: int | None
    start_offset: int
    requested_address: int | None
    mapping: AddressMapping
    rows: tuple[HexRow, ...]
    truncated: bool
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "image_base": self.image_base,
            "start_offset": self.start_offset,
            "requested_address": self.requested_address,
            "mapping": asdict(self.mapping),
            "rows": [row.to_dict() for row in self.rows],
            "truncated": self.truncated,
            "limitations": list(self.limitations),
        }


class PeAddressMapper:
    def __init__(
        self,
        *,
        file_size: int,
        image_base: int | None,
        header_size: int,
        sections: tuple[PeSectionMapping, ...],
    ) -> None:
        self.file_size = file_size
        self.image_base = image_base
        self.header_size = header_size
        self.sections = sections

    @classmethod
    def from_bytes(
        cls, payload: bytes, *, file_size: int | None = None
    ) -> "PeAddressMapper":
        file_size = len(payload) if file_size is None else max(0, int(file_size))
        if len(payload) < 0x40 or payload[:2] != b"MZ":
            return cls(
                file_size=file_size,
                image_base=None,
                header_size=0,
                sections=(),
            )
        pe_offset = struct.unpack_from("<I", payload, 0x3C)[0]
        if (
            pe_offset < 0x40
            or pe_offset + 24 > len(payload)
            or payload[pe_offset : pe_offset + 4] != b"PE\0\0"
        ):
            raise HexDataError("invalid PE header")
        section_count = struct.unpack_from("<H", payload, pe_offset + 6)[0]
        optional_size = struct.unpack_from("<H", payload, pe_offset + 20)[0]
        optional = pe_offset + 24
        if optional + optional_size > len(payload) or optional_size < 64:
            raise HexDataError("truncated PE optional header")
        magic = struct.unpack_from("<H", payload, optional)[0]
        if magic == 0x10B:
            image_base = struct.unpack_from("<I", payload, optional + 28)[0]
        elif magic == 0x20B:
            image_base = struct.unpack_from("<Q", payload, optional + 24)[0]
        else:
            raise HexDataError("unsupported PE optional header")
        header_size = struct.unpack_from("<I", payload, optional + 60)[0]
        section_table = optional + optional_size
        if section_count > 512 or section_table + section_count * 40 > len(payload):
            raise HexDataError("invalid PE section table")
        sections: list[PeSectionMapping] = []
        for index in range(section_count):
            offset = section_table + index * 40
            raw_name = payload[offset : offset + 8].split(b"\0", 1)[0]
            name = raw_name.decode("ascii", errors="replace")
            virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
                "<IIII", payload, offset + 8
            )
            characteristics = struct.unpack_from("<I", payload, offset + 36)[0]
            if raw_offset > file_size:
                raw_size = 0
            else:
                raw_size = min(raw_size, file_size - raw_offset)
            sections.append(
                PeSectionMapping(
                    name=name,
                    virtual_address=virtual_address,
                    virtual_size=virtual_size,
                    raw_offset=raw_offset,
                    raw_size=raw_size,
                    characteristics=characteristics,
                )
            )
        bounded_header_size = min(header_size, file_size, MAX_PE_HEADER_BYTES)
        raw_section_starts = [
            section.raw_offset
            for section in sections
            if section.raw_size > 0 and section.raw_offset > 0
        ]
        if raw_section_starts:
            bounded_header_size = min(
                bounded_header_size,
                min(raw_section_starts),
            )
        return cls(
            file_size=file_size,
            image_base=image_base,
            header_size=bounded_header_size,
            sections=tuple(sections),
        )

    def resolve(self, address: int | None, *, kind: str = "auto") -> AddressMapping:
        if kind not in ("auto", "file", "rva", "va"):
            raise HexDataError("unknown Hex/Data address kind")
        if address is None:
            if kind != "auto":
                raise HexDataError(f"{kind} address is required")
            return self.from_offset(0)
        value = int(address)
        if kind == "file":
            return self.from_offset(value)
        if kind in ("rva", "va"):
            if self.image_base is None:
                raise HexDataError("the file has no PE address mapping")
            if kind == "va" and value < self.image_base:
                raise HexDataError(f"VA 0x{value:x} is below the PE image base")
            return self.from_rva(value if kind == "rva" else value - self.image_base)
        if self.image_base is not None and value >= self.image_base:
            return self.from_rva(value - self.image_base)
        if self.image_base is not None:
            for section in self.sections:
                size = max(section.virtual_size, section.raw_size)
                if section.virtual_address <= value < section.virtual_address + size:
                    return self.from_rva(value)
        if 0 <= value < self.file_size:
            return self.from_offset(value)
        raise HexDataError(f"address 0x{value:x} does not map to this file")

    def from_rva(self, rva: int) -> AddressMapping:
        rva = int(rva)
        if 0 <= rva < self.header_size:
            return AddressMapping(
                rva,
                rva,
                self.image_base + rva if self.image_base is not None else None,
                "PE headers",
            )
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                delta = rva - section.virtual_address
                if delta >= section.raw_size:
                    raise HexDataError(
                        f"RVA 0x{rva:x} belongs to virtual-only bytes in {section.name}"
                    )
                offset = section.raw_offset + delta
                return AddressMapping(
                    offset,
                    rva,
                    self.image_base + rva if self.image_base is not None else None,
                    section.name,
                )
        raise HexDataError(f"RVA 0x{rva:x} does not map to raw data")

    def from_offset(self, offset: int) -> AddressMapping:
        offset = int(offset)
        if not 0 <= offset < max(1, self.file_size):
            raise HexDataError(f"file offset 0x{offset:x} is outside the file")
        if offset < self.header_size:
            return AddressMapping(
                offset,
                offset,
                self.image_base + offset if self.image_base is not None else None,
                "PE headers" if self.image_base is not None else "raw",
            )
        for section in self.sections:
            if section.raw_offset <= offset < section.raw_offset + section.raw_size:
                rva = section.virtual_address + offset - section.raw_offset
                return AddressMapping(
                    offset,
                    rva,
                    self.image_base + rva if self.image_base is not None else None,
                    section.name,
                )
        return AddressMapping(offset, None, None, "overlay/raw")


def build_hex_view(
    path: str | Path,
    *,
    address: int | None = None,
    length: int = DEFAULT_HEX_VIEW_BYTES,
    address_kind: str = "auto",
) -> HexView:
    candidate = Path(path).expanduser()
    if candidate.is_symlink():
        raise HexDataError("hex target must not be a symbolic link")
    target = candidate.resolve()
    if not target.is_file():
        raise HexDataError("hex target must be a regular file")
    requested_length = max(16, min(int(length), MAX_HEX_VIEW_BYTES))
    with target.open("rb") as handle:
        file_size = os.fstat(handle.fileno()).st_size
        if file_size <= 0:
            raise HexDataError("hex target is empty")
        header = handle.read(min(file_size, MAX_PE_HEADER_BYTES))
        mapper = PeAddressMapper.from_bytes(header, file_size=file_size)
        mapping = mapper.resolve(address, kind=address_kind)
        focus_row_offset = mapping.file_offset // 16 * 16
        context_before = requested_length // 64 * 16
        start = max(0, focus_row_offset - context_before)
        end = min(file_size, start + requested_length)
        handle.seek(start)
        payload = handle.read(end - start)
    if len(payload) != end - start:
        raise HexDataError("file size changed while reading Hex/Data")
    rows: list[HexRow] = []
    for offset in range(start, end, 16):
        relative = offset - start
        chunk = payload[relative : relative + 16]
        row_mapping = mapper.from_offset(offset)
        rows.append(
            HexRow(
                file_offset=offset,
                rva=row_mapping.rva,
                va=row_mapping.va,
                section=row_mapping.section,
                bytes_hex=" ".join(f"{value:02x}" for value in chunk),
                ascii="".join(chr(value) if 32 <= value <= 126 else "." for value in chunk),
                interpretation=_interpret(chunk, mapper),
            )
        )
    return HexView(
        path=str(target),
        image_base=mapper.image_base,
        start_offset=start,
        requested_address=address,
        mapping=mapping,
        rows=tuple(rows),
        truncated=end < file_size,
        limitations=(
            "Hex/Data View는 파일을 실행하지 않고 원시 바이트만 읽습니다.",
            "포인터 표시는 현재 PE Image Base와 raw section mapping에 기반한 조사 힌트입니다.",
        ),
    )


def _interpret(chunk: bytes, mapper: PeAddressMapper) -> str:
    values: list[str] = []
    printable = bytes(value for value in chunk if 32 <= value <= 126)
    if len(printable) >= 4:
        values.append(printable[:16].decode("ascii", errors="replace"))
    pointer_size = 8 if mapper.image_base and mapper.image_base > 0xFFFFFFFF else 4
    if len(chunk) >= pointer_size:
        pointer = int.from_bytes(chunk[:pointer_size], "little")
        if mapper.image_base is not None and pointer >= mapper.image_base:
            try:
                mapped = mapper.resolve(pointer)
            except HexDataError:
                pass
            else:
                values.append(f"ptr→0x{pointer:x} ({mapped.section})")
    return " · ".join(values)
