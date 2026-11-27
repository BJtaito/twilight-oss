from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
import struct
from typing import Any
import uuid


MAX_PE_METADATA_BYTES = 512 * 1024 * 1024
MAX_PE_SECTIONS = 96
MAX_RESOURCES = 10_000
MAX_RESOURCE_NODES = 20_000
MAX_RESOURCE_DEPTH = 8
MAX_RESOURCE_HASH_BYTES = 64 * 1024 * 1024
MAX_TOTAL_RESOURCE_HASH_BYTES = 128 * 1024 * 1024
MAX_DEBUG_ENTRIES = 256
MAX_CERTIFICATES = 256
MAX_RICH_ENTRIES = 1_024
MAX_TEXT = 512

_RESOURCE_TYPES = {
    1: "CURSOR",
    2: "BITMAP",
    3: "ICON",
    4: "MENU",
    5: "DIALOG",
    6: "STRING",
    7: "FONTDIR",
    8: "FONT",
    9: "ACCELERATOR",
    10: "RCDATA",
    11: "MESSAGETABLE",
    12: "GROUP_CURSOR",
    14: "GROUP_ICON",
    16: "VERSION",
    17: "DLGINCLUDE",
    19: "PLUGPLAY",
    20: "VXD",
    21: "ANICURSOR",
    22: "ANIICON",
    23: "HTML",
    24: "MANIFEST",
}
_DEBUG_TYPES = {
    0: "unknown",
    1: "coff",
    2: "codeview",
    3: "fpo",
    4: "misc",
    5: "exception",
    6: "fixup",
    7: "omap_to_src",
    8: "omap_from_src",
    9: "borland",
    10: "reserved10",
    11: "clsid",
    12: "vc_feature",
    13: "pogo",
    14: "iltcg",
    16: "repro",
    17: "embedded_portable_pdb",
    19: "pdb_checksum",
    20: "ex_dllcharacteristics",
}
_CERTIFICATE_TYPES = {
    0x0001: "x509",
    0x0002: "pkcs_signed_data",
    0x0003: "reserved_1",
    0x0004: "ts_stack_signed",
}
_ABSOLUTE_WINDOWS_PATH = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")


class PeMetadataError(ValueError):
    """Raised when bounded PE provenance metadata cannot be parsed safely."""


@dataclass(frozen=True, slots=True)
class PeRichEntry:
    index: int
    product_id: int
    build_number: int
    use_count: int


@dataclass(frozen=True, slots=True)
class PeDebugEntry:
    index: int
    type_id: int
    type_name: str
    timestamp: int
    timestamp_utc: str
    major_version: int
    minor_version: int
    data_size: int
    data_sha256: str
    codeview_signature: str
    pdb_file_name: str
    pdb_path_redacted: bool
    pdb_guid: str
    pdb_age: int | None


@dataclass(frozen=True, slots=True)
class PeResource:
    index: int
    path: str
    type_id: int | None
    type_name: str
    name: str
    language_id: int | None
    data_rva: int
    size: int
    code_page: int
    sha256: str
    content_kind: str
    hashed: bool


@dataclass(frozen=True, slots=True)
class PeCertificate:
    index: int
    file_offset: int
    length: int
    revision: str
    certificate_type: str
    payload_size: int
    payload_sha256: str


@dataclass(frozen=True, slots=True)
class PePayloadRange:
    kind: str
    file_offset: int
    size: int


@dataclass(frozen=True, slots=True)
class PeMetadataReviewCandidate:
    id: str
    title: str
    severity: str
    confidence: str
    fact: str
    interpretation: str
    uncertainty: str
    resource_indexes: tuple[int, ...]
    debug_indexes: tuple[int, ...]
    certificate_indexes: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class PeMetadataResult:
    schema_version: str
    source_sha256: str
    source_size: int
    pe_kind: str
    machine: str
    coff_timestamp: int
    coff_timestamp_utc: str
    reproducible_build_marker: bool
    rich_header: dict[str, object]
    resources: tuple[PeResource, ...]
    debug_entries: tuple[PeDebugEntry, ...]
    certificates: tuple[PeCertificate, ...]
    authenticode: dict[str, object]
    payload_ranges: tuple[PePayloadRange, ...]
    counts: dict[str, int]
    review_candidates: tuple[PeMetadataReviewCandidate, ...]
    warnings: tuple[str, ...]
    redaction: dict[str, object]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        document = asdict(self)
        document.pop("payload_ranges", None)
        return document


@dataclass(frozen=True, slots=True)
class _Section:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int


@dataclass(frozen=True, slots=True)
class PeSectionHeader:
    header_offset: int
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int


@dataclass(frozen=True, slots=True)
class PeHeaders:
    pe_offset: int
    machine: int
    coff_timestamp: int
    coff_characteristics: int
    optional_size: int
    optional_magic: int
    entry_point_rva: int
    image_base: int
    section_alignment: int
    file_alignment: int
    image_size: int
    headers_size: int
    subsystem: int
    declared_sections: int
    sections: tuple[PeSectionHeader, ...]


def display_pe_section_name(name: bytes) -> str:
    # Preserve byte differences while displaying control bytes as escapes.
    return repr(name.rstrip(b"\0"))[2:-1]


@dataclass(frozen=True, slots=True)
class _Image:
    payload: bytes
    pe_offset: int
    optional_offset: int
    optional_size: int
    directory_offset: int
    directory_count: int
    checksum_offset: int
    machine: int
    timestamp: int
    magic: int
    sections: tuple[_Section, ...]

    def directory(self, index: int) -> tuple[int, int]:
        if index >= self.directory_count:
            return 0, 0
        offset = self.directory_offset + index * 8
        if offset + 8 > self.optional_offset + self.optional_size:
            return 0, 0
        return struct.unpack_from("<II", self.payload, offset)

    def rva_to_offset(self, rva: int) -> int:
        for section in self.sections:
            span = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + span:
                delta = rva - section.virtual_address
                if delta >= section.raw_size:
                    raise PeMetadataError(
                        f"RVA 0x{rva:x} is not backed by raw section data"
                    )
                offset = section.raw_offset + delta
                if offset >= len(self.payload):
                    raise PeMetadataError(
                        f"RVA 0x{rva:x} maps outside the PE file"
                    )
                return offset
        if rva < min(len(self.payload), self.optional_offset + self.optional_size):
            return rva
        raise PeMetadataError(f"RVA 0x{rva:x} does not map to the PE file")


def analyze_pe_metadata(
    path: str | Path,
    *,
    max_resources: int = 5_000,
    max_debug_entries: int = 128,
    max_certificates: int = 128,
) -> PeMetadataResult:
    """Analyze bounded PE provenance metadata without executing the target."""

    if not 1 <= max_resources <= MAX_RESOURCES:
        raise ValueError(f"max_resources must be from 1 to {MAX_RESOURCES}")
    if not 1 <= max_debug_entries <= MAX_DEBUG_ENTRIES:
        raise ValueError(
            f"max_debug_entries must be from 1 to {MAX_DEBUG_ENTRIES}"
        )
    if not 1 <= max_certificates <= MAX_CERTIFICATES:
        raise ValueError(
            f"max_certificates must be from 1 to {MAX_CERTIFICATES}"
        )
    target = Path(path)
    try:
        size = target.stat().st_size
        if size > MAX_PE_METADATA_BYTES:
            raise PeMetadataError(
                f"PE 파일이 {MAX_PE_METADATA_BYTES // (1024 * 1024)} MiB 분석 한도를 넘습니다."
            )
        payload = target.read_bytes()
    except PeMetadataError:
        raise
    except OSError as exc:
        raise PeMetadataError(f"PE 파일을 읽을 수 없습니다: {exc}") from exc
    if len(payload) > MAX_PE_METADATA_BYTES:
        raise PeMetadataError(
            f"PE 파일이 {MAX_PE_METADATA_BYTES // (1024 * 1024)} MiB 분석 한도를 넘습니다."
        )

    image = _parse_image(payload)
    warnings: list[str] = []
    rich_header = _parse_rich_header(image, warnings)
    resources, resource_ranges = _parse_resources(
        image,
        max_resources,
        warnings,
    )
    debug_entries, debug_ranges = _parse_debug_entries(
        image,
        max_debug_entries,
        warnings,
    )
    certificates, authenticode, certificate_ranges = _parse_certificates(
        image,
        max_certificates,
        warnings,
    )
    reproducible = any(item.type_id == 16 for item in debug_entries)
    candidates = _review_candidates(
        resources,
        debug_entries,
        certificates,
        warnings,
    )
    counts = {
        "resources": len(resources),
        "resource_types": len({item.type_name for item in resources}),
        "embedded_pe_resources": sum(
            item.content_kind == "pe" for item in resources
        ),
        "embedded_archive_resources": sum(
            item.content_kind in {"zip", "cab", "compound-file"}
            for item in resources
        ),
        "debug_entries": len(debug_entries),
        "codeview_entries": sum(
            item.type_id == 2 for item in debug_entries
        ),
        "redacted_pdb_paths": sum(
            item.pdb_path_redacted for item in debug_entries
        ),
        "certificates": len(certificates),
        "rich_entries": len(rich_header.get("entries", [])),
        "review_candidates": len(candidates),
        "warnings": len(warnings),
    }
    return PeMetadataResult(
        schema_version="1.0",
        source_sha256=hashlib.sha256(payload).hexdigest(),
        source_size=len(payload),
        pe_kind="pe32+" if image.magic == 0x20B else "pe32",
        machine=f"0x{image.machine:04x}",
        coff_timestamp=image.timestamp,
        coff_timestamp_utc=_timestamp_utc(image.timestamp),
        reproducible_build_marker=reproducible,
        rich_header=rich_header,
        resources=resources,
        debug_entries=debug_entries,
        certificates=certificates,
        authenticode=authenticode,
        payload_ranges=(
            *resource_ranges,
            *debug_ranges,
            *certificate_ranges,
        ),
        counts=counts,
        review_candidates=candidates,
        warnings=tuple(warnings),
        redaction={
            "resource_payloads_retained": False,
            "debug_payloads_retained": False,
            "certificate_payloads_retained": False,
            "full_pdb_paths_retained": False,
            "pdb_file_names_retained": True,
            "payload_hashes_retained": True,
        },
        limitations=(
            "PE Resource·Rich·Debug·Certificate Table을 정적으로 읽으며 대상을 실행하지 않았습니다.",
            "Resource·Debug·Certificate Payload 원문은 보존하지 않고 크기·형식 Marker·SHA-256만 기록합니다.",
            "PDB 경로는 Directory를 제거하고 파일명만 보존합니다.",
            "COFF·Debug Timestamp는 파일 안의 미검증 Metadata이며 실제 Build 시각을 증명하지 않습니다.",
            "Rich Header의 Product ID·Build 값은 Toolchain 단서이며 Compiler 출처나 진위를 확정하지 않습니다.",
            "WIN_CERTIFICATE 존재는 서명 구조의 존재만 의미하며 게시자 신원·Trust Chain·Revocation·서명 유효성을 검증하지 않습니다.",
            "unsigned_content_sha256은 Checksum·Security Entry·Certificate Table을 제외한 구조 비교 Hash이며 Authenticode 서명 검증 결과가 아닙니다.",
            "Resource 형식 Marker와 검토 후보는 내장 Payload의 악성 여부나 실행 가능성을 확정하지 않습니다.",
        ),
    )


def read_pe_headers(payload: bytes) -> PeHeaders:
    """Read scalar PE header fields without inspecting section contents."""
    image = _parse_image(payload)
    coff = image.pe_offset
    optional = image.optional_offset
    table = optional + image.optional_size
    section_headers = []
    for index, section in enumerate(image.sections):
        offset = table + index * 40
        section_headers.append(PeSectionHeader(
            header_offset=offset,
            name=display_pe_section_name(payload[offset:offset + 8]),
            virtual_address=section.virtual_address,
            virtual_size=section.virtual_size,
            raw_offset=section.raw_offset,
            raw_size=section.raw_size,
            characteristics=_u32(payload, offset + 36),
        ))
    image_base = (
        struct.unpack_from("<Q", payload, optional + 24)[0]
        if image.magic == 0x20B else _u32(payload, optional + 28)
    )
    return PeHeaders(
        pe_offset=coff,
        machine=image.machine,
        coff_timestamp=image.timestamp,
        coff_characteristics=_u16(payload, coff + 22),
        optional_size=image.optional_size,
        optional_magic=image.magic,
        entry_point_rva=_u32(payload, optional + 16),
        image_base=image_base,
        section_alignment=_u32(payload, optional + 32),
        file_alignment=_u32(payload, optional + 36),
        image_size=_u32(payload, optional + 56),
        headers_size=_u32(payload, optional + 60),
        subsystem=_u16(payload, optional + 68),
        declared_sections=_u16(payload, coff + 6),
        sections=tuple(section_headers),
    )


def _parse_image(payload: bytes) -> _Image:
    if len(payload) < 0x40 or payload[:2] != b"MZ":
        raise PeMetadataError("target is not a DOS/PE image")
    pe_offset = _u32(payload, 0x3C)
    if (
        pe_offset > len(payload) - 24
        or payload[pe_offset : pe_offset + 4] != b"PE\0\0"
    ):
        raise PeMetadataError("PE signature is missing or truncated")
    machine = _u16(payload, pe_offset + 4)
    section_count = _u16(payload, pe_offset + 6)
    timestamp = _u32(payload, pe_offset + 8)
    optional_size = _u16(payload, pe_offset + 20)
    optional_offset = pe_offset + 24
    optional_end = optional_offset + optional_size
    if optional_end > len(payload):
        raise PeMetadataError("PE optional header is truncated")
    magic = _u16(payload, optional_offset)
    if magic == 0x20B:
        directory_offset = optional_offset + 112
        number_offset = optional_offset + 108
    elif magic == 0x10B:
        directory_offset = optional_offset + 96
        number_offset = optional_offset + 92
    else:
        raise PeMetadataError(
            f"unsupported optional header magic: 0x{magic:04x}"
        )
    if number_offset + 4 > optional_end:
        raise PeMetadataError("PE data-directory count is truncated")
    directory_count = min(_u32(payload, number_offset), 16)
    if directory_offset + directory_count * 8 > optional_end:
        raise PeMetadataError("PE data directories are truncated")
    if section_count > MAX_PE_SECTIONS:
        raise PeMetadataError("PE section count is unreasonable")
    section_table = optional_end
    if section_table + section_count * 40 > len(payload):
        raise PeMetadataError("PE section table is truncated")
    sections = []
    for index in range(section_count):
        offset = section_table + index * 40
        name = payload[offset : offset + 8].split(b"\0", 1)[0]
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
            "<IIII",
            payload,
            offset + 8,
        )
        if raw_size and (
            raw_offset > len(payload)
            or raw_size > len(payload) - raw_offset
        ):
            raise PeMetadataError(
                f"PE section {index} raw range is outside the file"
            )
        sections.append(
            _Section(
                _safe_text(name.decode("ascii", "replace"), 32),
                virtual_address,
                virtual_size,
                raw_offset,
                raw_size,
            )
        )
    return _Image(
        payload=payload,
        pe_offset=pe_offset,
        optional_offset=optional_offset,
        optional_size=optional_size,
        directory_offset=directory_offset,
        directory_count=directory_count,
        checksum_offset=optional_offset + 64,
        machine=machine,
        timestamp=timestamp,
        magic=magic,
        sections=tuple(sections),
    )


def _parse_rich_header(
    image: _Image,
    warnings: list[str],
) -> dict[str, object]:
    payload = image.payload
    rich_offset = payload.rfind(b"Rich", 0x40, image.pe_offset)
    if rich_offset < 0 or rich_offset + 8 > image.pe_offset:
        return {
            "present": False,
            "offset": None,
            "xor_key": "",
            "entries": [],
            "decoded": False,
        }
    key = _u32(payload, rich_offset + 4)
    start = None
    cursor = rich_offset - 4
    while cursor >= 0x40:
        if (_u32(payload, cursor) ^ key) == 0x536E6144:
            start = cursor
            break
        cursor -= 4
    if start is None or start + 16 > rich_offset:
        warnings.append(
            "Rich Marker는 있지만 XOR로 해석 가능한 DanS Header를 찾지 못했습니다."
        )
        return {
            "present": True,
            "offset": rich_offset,
            "xor_key": f"0x{key:08x}",
            "entries": [],
            "decoded": False,
        }
    padding = [
        _u32(payload, start + offset) ^ key for offset in (4, 8, 12)
    ]
    if any(padding):
        warnings.append("Rich Header의 DanS Padding이 예상한 0 값이 아닙니다.")
    entries = []
    cursor = start + 16
    while cursor + 8 <= rich_offset:
        if len(entries) >= MAX_RICH_ENTRIES:
            warnings.append(
                f"Rich Entry가 {MAX_RICH_ENTRIES}개 한도를 넘어 나머지를 생략했습니다."
            )
            break
        compid = _u32(payload, cursor) ^ key
        count = _u32(payload, cursor + 4) ^ key
        entries.append(
            asdict(
                PeRichEntry(
                    index=len(entries),
                    product_id=(compid >> 16) & 0xFFFF,
                    build_number=compid & 0xFFFF,
                    use_count=count,
                )
            )
        )
        cursor += 8
    return {
        "present": True,
        "offset": rich_offset,
        "xor_key": f"0x{key:08x}",
        "entries": entries,
        "decoded": True,
    }


def _parse_debug_entries(
    image: _Image,
    max_entries: int,
    warnings: list[str],
) -> tuple[tuple[PeDebugEntry, ...], tuple[PePayloadRange, ...]]:
    rva, size = image.directory(6)
    if not rva or not size:
        return (), ()
    try:
        start = image.rva_to_offset(rva)
    except PeMetadataError as exc:
        warnings.append(f"Debug Directory를 매핑하지 못했습니다: {exc}")
        return (), ()
    if size % 28:
        warnings.append(
            "Debug Directory 크기가 IMAGE_DEBUG_DIRECTORY 크기의 배수가 아닙니다."
        )
    source_count = size // 28
    if source_count > max_entries:
        warnings.append(
            f"Debug Entry {source_count}개 중 앞 {max_entries}개만 분석했습니다."
        )
    entries = []
    payload_ranges = []
    for index in range(min(source_count, max_entries)):
        offset = start + index * 28
        if offset + 28 > len(image.payload):
            warnings.append(f"Debug Entry #{index}가 파일 범위를 벗어났습니다.")
            break
        (
            _characteristics,
            timestamp,
            major,
            minor,
            type_id,
            data_size,
            data_rva,
            data_pointer,
        ) = struct.unpack_from("<IIHHIIII", image.payload, offset)
        data: memoryview | None = None
        data_offset: int | None = None
        if data_size:
            candidate = data_pointer
            if not candidate and data_rva:
                try:
                    candidate = image.rva_to_offset(data_rva)
                except PeMetadataError as exc:
                    warnings.append(
                        f"Debug Entry #{index} Payload를 매핑하지 못했습니다: {exc}"
                    )
                    candidate = 0
            if (
                candidate
                and candidate <= len(image.payload)
                and data_size <= len(image.payload) - candidate
            ):
                data_offset = candidate
                data = memoryview(image.payload)[
                    candidate : candidate + data_size
                ]
            else:
                warnings.append(
                    f"Debug Entry #{index} Payload 범위가 올바르지 않습니다."
                )
        codeview, pdb_name, path_redacted, pdb_guid, pdb_age = (
            _parse_codeview(bytes(data[:4_096]))
            if type_id == 2 and data is not None
            else ("", "", False, "", None)
        )
        entries.append(
            PeDebugEntry(
                index=index,
                type_id=type_id,
                type_name=_DEBUG_TYPES.get(type_id, f"type-{type_id}"),
                timestamp=timestamp,
                timestamp_utc=_timestamp_utc(timestamp),
                major_version=major,
                minor_version=minor,
                data_size=data_size,
                data_sha256=(
                    hashlib.sha256(data).hexdigest()
                    if data is not None
                    else ""
                ),
                codeview_signature=codeview,
                pdb_file_name=pdb_name,
                pdb_path_redacted=path_redacted,
                pdb_guid=pdb_guid,
                pdb_age=pdb_age,
            )
        )
        if data_offset is not None and data_size:
            payload_ranges.append(
                PePayloadRange("debug", data_offset, data_size)
            )
    return tuple(entries), tuple(payload_ranges)


def _parse_codeview(
    data: bytes,
) -> tuple[str, str, bool, str, int | None]:
    if data.startswith(b"RSDS") and len(data) >= 24:
        guid = str(uuid.UUID(bytes_le=data[4:20]))
        age = struct.unpack_from("<I", data, 20)[0]
        path = _terminated_text(data[24:])
        name, redacted = _pdb_file_name(path)
        return "RSDS", name, redacted, guid, age
    if data.startswith(b"NB10") and len(data) >= 16:
        age = struct.unpack_from("<I", data, 12)[0]
        path = _terminated_text(data[16:])
        name, redacted = _pdb_file_name(path)
        return "NB10", name, redacted, "", age
    return "", "", False, "", None


def _parse_resources(
    image: _Image,
    max_resources: int,
    warnings: list[str],
) -> tuple[tuple[PeResource, ...], tuple[PePayloadRange, ...]]:
    resource_rva, resource_size = image.directory(2)
    if not resource_rva or not resource_size:
        return (), ()
    try:
        base = image.rva_to_offset(resource_rva)
    except PeMetadataError as exc:
        warnings.append(f"Resource Directory를 매핑하지 못했습니다: {exc}")
        return (), ()
    limit = min(len(image.payload), base + resource_size)
    resources: list[PeResource] = []
    payload_ranges: list[PePayloadRange] = []
    visited: set[int] = set()
    node_count = 0
    total_hashed = 0

    def relative_range(relative: int, size: int) -> int | None:
        if relative > resource_size or size > resource_size - relative:
            return None
        absolute = base + relative
        if absolute > limit or size > limit - absolute:
            return None
        return absolute

    def component(name_field: int, depth: int) -> tuple[str, int | None]:
        if name_field & 0x80000000:
            relative = name_field & 0x7FFFFFFF
            length_offset = relative_range(relative, 2)
            if length_offset is None:
                return "<invalid-name>", None
            length = _u16(image.payload, length_offset)
            byte_length = length * 2
            text_offset = relative_range(relative + 2, byte_length)
            if text_offset is None:
                return "<invalid-name>", None
            text = image.payload[
                text_offset : text_offset + byte_length
            ].decode("utf-16le", "replace")
            return _safe_text(text, MAX_TEXT), None
        identifier = name_field & 0xFFFF
        if depth == 0:
            return _RESOURCE_TYPES.get(identifier, f"TYPE_{identifier}"), identifier
        return str(identifier), identifier

    def walk(relative: int, path: tuple[tuple[str, int | None], ...], depth: int) -> None:
        nonlocal node_count, total_hashed
        if depth > MAX_RESOURCE_DEPTH:
            warnings.append(
                f"Resource Tree가 {MAX_RESOURCE_DEPTH}단계 한도를 넘었습니다."
            )
            return
        if relative in visited:
            warnings.append("Resource Directory 순환 참조를 건너뛰었습니다.")
            return
        visited.add(relative)
        node_count += 1
        if node_count > MAX_RESOURCE_NODES:
            warnings.append(
                f"Resource Directory Node가 {MAX_RESOURCE_NODES}개 한도를 넘었습니다."
            )
            return
        directory = relative_range(relative, 16)
        if directory is None:
            warnings.append("Resource Directory Header 범위가 올바르지 않습니다.")
            return
        named_count, id_count = struct.unpack_from(
            "<HH",
            image.payload,
            directory + 12,
        )
        count = named_count + id_count
        if count > 4_096:
            warnings.append("Resource Directory Entry 수가 비정상적으로 큽니다.")
            return
        entries = relative_range(relative + 16, count * 8)
        if entries is None:
            warnings.append("Resource Directory Entry 배열이 잘렸습니다.")
            return
        for entry_index in range(count):
            if len(resources) >= max_resources:
                return
            name_field, data_field = struct.unpack_from(
                "<II",
                image.payload,
                entries + entry_index * 8,
            )
            part = component(name_field, depth)
            next_path = (*path, part)
            child_relative = data_field & 0x7FFFFFFF
            if data_field & 0x80000000:
                walk(child_relative, next_path, depth + 1)
                continue
            data_entry = relative_range(child_relative, 16)
            if data_entry is None:
                warnings.append("Resource Data Entry 범위가 올바르지 않습니다.")
                continue
            data_rva, data_size, code_page, _reserved = struct.unpack_from(
                "<IIII",
                image.payload,
                data_entry,
            )
            data = b""
            hashed = False
            valid_data_offset: int | None = None
            if data_size:
                mapping_failed = False
                try:
                    data_offset = image.rva_to_offset(data_rva)
                except PeMetadataError as exc:
                    warnings.append(
                        f"Resource Payload를 매핑하지 못했습니다: {exc}"
                    )
                    data_offset = None
                    mapping_failed = True
                if data_offset is not None and data_size <= len(image.payload) - data_offset:
                    valid_data_offset = data_offset
                    payload_ranges.append(
                        PePayloadRange("resource", data_offset, data_size)
                    )
                if valid_data_offset is None and not mapping_failed:
                    warnings.append("Resource Payload 범위가 파일 밖입니다.")
                elif valid_data_offset is not None and data_size > MAX_RESOURCE_HASH_BYTES:
                    warnings.append(
                        "단일 Resource Payload가 Hash 분석 한도를 넘어 원문을 읽지 않았습니다."
                    )
                elif (
                    valid_data_offset is not None
                    and total_hashed + data_size
                    > MAX_TOTAL_RESOURCE_HASH_BYTES
                ):
                    warnings.append(
                        "Resource Payload 전체 Hash 분석 한도에 도달했습니다."
                    )
                elif valid_data_offset is not None:
                    data = image.payload[
                        valid_data_offset : valid_data_offset + data_size
                    ]
                    total_hashed += data_size
                    hashed = True
            type_label = next_path[0][0] if next_path else ""
            type_id = next_path[0][1] if next_path else None
            name = next_path[1][0] if len(next_path) > 1 else ""
            language_id = (
                next_path[2][1] if len(next_path) > 2 else None
            )
            resources.append(
                PeResource(
                    index=len(resources),
                    path="/".join(part[0] for part in next_path),
                    type_id=type_id,
                    type_name=type_label,
                    name=name,
                    language_id=language_id,
                    data_rva=data_rva,
                    size=data_size,
                    code_page=code_page,
                    sha256=(
                        hashlib.sha256(data).hexdigest() if hashed else ""
                    ),
                    content_kind=_content_kind(data) if hashed else "unread",
                    hashed=hashed,
                )
            )

    walk(0, (), 0)
    if len(resources) >= max_resources:
        warnings.append(
            f"Resource가 {max_resources}개 보존 한도에 도달했습니다."
        )
    return tuple(resources), tuple(payload_ranges)


def _parse_certificates(
    image: _Image,
    max_certificates: int,
    warnings: list[str],
) -> tuple[
    tuple[PeCertificate, ...],
    dict[str, object],
    tuple[PePayloadRange, ...],
]:
    table_offset, table_size = image.directory(4)
    security_entry_offset = (
        image.directory_offset + 4 * 8
        if image.directory_count > 4
        else -1
    )
    if not table_offset and not table_size:
        return (), {
            "status": "unsigned",
            "certificate_table_offset": 0,
            "certificate_table_size": 0,
            "certificate_count": 0,
            "trust_verified": False,
            "unsigned_content_sha256": _unsigned_content_hash(
                image,
                0,
                0,
                security_entry_offset,
            ),
        }, ()
    if (
        not table_offset
        or not table_size
        or table_offset > len(image.payload)
        or table_size > len(image.payload) - table_offset
    ):
        warnings.append("Certificate Table 범위가 파일 밖입니다.")
        return (), {
            "status": "malformed",
            "certificate_table_offset": table_offset,
            "certificate_table_size": table_size,
            "certificate_count": 0,
            "trust_verified": False,
            "unsigned_content_sha256": "",
        }, ()
    certificates = []
    cursor = table_offset
    end = table_offset + table_size
    while cursor + 8 <= end:
        if len(certificates) >= max_certificates:
            warnings.append(
                f"WIN_CERTIFICATE가 {max_certificates}개 보존 한도에 도달했습니다."
            )
            break
        length, revision, cert_type = struct.unpack_from(
            "<IHH",
            image.payload,
            cursor,
        )
        if length < 8 or length > end - cursor:
            warnings.append("WIN_CERTIFICATE 길이가 올바르지 않습니다.")
            break
        certificate_payload = memoryview(image.payload)[
            cursor + 8 : cursor + length
        ]
        certificates.append(
            PeCertificate(
                index=len(certificates),
                file_offset=cursor,
                length=length,
                revision={
                    0x0100: "1.0",
                    0x0200: "2.0",
                }.get(revision, f"0x{revision:04x}"),
                certificate_type=_CERTIFICATE_TYPES.get(
                    cert_type,
                    f"type-0x{cert_type:04x}",
                ),
                payload_size=len(certificate_payload),
                payload_sha256=hashlib.sha256(certificate_payload).hexdigest(),
            )
        )
        cursor += (length + 7) & ~7
    if cursor < end and any(image.payload[cursor:end]):
        warnings.append("Certificate Table 끝에 해석하지 못한 데이터가 있습니다.")
    status = "present-unverified" if certificates else "malformed"
    return tuple(certificates), {
        "status": status,
        "certificate_table_offset": table_offset,
        "certificate_table_size": table_size,
        "certificate_count": len(certificates),
        "trust_verified": False,
        "unsigned_content_sha256": _unsigned_content_hash(
            image,
            table_offset,
            table_size,
            security_entry_offset,
        ),
    }, (PePayloadRange("certificate", table_offset, table_size),)


def _unsigned_content_hash(
    image: _Image,
    certificate_offset: int,
    certificate_size: int,
    security_entry_offset: int,
) -> str:
    excluded = [
        (image.checksum_offset, 4),
        (security_entry_offset, 8),
    ]
    if certificate_offset and certificate_size:
        excluded.append((certificate_offset, certificate_size))
    valid = sorted(
        (start, start + size)
        for start, size in excluded
        if 0 <= start <= len(image.payload)
        and 0 <= size <= len(image.payload) - start
    )
    merged: list[tuple[int, int]] = []
    for start, end in valid:
        if merged and start <= merged[-1][1]:
            previous_start, previous_end = merged[-1]
            merged[-1] = (previous_start, max(previous_end, end))
        else:
            merged.append((start, end))
    digest = hashlib.sha256()
    payload = memoryview(image.payload)
    cursor = 0
    for start, end in merged:
        digest.update(payload[cursor:start])
        cursor = end
    digest.update(payload[cursor:])
    return digest.hexdigest()


def _review_candidates(
    resources: tuple[PeResource, ...],
    debug_entries: tuple[PeDebugEntry, ...],
    certificates: tuple[PeCertificate, ...],
    warnings: list[str],
) -> tuple[PeMetadataReviewCandidate, ...]:
    candidates: list[PeMetadataReviewCandidate] = []
    embedded_pe = tuple(
        item.index for item in resources if item.content_kind == "pe"
    )
    if embedded_pe:
        candidates.append(
            PeMetadataReviewCandidate(
                "pe.embedded_executable_resource",
                "PE 형식 내장 Resource",
                "high",
                "high",
                f"Resource {len(embedded_pe)}개가 MZ Header로 시작하며 Payload 원문은 보존하지 않았습니다.",
                "Dropper·Installer·Updater 또는 정상 내장 도구일 수 있어 SHA-256 기준 별도 추출 검토가 필요합니다.",
                "형식 Marker만으로 실행 여부·악성 여부·Resource의 실제 사용을 확정하지 않습니다.",
                embedded_pe,
                (),
                (),
            )
        )
    embedded_archives = tuple(
        item.index
        for item in resources
        if item.content_kind in {"zip", "cab", "compound-file"}
    )
    if embedded_archives:
        candidates.append(
            PeMetadataReviewCandidate(
                "pe.embedded_archive_resource",
                "Archive 형식 내장 Resource",
                "medium",
                "high",
                f"Resource {len(embedded_archives)}개가 Archive·Compound 형식 Marker를 가집니다.",
                "설치 Payload·문서·추가 객체가 포함됐을 수 있어 Hash 기준 별도 추출 검토 후보입니다.",
                "Marker만 확인했으며 내부 파일이나 사용 행위를 분석하지 않았습니다.",
                embedded_archives,
                (),
                (),
            )
        )
    redacted_pdb = tuple(
        item.index for item in debug_entries if item.pdb_path_redacted
    )
    if redacted_pdb:
        candidates.append(
            PeMetadataReviewCandidate(
                "pe.pdb_path_redacted",
                "Directory를 제거한 PDB 경로",
                "info",
                "high",
                f"CodeView Entry {len(redacted_pdb)}개에 Directory를 포함한 PDB 경로가 있어 Directory를 저장하지 않았습니다.",
                "Build 환경·사용자명 노출 가능성이 있으므로 원본 공유 전 Debug 정보 제거 정책을 검토할 후보입니다.",
                "결과에는 PDB 파일명만 남겼으며 경로 자체의 민감도나 개발 환경을 확인하지 않았습니다.",
                (),
                redacted_pdb,
                (),
            )
        )
    if certificates:
        indexes = tuple(item.index for item in certificates)
        candidates.append(
            PeMetadataReviewCandidate(
                "pe.authenticode_unverified",
                "Trust를 검증하지 않은 Authenticode 구조",
                "info",
                "high",
                f"WIN_CERTIFICATE {len(certificates)}개가 있으나 게시자·Chain·Revocation·서명 유효성은 검증하지 않았습니다.",
                "서명 존재와 신뢰 검증을 구분하고 승인된 오프라인 Trust 정책으로 후속 확인해야 합니다.",
                "Certificate Payload SHA-256과 구조만 확인했으며 서명됨 또는 안전함을 확정하지 않습니다.",
                (),
                (),
                indexes,
            )
        )
    unsupported = tuple(
        item.index
        for item in certificates
        if item.certificate_type != "pkcs_signed_data"
    )
    if unsupported:
        candidates.append(
            PeMetadataReviewCandidate(
                "pe.non_pkcs_certificate",
                "비표준 Certificate Entry Type",
                "low",
                "high",
                f"WIN_CERTIFICATE {len(unsupported)}개가 PKCS SignedData 이외 Type입니다.",
                "도구·플랫폼별 처리 차이를 확인할 구조 후보입니다.",
                "비표준 Type만으로 서명 우회나 악성을 확정하지 않습니다.",
                (),
                (),
                unsupported,
            )
        )
    if warnings:
        candidates.append(
            PeMetadataReviewCandidate(
                "pe.metadata_structure_warning",
                "PE 출처 메타데이터 구조 경고",
                "medium",
                "high",
                f"Resource·Rich·Debug·Certificate 구조 경고 {len(warnings)}개가 발생했습니다.",
                "손상·비표준 Linker·Packer·분석 방해 가능성을 원본 구조와 대조할 후보입니다.",
                "구조 경고는 악성·변조·서명 실패를 확정하지 않습니다.",
                (),
                (),
                (),
            )
        )
    return tuple(candidates)


def _content_kind(data: bytes) -> str:
    if data.startswith(b"MZ"):
        return "pe"
    if data.startswith(b"PK\x03\x04"):
        return "zip"
    if data.startswith(b"MSCF"):
        return "cab"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "compound-file"
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith(b"<?xml") or data.lstrip().startswith(b"<assembly"):
        return "xml"
    return "opaque"


def _pdb_file_name(path: str) -> tuple[str, bool]:
    if not path:
        return "", False
    normalized = path.replace("\\", "/")
    name = normalized.rsplit("/", 1)[-1]
    redacted = bool(
        "/" in normalized or _ABSOLUTE_WINDOWS_PATH.match(path)
    )
    return _safe_text(name, MAX_TEXT), redacted


def _terminated_text(data: bytes) -> str:
    raw = data.split(b"\0", 1)[0][:4_096]
    return raw.decode("utf-8", "replace")


def _timestamp_utc(value: int) -> str:
    if not value:
        return ""
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return ""


def _safe_text(value: str, limit: int) -> str:
    value = "".join(
        character if character.isprintable() else "\ufffd"
        for character in value
    )
    return value[:limit]


def _u16(payload: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(payload):
        raise PeMetadataError("PE field is truncated")
    return struct.unpack_from("<H", payload, offset)[0]


def _u32(payload: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(payload):
        raise PeMetadataError("PE field is truncated")
    return struct.unpack_from("<I", payload, offset)[0]
