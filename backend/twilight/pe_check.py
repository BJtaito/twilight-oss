from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path
import struct
from typing import Literal

from twilight.local_file import LocalFileError, read_local_file
from twilight.pe_metadata import (
    MAX_PE_SECTIONS,
    PeHeaders,
    PeMetadataError,
    PeSectionHeader,
    display_pe_section_name,
    read_pe_headers,
)


MAX_PE_CHECK_BYTES = 64 * 1024 * 1024

FieldValue = int | str
ParserStatus = Literal["parsed", "partial", "rejected", "skipped", "error"]
CheckStatus = Literal["agree", "different", "rejected", "incomplete"]


@dataclass(frozen=True, slots=True)
class PeParserState:
    status: ParserStatus
    detail: str = ""


@dataclass(frozen=True, slots=True)
class PeFieldComparison:
    field: str
    twilight: FieldValue | None
    pefile: FieldValue | None

    @property
    def different(self) -> bool:
        return self.twilight != self.pefile


@dataclass(frozen=True, slots=True)
class PeCheckResult:
    file_name: str
    bytes_read: int
    file_sha256: str
    status: CheckStatus
    twilight: PeParserState
    pefile: PeParserState
    fields: tuple[PeFieldComparison, ...]

    def to_dict(self) -> dict[str, object]:
        return {"schema_version": 1, **asdict(self)}


def format_pe_value(field: str, value: FieldValue | None) -> str:
    if value is None:
        return "—"
    if isinstance(value, int) and field not in {"declared_sections", "parsed_sections"}:
        return f"0x{value:X}"
    return str(value)


def check_pe_file(target: Path) -> PeCheckResult:
    payload = read_local_file(target, MAX_PE_CHECK_BYTES, "Selected PE file")
    return check_pe_snapshot(payload, file_name=target.name)


def check_pe_snapshot(payload: bytes, *, file_name: str) -> PeCheckResult:
    """Compare two read-only interpretations of a single bounded snapshot."""
    if len(payload) > MAX_PE_CHECK_BYTES:
        raise LocalFileError(f"Selected PE file exceeds the {MAX_PE_CHECK_BYTES:,}-byte limit.")
    twilight_state, twilight_headers = _read_with_twilight(payload)
    pefile_state, pefile_headers = _read_with_pefile(payload)
    left, right = _as_fields(twilight_headers), _as_fields(pefile_headers)
    fields = tuple(
        PeFieldComparison(field, left.get(field), right.get(field))
        for field in dict.fromkeys((*left, *right))
    )
    status: CheckStatus
    if twilight_state.status == pefile_state.status == "parsed":
        status = "different" if any(row.different for row in fields) else "agree"
    elif twilight_state.status == pefile_state.status == "rejected":
        status = "rejected"
    else:
        status = "incomplete"
    return PeCheckResult(
        file_name=file_name,
        bytes_read=len(payload),
        file_sha256=sha256(payload).hexdigest(),
        status=status,
        twilight=twilight_state,
        pefile=pefile_state,
        fields=fields,
    )


def _read_with_twilight(payload: bytes) -> tuple[PeParserState, PeHeaders | None]:
    try:
        return PeParserState("parsed"), read_pe_headers(payload)
    except PeMetadataError as exc:
        return PeParserState("rejected", str(exc)), None
    except Exception as exc:
        return PeParserState("error", f"Parser error: {type(exc).__name__}"), None


def _read_with_pefile(payload: bytes) -> tuple[PeParserState, PeHeaders | None]:
    # pefile is only needed for this comparison; import it here so a missing
    # package leaves Twilight's own reader and the rest of the tool working.
    try:
        import pefile
    except ImportError:
        return PeParserState("skipped", "pefile is not installed."), None
    # Bound the second parser independently, even when Twilight rejects the input.
    if len(payload) >= 64 and payload.startswith(b"MZ"):
        offset = struct.unpack_from("<I", payload, 60)[0]
        if offset <= len(payload) - 24 and payload[offset:offset + 4] == b"PE\0\0":
            if struct.unpack_from("<H", payload, offset + 6)[0] > MAX_PE_SECTIONS:
                return PeParserState("skipped", f"Section count exceeds {MAX_PE_SECTIONS}."), None
    try:
        with pefile.PE(data=payload, fast_load=True) as image:
            optional = image.OPTIONAL_HEADER
            file_header = image.FILE_HEADER
            sections = tuple(
                PeSectionHeader(
                    header_offset=section.get_file_offset(),
                    name=display_pe_section_name(section.Name),
                    virtual_address=section.VirtualAddress,
                    virtual_size=section.Misc_VirtualSize,
                    raw_offset=section.PointerToRawData,
                    raw_size=section.SizeOfRawData,
                    characteristics=section.Characteristics,
                )
                # pefile sorts by RVA; the on-disk order is the comparison key.
                for section in sorted(image.sections, key=lambda value: value.get_file_offset())
            )
            headers = PeHeaders(
                pe_offset=image.DOS_HEADER.e_lfanew,
                machine=file_header.Machine,
                coff_timestamp=file_header.TimeDateStamp,
                coff_characteristics=file_header.Characteristics,
                optional_size=file_header.SizeOfOptionalHeader,
                optional_magic=optional.Magic,
                entry_point_rva=optional.AddressOfEntryPoint,
                image_base=optional.ImageBase,
                section_alignment=optional.SectionAlignment,
                file_alignment=optional.FileAlignment,
                image_size=optional.SizeOfImage,
                headers_size=optional.SizeOfHeaders,
                subsystem=optional.Subsystem,
                declared_sections=file_header.NumberOfSections,
                sections=sections,
            )
    except pefile.PEFormatError as exc:
        detail = "".join(ch if ch.isprintable() else " " for ch in str(exc)[:240])
        return PeParserState("rejected", detail), None
    except Exception as exc:
        return PeParserState("error", f"Parser error: {type(exc).__name__}"), None
    if len(sections) != headers.declared_sections:
        return PeParserState("partial", f"Read {len(sections)} of {headers.declared_sections} section headers."), headers
    return PeParserState("parsed"), headers


def _as_fields(headers: PeHeaders | None) -> dict[str, FieldValue]:
    if headers is None:
        return {}
    fields = asdict(headers)
    sections = fields.pop("sections")
    fields["parsed_sections"] = len(sections)
    for index, section in enumerate(sections):
        for field, value in section.items():
            fields[f"section[{index}].{field}"] = value
    return fields
