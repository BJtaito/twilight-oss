from __future__ import annotations

import struct
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


IMAGE_SCN_MEM_EXECUTE = 0x20000000
MACHINE_I386 = 0x014C
MACHINE_AMD64 = 0x8664


class DisassemblyError(ValueError):
    """Raised when bounded static disassembly cannot be performed safely."""


@dataclass(frozen=True, slots=True)
class DisassemblyInstruction:
    address: int
    offset: int
    size: int
    bytes_hex: str
    mnemonic: str
    operands: str
    flow: str
    target_address: int | None
    target_kind: str
    referenced_addresses: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class DisassemblyRegion:
    section: str
    virtual_address: int
    raw_offset: int
    bytes_considered: int
    entry_point_region: bool


@dataclass(frozen=True, slots=True)
class DisassemblyResult:
    architecture: str
    image_base: int
    entry_point: int
    truncated: bool
    regions: tuple[DisassemblyRegion, ...]
    instructions: tuple[DisassemblyInstruction, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class _PeSection:
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int


def disassemble_pe(
    path: str | Path,
    *,
    max_bytes_per_region: int = 1024 * 1024,
    max_instructions: int = 50_000,
) -> DisassemblyResult:
    if not 256 <= max_bytes_per_region <= 1024 * 1024:
        raise ValueError("max_bytes_per_region must be from 256 to 1048576")
    if not 1 <= max_instructions <= 200_000:
        raise ValueError("max_instructions must be from 1 to 200000")
    target = Path(path).expanduser().resolve()
    payload = target.read_bytes()
    machine, image_base, entry_rva, sections = _parse_pe(payload)
    architecture, mode = _capstone_mode(machine)
    try:
        from capstone import CS_ARCH_X86, Cs
    except ImportError as exc:
        raise DisassemblyError("Capstone Python package is not installed") from exc

    decoder = Cs(CS_ARCH_X86, mode)
    decoder.detail = True
    decoder.skipdata = True
    executable = [s for s in sections if s.characteristics & IMAGE_SCN_MEM_EXECUTE]
    if not executable:
        raise DisassemblyError("PE has no executable section")

    ordered = sorted(
        executable,
        key=lambda section: not _contains_rva(section, entry_rva),
    )
    instructions: list[DisassemblyInstruction] = []
    regions: list[DisassemblyRegion] = []
    truncated = False
    for section in ordered:
        entry_region = _contains_rva(section, entry_rva)
        # Decode from the entry point first so it is always retained, then cover the
        # executable bytes before it. The previous implementation silently skipped
        # every function before a late entry point in the same section.
        delta = entry_rva - section.virtual_address if entry_region else 0
        segments = [(delta, section.raw_size - delta)]
        if entry_region and delta > 0:
            segments.append((0, delta))
        for segment_delta, segment_size in segments:
            raw_start = section.raw_offset + segment_delta
            available = max(
                0,
                min(segment_size, section.raw_size - segment_delta, len(payload) - raw_start),
            )
            considered = min(available, max_bytes_per_region)
            if available > considered:
                truncated = True
            if considered <= 0:
                continue
            virtual_start = image_base + section.virtual_address + segment_delta
            regions.append(
                DisassemblyRegion(
                    section.name,
                    virtual_start,
                    raw_start,
                    considered,
                    entry_region and segment_delta == delta,
                )
            )
            for item in decoder.disasm(payload[raw_start : raw_start + considered], virtual_start):
                target_address, target_kind = _branch_target(item)
                instructions.append(
                    DisassemblyInstruction(
                        address=int(item.address),
                        offset=raw_start + int(item.address - virtual_start),
                        size=int(item.size),
                        bytes_hex=bytes(item.bytes).hex(" "),
                        mnemonic=str(item.mnemonic),
                        operands=str(item.op_str),
                        flow=_flow_kind(str(item.mnemonic)),
                        target_address=target_address,
                        target_kind=target_kind,
                        referenced_addresses=_referenced_addresses(item, target_address),
                    )
                )
                if len(instructions) >= max_instructions:
                    truncated = True
                    break
            if len(instructions) >= max_instructions:
                break
        if len(instructions) >= max_instructions:
            break

    instructions.sort(key=lambda item: item.address)

    return DisassemblyResult(
        architecture=architecture,
        image_base=image_base,
        entry_point=image_base + entry_rva,
        truncated=truncated,
        regions=tuple(regions),
        instructions=tuple(instructions),
        limitations=(
            "선형 정적 디스어셈블 결과이며 함수 경계와 제어 흐름을 확정하지 않습니다.",
            "코드와 데이터가 섞인 영역, 난독화, 패킹, 런타임 생성 코드는 오해석될 수 있습니다.",
            "대상 파일을 실행하지 않았으며 실행 섹션당 1 MiB와 전체 50,000개 명령어 상한을 적용했습니다.",
        ),
    )


def _parse_pe(payload: bytes) -> tuple[int, int, int, tuple[_PeSection, ...]]:
    if len(payload) < 0x40 or payload[:2] != b"MZ":
        raise DisassemblyError("target is not a DOS/PE image")
    pe_offset = struct.unpack_from("<I", payload, 0x3C)[0]
    if pe_offset > len(payload) - 24 or payload[pe_offset : pe_offset + 4] != b"PE\0\0":
        raise DisassemblyError("PE signature is missing or truncated")
    machine, count = struct.unpack_from("<HH", payload, pe_offset + 4)
    optional_size = struct.unpack_from("<H", payload, pe_offset + 20)[0]
    optional = pe_offset + 24
    if optional_size < 32 or optional > len(payload) - optional_size:
        raise DisassemblyError("PE optional header is truncated")
    magic = struct.unpack_from("<H", payload, optional)[0]
    entry_rva = struct.unpack_from("<I", payload, optional + 16)[0]
    if magic == 0x20B:
        image_base = struct.unpack_from("<Q", payload, optional + 24)[0]
    elif magic == 0x10B:
        image_base = struct.unpack_from("<I", payload, optional + 28)[0]
    else:
        raise DisassemblyError(f"unsupported PE optional header magic: 0x{magic:04x}")
    section_offset = optional + optional_size
    if count > 96 or section_offset + count * 40 > len(payload):
        raise DisassemblyError("PE section table is truncated or unreasonable")
    sections = []
    for index in range(count):
        offset = section_offset + index * 40
        name = payload[offset : offset + 8].split(b"\0", 1)[0].decode("ascii", "replace")
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
            "<IIII", payload, offset + 8
        )
        characteristics = struct.unpack_from("<I", payload, offset + 36)[0]
        sections.append(
            _PeSection(name or f"section-{index}", virtual_address, virtual_size, raw_offset, raw_size, characteristics)
        )
    return machine, image_base, entry_rva, tuple(sections)


def _capstone_mode(machine: int) -> tuple[str, int]:
    try:
        from capstone import CS_MODE_32, CS_MODE_64
    except ImportError as exc:
        raise DisassemblyError("Capstone Python package is not installed") from exc
    if machine == MACHINE_I386:
        return "x86-32", CS_MODE_32
    if machine == MACHINE_AMD64:
        return "x86-64", CS_MODE_64
    raise DisassemblyError(f"unsupported PE machine for built-in disassembly: 0x{machine:04x}")


def _contains_rva(section: _PeSection, rva: int) -> bool:
    size = max(section.virtual_size, section.raw_size)
    return section.virtual_address <= rva < section.virtual_address + size


def _flow_kind(mnemonic: str) -> str:
    value = mnemonic.lower()
    if value.startswith("call"):
        return "call"
    if value.startswith("ret"):
        return "return"
    if value == "jmp":
        return "jump"
    if value.startswith("j") or value.startswith("loop"):
        return "branch"
    return ""


def _branch_target(instruction) -> tuple[int | None, str]:
    mnemonic = str(getattr(instruction, "mnemonic", "")).lower()
    if not (mnemonic.startswith("call") or mnemonic.startswith("j")):
        return None, ""
    try:
        from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

        operands = instruction.operands
        if not operands:
            return None, ""
        operand = operands[0]
        if operand.type == X86_OP_IMM:
            return int(operand.imm), "direct"
        if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
            return (
                int(instruction.address + instruction.size + operand.mem.disp),
                "rip-indirect-slot",
            )
    except (AttributeError, ImportError, IndexError, TypeError, ValueError):
        return None, ""
    return None, "unresolved-indirect"


def _referenced_addresses(instruction, branch_target: int | None) -> tuple[int, ...]:
    """Return bounded explicit and RIP-relative addresses used by an instruction."""
    values: set[int] = set()
    try:
        from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

        for operand in instruction.operands[:8]:
            if operand.type == X86_OP_IMM:
                value = int(operand.imm)
                if value >= 0x1000:
                    values.add(value)
            elif operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                values.add(int(instruction.address + instruction.size + operand.mem.disp))
    except Exception:
        # Capstone raises a version-specific CsError for SKIPDATA pseudo-instructions.
        # A missing optional reference must never abort the primary disassembly.
        return ()
    if branch_target is not None:
        values.discard(branch_target)
    return tuple(sorted(values))
