from __future__ import annotations

import os
import re
import struct
from pathlib import Path

from twilight.models import Classification


_PE_MACHINES = {
    0x014C: "x86",
    0x8664: "x86-64",
    0x01C0: "ARM",
    0xAA64: "ARM64",
}

_ELF_MACHINES = {
    0x0003: "x86",
    0x003E: "x86-64",
    0x0028: "ARM",
    0x00B7: "ARM64",
    0x00F3: "RISC-V",
}


def classify_file(path: str | os.PathLike[str]) -> Classification:
    target = Path(path)
    with target.open("rb") as stream:
        header = stream.read(4096)

    pe = _classify_pe(header)
    if pe is not None:
        return pe

    elf = _classify_elf(header)
    if elf is not None:
        return elf

    if header[:4] in {
        b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"
    }:
        return Classification("network-capture", "pcap")
    if header.startswith(b"\x0a\x0d\x0d\x0a"):
        return Classification("network-capture", "pcapng")

    if target.suffix.lower() == ".har":
        return Classification("web-artifact", "har")
    if target.suffix.lower() in {".graphql", ".graphqls", ".gql"}:
        return Classification("web-artifact", "graphql")
    if _looks_like_openapi(header):
        return Classification("web-artifact", "openapi")
    if _looks_like_har(header):
        return Classification("web-artifact", "har")
    if _looks_like_graphql(header):
        return Classification("web-artifact", "graphql")
    if header.startswith(b"%PDF-"):
        return Classification("document", "pdf")
    if header.startswith(b"PK\x03\x04"):
        return Classification("archive", "zip")
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return Classification("image", "png")
    if header.startswith((b"#!", b"@echo off", b"@ECHO OFF")):
        return Classification("script", _script_kind(target.suffix))
    if _looks_like_text(header):
        return Classification("text", _script_kind(target.suffix, default="plain-text"))
    return Classification("binary", "unknown-binary")


def _classify_pe(header: bytes) -> Classification | None:
    if not header.startswith(b"MZ"):
        return None
    details: dict[str, object] = {"dos_signature": "MZ"}
    if len(header) < 0x40:
        return Classification("executable", "pe", details=details)
    pe_offset = struct.unpack_from("<I", header, 0x3C)[0]
    details["pe_offset"] = pe_offset
    if pe_offset + 24 > len(header) or header[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return Classification("executable", "dos-mz", details=details)
    machine, section_count, timestamp = struct.unpack_from("<HHI", header, pe_offset + 4)
    characteristics = struct.unpack_from("<H", header, pe_offset + 22)[0]
    details.update(
        {
            "machine": f"0x{machine:04x}",
            "section_count": section_count,
            "coff_timestamp": timestamp,
            "is_dll": bool(characteristics & 0x2000),
        }
    )
    kind = "pe-dll" if details["is_dll"] else "pe-executable"
    return Classification("executable", kind, _PE_MACHINES.get(machine, "unknown"), details)


def _classify_elf(header: bytes) -> Classification | None:
    if not header.startswith(b"\x7fELF") or len(header) < 20:
        return None
    elf_class = {1: "32-bit", 2: "64-bit"}.get(header[4], "unknown")
    byte_order = {1: "little", 2: "big"}.get(header[5], "unknown")
    endian = "<" if byte_order == "little" else ">"
    machine = struct.unpack_from(f"{endian}H", header, 18)[0] if byte_order != "unknown" else 0
    return Classification(
        "executable",
        "elf",
        _ELF_MACHINES.get(machine, "unknown"),
        {"class": elf_class, "byte_order": byte_order, "machine": f"0x{machine:04x}"},
    )


def _script_kind(suffix: str, default: str = "script") -> str:
    return {
        ".py": "python",
        ".ps1": "powershell",
        ".bat": "batch",
        ".cmd": "batch",
        ".sh": "shell",
        ".js": "javascript",
        ".vbs": "vbscript",
    }.get(suffix.lower(), default)


def _looks_like_text(data: bytes) -> bool:
    if not data:
        return True
    sample = data[:1024]
    printable = sum(byte in b"\t\n\r\f\b" or 0x20 <= byte <= 0x7E for byte in sample)
    return printable / len(sample) >= 0.90


def _looks_like_har(data: bytes) -> bool:
    sample = data[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")
    if not sample.startswith(b"{"):
        return False
    return bool(
        re.search(rb'"log"\s*:', sample)
        and re.search(rb'"entries"\s*:', sample)
    )


def _looks_like_openapi(data: bytes) -> bool:
    sample = data[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")
    if sample.startswith(b"{"):
        return bool(
            re.search(rb'"openapi"\s*:\s*"3\.', sample)
            or re.search(rb'"swagger"\s*:\s*"2\.0"', sample)
        )
    return bool(
        re.search(rb"(?m)^openapi\s*:\s*['\"]?3\.", sample)
        or re.search(rb"(?m)^swagger\s*:\s*['\"]?2\.0['\"]?\s*$", sample)
    )


def _looks_like_graphql(data: bytes) -> bool:
    sample = data[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")
    return bool(
        re.search(
            rb"(?m)^[ \t]*(?:schema|scalar|interface|union|enum|input|directive)"
            rb"(?:[ \t]|@|\{)",
            sample,
        )
        or re.search(
            rb"(?m)^[ \t]*type[ \t]+(?:Query|Mutation|Subscription)\b",
            sample,
        )
        or re.search(
            rb"(?m)^[ \t]*(?:query|mutation|subscription|fragment)"
            rb"[ \t]+[_A-Za-z][_0-9A-Za-z]*\b",
            sample,
        )
    )
