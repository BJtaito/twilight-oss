import hashlib
import struct
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from twilight.native import NativePeResult, NativePeSection, NativeScanResult
from twilight.pe import (
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE,
    IMAGE_DLLCHARACTERISTICS_GUARD_CF,
    IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
    TW_PE_WARNING_ENTRY_POINT_OUTSIDE_SECTIONS,
    explain_pe,
)
from twilight.triage import analyze_file


def minimal_pe_bytes() -> bytes:
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", data, 0x98, 0x20B)
    struct.pack_into("<I", data, 0xA8, 0x1000)
    struct.pack_into("<Q", data, 0xB0, 0x140000000)
    struct.pack_into("<II", data, 0xB8, 0x1000, 0x200)
    struct.pack_into("<II", data, 0xD0, 0x2000, 0x200)
    struct.pack_into("<HH", data, 0xDC, 3, 0x140)
    struct.pack_into("<I", data, 0x104, 16)
    data[0x188:0x18D] = b".text"
    struct.pack_into("<IIII", data, 0x190, 0x180, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, 0x1AC, 0x60000020)
    data[0x200:] = bytes(range(256)) * 2
    return bytes(data)


class FakePeScanner:
    backend_name = "test-c-native"

    def scan_file(self, path: Path, min_ascii_string_length: int = 4) -> NativeScanResult:
        payload = path.read_bytes()
        return NativeScanResult(
            len(payload), hashlib.sha256(payload).hexdigest(), 6.0, 4
        )

    def analyze_pe(self, path: Path) -> NativePeResult:
        return NativePeResult(
            file_size=path.stat().st_size,
            machine=0x8664,
            optional_magic=0x20B,
            characteristics=0x22,
            coff_timestamp=0,
            image_base=0x140000000,
            entry_point_rva=0x1000,
            section_alignment=0x1000,
            file_alignment=0x200,
            size_of_image=0x2000,
            size_of_headers=0x200,
            subsystem=3,
            dll_characteristics=0,
            warning_flags=0,
            overlay_offset=path.stat().st_size,
            overlay_size=0,
            sections=(
                NativePeSection(
                    ".text",
                    0x1000,
                    0x180,
                    0x200,
                    0x200,
                    0x60000020,
                    8.0,
                    False,
                ),
            ),
        )


class PeExplanationTests(unittest.TestCase):
    def test_quick_triage_adds_native_pe_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(minimal_pe_bytes())
            result = analyze_file(path, scanner=FakePeScanner())
        evidence_ids = {item.id for item in result.evidence}
        finding_ids = {item.id for item in result.findings}
        self.assertIn("pe.sections", evidence_ids)
        self.assertIn("pe-missing-mitigations", finding_ids)
        self.assertIn("C 네이티브 PE 구조 분석", result.summary)

    def test_pe_interpretation_separates_fact_from_uncertainty(self):
        pe = FakePeScanner().analyze_pe(_FakePath())
        pe = replace(
            pe,
            dll_characteristics=(
                IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
                | IMAGE_DLLCHARACTERISTICS_NX_COMPAT
                | IMAGE_DLLCHARACTERISTICS_GUARD_CF
            ),
            warning_flags=TW_PE_WARNING_ENTRY_POINT_OUTSIDE_SECTIONS,
            overlay_size=128,
            sections=(
                NativePeSection(
                    ".packed",
                    0x1000,
                    4096,
                    0x200,
                    4096,
                    0xE0000020,
                    7.9,
                    False,
                ),
            ),
        )
        _, findings, _ = explain_pe(pe)
        finding_ids = {item.id for item in findings}
        self.assertIn("pe-writable-executable-sections", finding_ids)
        self.assertIn("pe-high-entropy-sections", finding_ids)
        self.assertIn("pe-overlay", finding_ids)
        self.assertIn("pe-structural-warnings", finding_ids)
        self.assertTrue(all(item.uncertainty for item in findings))


class _FakePath:
    def stat(self):
        return type("Stat", (), {"st_size": 1024})()


if __name__ == "__main__":
    unittest.main()
