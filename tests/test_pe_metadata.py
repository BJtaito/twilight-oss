import hashlib
import io
import json
import socket
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from twilight.cli import main
from twilight.network_report import (
    build_investigation_document,
    render_investigation_report,
)
from twilight.pe_metadata import PeMetadataError, analyze_pe_metadata
from twilight.serialization import restore_analysis_output
from twilight.triage import analyze_file


PDB_SECRET = "pe-pdb-secret-6001"
RESOURCE_SECRET = "pe-resource-secret-6002"
CERTIFICATE_SECRET = "pe-certificate-secret-6003"
SECRETS = (PDB_SECRET, RESOURCE_SECRET, CERTIFICATE_SECRET)


def metadata_pe() -> bytes:
    pe_offset = 0x100
    optional_offset = pe_offset + 24
    optional_size = 0xF0
    section_table = optional_offset + optional_size
    key = 0xA5A5A5A5
    codeview = (
        b"RSDS"
        + bytes.fromhex("00112233445566778899aabbccddeeff")
        + struct.pack("<I", 7)
        + f"C:\\Users\\{PDB_SECRET}\\build\\sample.pdb".encode("utf-8")
        + b"\0"
    )
    resource_payload = b"MZ" + RESOURCE_SECRET.encode("ascii")
    certificate_payload = CERTIFICATE_SECRET.encode("ascii")
    certificate_length = 8 + len(certificate_payload)
    certificate_size = (certificate_length + 7) & ~7
    payload = bytearray(0xC00 + certificate_size)

    payload[:2] = b"MZ"
    struct.pack_into("<I", payload, 0x3C, pe_offset)
    decoded_rich = (
        0x536E6144,
        0,
        0,
        0,
        (0x0010 << 16) | 0x1234,
        3,
    )
    for index, value in enumerate(decoded_rich):
        struct.pack_into("<I", payload, 0x80 + index * 4, value ^ key)
    payload[0x98:0x9C] = b"Rich"
    struct.pack_into("<I", payload, 0x9C, key)

    payload[pe_offset : pe_offset + 4] = b"PE\0\0"
    struct.pack_into(
        "<HHIIIHH",
        payload,
        pe_offset + 4,
        0x8664,
        2,
        1_700_000_000,
        0,
        0,
        optional_size,
        0x2022,
    )
    struct.pack_into("<H", payload, optional_offset, 0x20B)
    struct.pack_into("<I", payload, optional_offset + 16, 0x1000)
    struct.pack_into("<Q", payload, optional_offset + 24, 0x140000000)
    struct.pack_into("<I", payload, optional_offset + 32, 0x1000)
    struct.pack_into("<I", payload, optional_offset + 36, 0x200)
    struct.pack_into("<I", payload, optional_offset + 56, 0x3000)
    struct.pack_into("<I", payload, optional_offset + 60, 0x400)
    struct.pack_into("<H", payload, optional_offset + 68, 3)
    struct.pack_into("<H", payload, optional_offset + 70, 0x8160)
    struct.pack_into("<I", payload, optional_offset + 108, 16)
    directory = optional_offset + 112
    struct.pack_into("<II", payload, directory + 2 * 8, 0x2000, 0x200)
    struct.pack_into(
        "<II",
        payload,
        directory + 4 * 8,
        0xC00,
        certificate_size,
    )
    struct.pack_into("<II", payload, directory + 6 * 8, 0x1000, 28)

    payload[section_table : section_table + 8] = b".rdata\0\0"
    struct.pack_into(
        "<IIIIIIHHI",
        payload,
        section_table + 8,
        0x200,
        0x1000,
        0x400,
        0x400,
        0,
        0,
        0,
        0,
        0x40000040,
    )
    second = section_table + 40
    payload[second : second + 8] = b".rsrc\0\0\0"
    struct.pack_into(
        "<IIIIIIHHI",
        payload,
        second + 8,
        0x400,
        0x2000,
        0x400,
        0x800,
        0,
        0,
        0,
        0,
        0x40000040,
    )

    struct.pack_into(
        "<IIHHIIII",
        payload,
        0x400,
        0,
        1_700_000_001,
        0,
        0,
        2,
        len(codeview),
        0x1040,
        0x440,
    )
    payload[0x440 : 0x440 + len(codeview)] = codeview

    struct.pack_into("<IIHHHH", payload, 0x800, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", payload, 0x810, 10, 0x80000020)
    struct.pack_into("<IIHHHH", payload, 0x820, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", payload, 0x830, 1, 0x80000040)
    struct.pack_into("<IIHHHH", payload, 0x840, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", payload, 0x850, 1033, 0x60)
    struct.pack_into(
        "<IIII",
        payload,
        0x860,
        0x2100,
        len(resource_payload),
        1200,
        0,
    )
    payload[0x900 : 0x900 + len(resource_payload)] = resource_payload

    struct.pack_into(
        "<IHH",
        payload,
        0xC00,
        certificate_length,
        0x0200,
        0x0002,
    )
    payload[
        0xC08 : 0xC08 + len(certificate_payload)
    ] = certificate_payload
    return bytes(payload)


def minimal_pe() -> bytes:
    payload = bytearray(0x400)
    pe_offset = 0x80
    optional_offset = pe_offset + 24
    optional_size = 0xF0
    section_table = optional_offset + optional_size
    payload[:2] = b"MZ"
    struct.pack_into("<I", payload, 0x3C, pe_offset)
    payload[pe_offset : pe_offset + 4] = b"PE\0\0"
    struct.pack_into(
        "<HHIIIHH",
        payload,
        pe_offset + 4,
        0x8664,
        1,
        0,
        0,
        0,
        optional_size,
        0x2022,
    )
    struct.pack_into("<H", payload, optional_offset, 0x20B)
    struct.pack_into("<I", payload, optional_offset + 108, 16)
    payload[section_table : section_table + 8] = b".text\0\0\0"
    struct.pack_into(
        "<IIIIIIHHI",
        payload,
        section_table + 8,
        0x10,
        0x1000,
        0x200,
        0x200,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    return bytes(payload)


class PeMetadataTests(unittest.TestCase):
    def _write(self, directory: str, data: bytes | None = None) -> Path:
        path = Path(directory) / "metadata.exe"
        path.write_bytes(metadata_pe() if data is None else data)
        return path

    def test_metadata_is_bounded_offline_and_payload_redacted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory)
            original = path.read_bytes()
            with patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("network access is forbidden"),
            ):
                result = analyze_pe_metadata(path)
            self.assertEqual(path.read_bytes(), original)

        self.assertEqual(result.pe_kind, "pe32+")
        self.assertEqual(result.machine, "0x8664")
        self.assertTrue(result.rich_header["present"])
        self.assertTrue(result.rich_header["decoded"])
        self.assertEqual(len(result.rich_header["entries"]), 1)
        self.assertEqual(result.rich_header["entries"][0]["product_id"], 0x10)
        self.assertEqual(result.rich_header["entries"][0]["build_number"], 0x1234)
        self.assertEqual(result.rich_header["entries"][0]["use_count"], 3)

        self.assertEqual(len(result.debug_entries), 1)
        debug = result.debug_entries[0]
        self.assertEqual(debug.codeview_signature, "RSDS")
        self.assertEqual(debug.pdb_file_name, "sample.pdb")
        self.assertTrue(debug.pdb_path_redacted)
        self.assertEqual(debug.pdb_age, 7)
        self.assertEqual(
            debug.pdb_guid,
            "33221100-5544-7766-8899-aabbccddeeff",
        )

        self.assertEqual(len(result.resources), 1)
        resource = result.resources[0]
        self.assertEqual(resource.path, "RCDATA/1/1033")
        self.assertEqual(resource.type_id, 10)
        self.assertEqual(resource.language_id, 1033)
        self.assertEqual(resource.content_kind, "pe")
        self.assertTrue(resource.hashed)
        self.assertEqual(
            resource.sha256,
            hashlib.sha256(
                b"MZ" + RESOURCE_SECRET.encode("ascii")
            ).hexdigest(),
        )

        self.assertEqual(len(result.certificates), 1)
        certificate = result.certificates[0]
        self.assertEqual(certificate.revision, "2.0")
        self.assertEqual(certificate.certificate_type, "pkcs_signed_data")
        self.assertEqual(result.authenticode["status"], "present-unverified")
        self.assertFalse(result.authenticode["trust_verified"])
        self.assertEqual(
            len(result.authenticode["unsigned_content_sha256"]),
            64,
        )
        self.assertEqual(
            {item.kind for item in result.payload_ranges},
            {"resource", "debug", "certificate"},
        )
        self.assertNotIn("payload_ranges", result.to_dict())

        candidate_ids = {item.id for item in result.review_candidates}
        self.assertTrue(
            {
                "pe.embedded_executable_resource",
                "pe.pdb_path_redacted",
                "pe.authenticode_unverified",
            }.issubset(candidate_ids)
        )
        serialized = json.dumps(result.to_dict(), ensure_ascii=False)
        for secret in SECRETS:
            self.assertNotIn(secret, serialized)
        comparison_variant = bytearray(metadata_pe())
        optional_offset = 0x100 + 24
        struct.pack_into(
            "<I",
            comparison_variant,
            optional_offset + 64,
            0x11223344,
        )
        comparison_variant[
            0xC08 : 0xC08 + len(CERTIFICATE_SECRET)
        ] = b"X" * len(CERTIFICATE_SECRET)
        with tempfile.TemporaryDirectory() as directory:
            variant_path = self._write(directory, bytes(comparison_variant))
            variant = analyze_pe_metadata(variant_path)
        self.assertNotEqual(result.source_sha256, variant.source_sha256)
        self.assertEqual(
            result.authenticode["unsigned_content_sha256"],
            variant.authenticode["unsigned_content_sha256"],
        )

    def test_minimal_pe_reports_absent_metadata_without_claiming_trust(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory, minimal_pe())
            result = analyze_pe_metadata(path)
        self.assertFalse(result.rich_header["present"])
        self.assertEqual(result.resources, ())
        self.assertEqual(result.debug_entries, ())
        self.assertEqual(result.certificates, ())
        self.assertEqual(result.authenticode["status"], "unsigned")
        self.assertFalse(result.authenticode["trust_verified"])
        self.assertEqual(len(result.authenticode["unsigned_content_sha256"]), 64)

    def test_quick_triage_and_restore_preserve_pe_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory)
            result = analyze_file(path)
        self.assertTrue(result.classification.kind.startswith("pe"))
        self.assertEqual(result.pe_metadata["counts"]["resources"], 1)
        self.assertEqual(result.pe_metadata["counts"]["debug_entries"], 1)
        self.assertEqual(result.pe_metadata["counts"]["certificates"], 1)
        self.assertTrue(
            any(
                item.id == "pe.embedded_executable_resource"
                for item in result.findings
            )
        )
        serialized = json.dumps(result.to_dict(), ensure_ascii=False)
        for secret in SECRETS:
            self.assertNotIn(secret, serialized)
        restored = restore_analysis_output(result.to_dict())
        self.assertEqual(restored.pe_metadata["counts"]["resources"], 1)

    def test_cli_and_reports_expose_structure_without_payload_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory)
            result = analyze_file(path)
            report = render_investigation_report(result)
            portable = build_investigation_document(result)
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main(
                    [
                        "analyze",
                        str(path),
                        "--workspace",
                        str(Path(directory) / "workspace"),
                    ]
                )
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertIn("PE 출처·리소스 구조 분석", stdout.getvalue())
        self.assertIn("게시자·Trust Chain·Revocation 미검증", stdout.getvalue())
        self.assertIn("PE 출처·리소스 구조 분석", report)
        self.assertIn("Resource Tree", report)
        self.assertEqual(portable["scope"]["pe_resource_count"], 1)
        self.assertEqual(portable["scope"]["pe_debug_entry_count"], 1)
        self.assertEqual(portable["scope"]["pe_rich_entry_count"], 1)
        self.assertEqual(portable["scope"]["pe_certificate_count"], 1)
        for secret in SECRETS:
            self.assertNotIn(secret, stdout.getvalue())
            self.assertNotIn(secret, report)
            self.assertNotIn(
                secret,
                json.dumps(portable, ensure_ascii=False),
            )

    def test_malformed_certificate_and_resource_cycle_become_warnings(self):
        payload = bytearray(metadata_pe())
        optional_offset = 0x100 + 24
        directory = optional_offset + 112
        struct.pack_into(
            "<II",
            payload,
            directory + 4 * 8,
            len(payload) + 8,
            64,
        )
        struct.pack_into("<II", payload, 0x810, 10, 0x80000000)
        with tempfile.TemporaryDirectory() as directory_name:
            path = self._write(directory_name, bytes(payload))
            result = analyze_pe_metadata(path)
        self.assertEqual(result.authenticode["status"], "malformed")
        self.assertTrue(
            any("Certificate Table" in item for item in result.warnings)
        )
        self.assertTrue(
            any("순환 참조" in item for item in result.warnings)
        )
        self.assertTrue(
            any(
                item.id == "pe.metadata_structure_warning"
                for item in result.review_candidates
            )
        )

    def test_string_extraction_stays_closed_when_metadata_ranges_fail(self):
        payload = bytearray(metadata_pe())
        second_section = 0x100 + 24 + 0xF0 + 40
        struct.pack_into("<I", payload, second_section + 16, len(payload))
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory, bytes(payload))
            result = analyze_file(path)
        self.assertIsNone(result.pe_metadata)
        self.assertEqual(result.strings, [])
        self.assertTrue(
            any(
                "일반 문자열 추출을 건너뛰었습니다" in item
                for item in result.limitations
            )
        )
        serialized = json.dumps(result.to_dict(), ensure_ascii=False)
        for secret in SECRETS:
            self.assertNotIn(secret, serialized)

    def test_limits_and_invalid_pe_are_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory)
            with patch(
                "twilight.pe_metadata.MAX_PE_METADATA_BYTES",
                8,
            ):
                with self.assertRaises(PeMetadataError):
                    analyze_pe_metadata(path)
            invalid = self._write(directory, b"not a pe")
            with self.assertRaises(PeMetadataError):
                analyze_pe_metadata(invalid)
        with self.assertRaises(ValueError):
            analyze_pe_metadata(path, max_resources=0)
        with self.assertRaises(ValueError):
            analyze_pe_metadata(path, max_debug_entries=0)
        with self.assertRaises(ValueError):
            analyze_pe_metadata(path, max_certificates=0)


if __name__ == "__main__":
    unittest.main()
