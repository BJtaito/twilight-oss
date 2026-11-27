from contextlib import redirect_stdout
from hashlib import sha256
from importlib.util import find_spec
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from twilight.binary_layout import BinaryLayoutError, inspect_binary_layout, inspect_binary_layout_isolated
from twilight.cli import main


def _elf_object() -> bytes:
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 1, 62, 1, 0, 0, 64, 0, 64, 0, 0, 64, 2, 1)
    names = b"\0.shstrtab\0"
    strings = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, 192, len(names), 0, 0, 1, 0)
    return header + bytes(64) + strings + names


def _mach_object(cpu: int) -> bytes:
    header = struct.pack("<8I", 0xFEEDFACF, cpu, 0, 1, 1, 72, 0, 0)
    segment = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__LAYOUT", 0, 0, 0, 0, 1, 1, 0, 0)
    return header + segment


class BinaryLayoutTests(unittest.TestCase):
    @unittest.skipIf(find_spec("lief") is None, "LIEF is not installed")
    def test_cli_reads_elf_sections_from_a_data_fixture(self):
        raw = _elf_object()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.elf"
            path.write_bytes(raw)
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(["binary-layout", str(path), "--json"]), 0)
        result = json.loads(output.getvalue())
        self.assertEqual(result["format"], "ELF")
        self.assertEqual(result["file_sha256"], sha256(raw).hexdigest())
        self.assertEqual(result["slices"][0]["bits"], 64)
        self.assertIn(".shstrtab", [row["name"] for row in result["slices"][0]["sections"]])

    @unittest.skipIf(find_spec("lief") is None, "LIEF is not installed")
    def test_macho_layout_preserves_each_architecture_and_its_segments(self):
        x64 = _mach_object(0x1000007)
        arm64 = _mach_object(0x100000C)
        header = struct.pack(">12I", 0xCAFEBABE, 2, 0x1000007, 0, 256, len(x64), 8, 0x100000C, 0, 512, len(arm64), 8)
        raw = header.ljust(256, b"\0") + x64.ljust(256, b"\0") + arm64
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "universal.macho"
            path.write_bytes(raw)
            result = inspect_binary_layout(path)
        self.assertEqual(result.format, "Mach-O")
        self.assertEqual({item.architecture for item in result.slices}, {"X86_64", "ARM64"})
        self.assertEqual([item.segments[0].name for item in result.slices], ["__LAYOUT", "__LAYOUT"])

    def test_missing_lief_only_disables_layout(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.elf"
            path.write_bytes(_elf_object())
            with patch.dict(sys.modules, {"lief": None}), self.assertRaisesRegex(BinaryLayoutError, "LIEF is not available"):
                inspect_binary_layout(path)

    def test_non_binary_is_rejected_before_loading_lief(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ordinary.txt"
            path.write_text("ordinary text", encoding="utf-8")
            with patch.dict(sys.modules, {"lief": None}), self.assertRaisesRegex(BinaryLayoutError, "Select an ELF or Mach-O"):
                inspect_binary_layout(path)


def _child(code: str) -> tuple[str, ...]:
    """A stand-in for TwilightCLI: runs ``code`` and ignores the CLI arguments."""
    return (sys.executable, "-c", code)


class IsolatedBinaryLayoutTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "sample.elf"
        self.raw = _elf_object()
        self.path.write_bytes(self.raw)

    def test_a_crashing_parser_is_reported_instead_of_ending_the_caller(self):
        with self.assertRaisesRegex(BinaryLayoutError, "ended abnormally"):
            inspect_binary_layout_isolated(self.path, command=_child("import os; os.abort()"))

    def test_a_hanging_parser_is_stopped_at_the_time_limit(self):
        with self.assertRaisesRegex(BinaryLayoutError, "1 second limit"):
            inspect_binary_layout_isolated(
                self.path, timeout_seconds=1, command=_child("import time; time.sleep(30)"),
            )

    def test_child_error_message_is_passed_through(self):
        code = "import sys; print('TWILIGHT error: LIEF rejected the ELF structure.', file=sys.stderr); sys.exit(2)"
        with self.assertRaisesRegex(BinaryLayoutError, "^LIEF rejected the ELF structure.$"):
            inspect_binary_layout_isolated(self.path, command=_child(code))

    def test_result_names_the_callers_file_and_rejects_malformed_output(self):
        document = {
            "schema_version": 1, "file_name": "input.bin", "file_sha256": "0" * 64, "format": "ELF",
            "slices": [{
                "architecture": "X86_64", "bits": 64, "file_kind": "REL", "section_count": 1,
                "segment_count": 0, "segments": [],
                "sections": [{"name": ".text", "kind": "PROGBITS", "offset": 64, "address": 0, "declared_size": 4}],
            }],
        }
        layout = inspect_binary_layout_isolated(
            self.path, command=_child(f"print({json.dumps(json.dumps(document))})"),
        )
        self.assertEqual((layout.file_name, layout.file_sha256), ("sample.elf", sha256(self.raw).hexdigest()))
        self.assertEqual(layout.slices[0].sections[0].name, ".text")
        document["slices"][0]["bits"] = -1
        with self.assertRaisesRegex(BinaryLayoutError, "invalid result"):
            inspect_binary_layout_isolated(
                self.path, command=_child(f"print({json.dumps(json.dumps(document))})"),
            )

    def test_non_binary_is_rejected_without_starting_a_process(self):
        self.path.write_text("ordinary text", encoding="utf-8")
        with self.assertRaisesRegex(BinaryLayoutError, "Select an ELF or Mach-O"):
            inspect_binary_layout_isolated(self.path, command=("/nonexistent/twilight-cli",))

    @unittest.skipIf(find_spec("lief") is None, "LIEF is not installed")
    def test_real_cli_child_parses_the_elf_fixture(self):
        layout = inspect_binary_layout_isolated(self.path, command=(sys.executable, "-m", "twilight"))
        self.assertEqual(layout.format, "ELF")
        self.assertIn(".shstrtab", [row.name for row in layout.slices[0].sections])
