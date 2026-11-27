import sys
import importlib.util
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from test_pe import minimal_pe_bytes
from twilight.disassembly import DisassemblyError, disassemble_pe


class _Instruction:
    address = 0x140001000
    size = 1
    bytes = b"\x90"
    mnemonic = "nop"
    op_str = ""


class _Decoder:
    def __init__(self, architecture, mode):
        self.architecture = architecture
        self.mode = mode
        self.detail = True
        self.skipdata = False

    def disasm(self, payload, address):
        item = _Instruction()
        item.address = address
        yield item


def _fake_capstone():
    return types.SimpleNamespace(
        CS_ARCH_X86=1,
        CS_MODE_32=4,
        CS_MODE_64=8,
        Cs=_Decoder,
    )


class DisassemblyTests(unittest.TestCase):
    def test_pe_entry_point_is_mapped_to_virtual_and_raw_addresses(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(minimal_pe_bytes())
            with patch.dict(sys.modules, {"capstone": _fake_capstone()}):
                result = disassemble_pe(path)
        self.assertEqual(result.architecture, "x86-64")
        self.assertEqual(result.entry_point, 0x140001000)
        self.assertEqual(result.regions[0].raw_offset, 0x200)
        self.assertTrue(result.regions[0].entry_point_region)
        self.assertEqual(result.instructions[0].address, 0x140001000)
        self.assertEqual(result.instructions[0].offset, 0x200)
        self.assertIsNone(result.instructions[0].target_address)

    def test_non_pe_input_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.bin"
            path.write_bytes(b"not a pe")
            with self.assertRaisesRegex(DisassemblyError, "DOS/PE"):
                disassemble_pe(path)

    def test_analysis_limits_are_bounded(self):
        with self.assertRaises(ValueError):
            disassemble_pe("missing.exe", max_instructions=200_001)

    def test_bytes_before_a_late_entry_point_are_not_skipped(self):
        data = bytearray(minimal_pe_bytes())
        # Keep the entry point in the middle of the executable section.
        data[0xA8:0xAC] = (0x1010).to_bytes(4, "little")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(data)
            with patch.dict(sys.modules, {"capstone": _fake_capstone()}):
                result = disassemble_pe(path)
        addresses = [item.address for item in result.instructions]
        self.assertIn(0x140001000, addresses)
        self.assertIn(0x140001010, addresses)
        self.assertEqual(addresses, sorted(addresses))

    @unittest.skipUnless(importlib.util.find_spec("capstone"), "capstone is not installed")
    def test_real_capstone_resolves_rip_relative_branch_slot(self):
        data = bytearray(minimal_pe_bytes())
        data[0x200:0x206] = b"\xff\x15\x00\x00\x00\x00"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(data)
            result = disassemble_pe(path)
        self.assertEqual(result.instructions[0].mnemonic, "call")
        self.assertEqual(result.instructions[0].target_address, 0x140001006)
        self.assertEqual(result.instructions[0].target_kind, "rip-indirect-slot")


if __name__ == "__main__":
    unittest.main()
