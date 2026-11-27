import struct
import tempfile
import unittest
from pathlib import Path

from twilight.anti_debug import analyze_anti_debug
from twilight.pe_imports import parse_pe_imports, parse_tls_callbacks


def pe_with_debug_import() -> bytes:
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", data, 0x98, 0x20B)
    struct.pack_into("<I", data, 0xA8, 0x1000)
    struct.pack_into("<Q", data, 0xB0, 0x140000000)
    struct.pack_into("<II", data, 0x110, 0x1000, 0x100)
    data[0x188:0x18E] = b".idata"
    struct.pack_into("<IIII", data, 0x190, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, 0x1AC, 0x40000040)
    struct.pack_into("<IIIII", data, 0x200, 0x1040, 0, 0, 0x1030, 0x1050)
    data[0x230:0x23D] = b"KERNEL32.dll\0"
    struct.pack_into("<QQ", data, 0x240, 0x1060, 0)
    struct.pack_into("<QQ", data, 0x250, 0x1060, 0)
    struct.pack_into("<H", data, 0x260, 0)
    data[0x262:0x274] = b"IsDebuggerPresent\0"
    return bytes(data)


def pe_with_tls_callback() -> bytes:
    data = bytearray(pe_with_debug_import())
    struct.pack_into("<II", data, 0x150, 0x1080, 40)
    struct.pack_into("<Q", data, 0x298, 0x1400010C0)
    struct.pack_into("<QQ", data, 0x2C0, 0x140001100, 0)
    return bytes(data)


class AntiDebugTests(unittest.TestCase):
    def test_import_table_and_instruction_signals_are_separated(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(pe_with_debug_import() + b"x64dbg")
            imports = parse_pe_imports(path)
            result = analyze_anti_debug(
                path,
                imports,
                {
                    "instructions": [
                        {"address": 0x140001000, "mnemonic": "rdtsc", "operands": ""},
                        {"address": 0x140001002, "mnemonic": "int3", "operands": ""},
                    ]
                },
            )
        self.assertEqual(imports[0].dll, "KERNEL32.dll")
        self.assertEqual(imports[0].name, "IsDebuggerPresent")
        by_id = {item.id: item for item in result.indicators}
        self.assertIn("import-debugger-presence", by_id)
        self.assertIn("instruction-timing", by_id)
        self.assertIn("instruction-exception", by_id)
        self.assertIn("string-debugger-tools", by_id)
        self.assertIn(result.assessment, {"moderate-candidate", "strong-candidate"})

    def test_no_signal_does_not_claim_absence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(b"clean text")
            result = analyze_anti_debug(path, (), None)
        self.assertEqual(result.assessment, "no-static-indicator")
        self.assertTrue(any("보장하지" in value for value in result.limitations))

    def test_iat_xref_direct_syscall_and_tls_are_strong_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(pe_with_tls_callback())
            imports = parse_pe_imports(path)
            callbacks = parse_tls_callbacks(path)
            result = analyze_anti_debug(
                path,
                imports,
                {
                    "image_base": 0x140000000,
                    "instructions": [
                        {
                            "address": 0x140001100,
                            "mnemonic": "syscall",
                            "operands": "",
                            "target_address": None,
                        },
                        {
                            "address": 0x140001110,
                            "mnemonic": "call",
                            "operands": "qword ptr [rip + 0x10]",
                            "target_address": 0x140001050,
                        },
                    ],
                },
                callbacks,
            )
        ids = {item.id for item in result.indicators}
        self.assertEqual(callbacks, (0x140001100,))
        self.assertIn("xref-anti-debug-api", ids)
        self.assertIn("direct-syscall", ids)
        self.assertIn("tls-early-check", ids)
        self.assertEqual(result.assessment, "strong-candidate")


if __name__ == "__main__":
    unittest.main()
