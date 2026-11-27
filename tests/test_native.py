import hashlib
import struct
import tempfile
import unittest
from pathlib import Path

from twilight.native import PythonScanner, get_scanner
from twilight.pe import TW_PE_WARNING_ENTROPY_SAMPLED
from test_pe import minimal_pe_bytes


def _overlapping_section_pe(section_count: int, file_size: int) -> bytes:
    """A 64-bit PE whose sections all cover (almost) the whole file.

    With many overlapping sections the summed entropy read far exceeds the
    file size, which is exactly the amplification the read budget bounds.
    """
    assert file_size >= 0x10000
    section_table = 0x188
    data_start = section_table + section_count * 40
    raw_size = file_size - data_start
    data = bytearray(file_size)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    # machine, num_sections, timestamp, ptr_symtab, num_syms, opt_size, chars
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, section_count, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", data, 0x98, 0x20B)          # PE32+ magic
    struct.pack_into("<I", data, 0xA8, 0)              # entry point rva (0 = no check)
    struct.pack_into("<Q", data, 0xB0, 0x140000000)    # image base
    struct.pack_into("<II", data, 0xB8, 0x1000, 0x200)  # section / file alignment
    struct.pack_into("<I", data, 0x104, 16)            # data directory count
    for index in range(section_count):
        header = section_table + index * 40
        data[header:header + 8] = f"s{index:x}".encode()[:8].ljust(8, b"\x00")
        struct.pack_into("<I", data, header + 8, 0x10)              # virtual size
        struct.pack_into("<I", data, header + 12, 0x1000 * (index + 1))  # virtual addr
        struct.pack_into("<I", data, header + 16, raw_size)         # raw size
        struct.pack_into("<I", data, header + 20, data_start)       # raw offset
        struct.pack_into("<I", data, header + 36, 0x40000040)
    # Non-uniform data so entropy is a real (non-zero) value.
    data[data_start:] = (bytes(range(256)) * ((raw_size // 256) + 1))[:raw_size]
    return bytes(data)


class NativeScannerTests(unittest.TestCase):
    def test_python_fallback_scans_in_one_pass(self):
        payload = b"hello twilight\x00second-string\x00"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.bin"
            path.write_bytes(payload)
            result = PythonScanner().scan_file(path)
        self.assertEqual(result.file_size, len(payload))
        self.assertEqual(result.sha256, hashlib.sha256(payload).hexdigest())
        self.assertEqual(result.ascii_string_count, 2)
        self.assertGreater(result.entropy, 0)

    def test_native_and_python_results_match_when_library_is_built(self):
        scanner = get_scanner()
        if scanner.backend_name != "c-native":
            self.skipTest("native library has not been built")
        payload = bytes(range(256)) * 4 + b"twilight-native-test\x00"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "native.bin"
            path.write_bytes(payload)
            native = scanner.scan_file(path)
            fallback = PythonScanner().scan_file(path)
        self.assertEqual(native.file_size, fallback.file_size)
        self.assertEqual(native.sha256, fallback.sha256)
        self.assertEqual(native.ascii_string_count, fallback.ascii_string_count)
        self.assertAlmostEqual(native.entropy, fallback.entropy, places=10)

    def test_native_pe_parser_when_library_is_built(self):
        scanner = get_scanner()
        if scanner.backend_name != "c-native":
            self.skipTest("native library has not been built")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(minimal_pe_bytes())
            result = scanner.analyze_pe(path)
        self.assertEqual(result.machine, 0x8664)
        self.assertEqual(result.optional_magic, 0x20B)
        self.assertEqual(result.entry_point_rva, 0x1000)
        self.assertEqual(result.image_base, 0x140000000)
        self.assertEqual(len(result.sections), 1)
        self.assertEqual(result.sections[0].name, ".text")
        self.assertAlmostEqual(result.sections[0].entropy, 8.0, places=6)
        # A well-formed single-section PE stays under the entropy read budget.
        self.assertFalse(result.warning_flags & TW_PE_WARNING_ENTROPY_SAMPLED)

    def test_overlapping_sections_do_not_amplify_entropy_reads(self):
        scanner = get_scanner()
        if scanner.backend_name != "c-native":
            self.skipTest("native library has not been built")
        # 512 sections each covering ~0.56 MiB of a 576 KiB file demand ~284 MiB
        # of entropy reads, above the 256 MiB budget, so the parser must sample
        # and flag rather than re-read the file hundreds of times.
        payload = _overlapping_section_pe(section_count=512, file_size=0x90000)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "overlap.exe"
            path.write_bytes(payload)
            result = scanner.analyze_pe(path)
        self.assertEqual(len(result.sections), 512)
        self.assertTrue(result.warning_flags & TW_PE_WARNING_ENTROPY_SAMPLED)
        # Sections covered before the budget ran out still have real entropy.
        self.assertGreater(result.sections[0].entropy, 0.0)


if __name__ == "__main__":
    unittest.main()
