import struct
import tempfile
import unittest
from pathlib import Path

from test_pe import minimal_pe_bytes
from twilight.pe_runtime import PeRuntimeError, parse_runtime_functions


def pe_with_pdata() -> bytes:
    data = bytearray(minimal_pe_bytes())
    struct.pack_into("<II", data, 0x120, 0x1080, 24)
    struct.pack_into("<III", data, 0x280, 0x1000, 0x1010, 0x10A0)
    struct.pack_into("<III", data, 0x28C, 0x1020, 0x1040, 0x10B0)
    return bytes(data)


class PeRuntimeTests(unittest.TestCase):
    def test_parses_x64_runtime_function_ranges(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(pe_with_pdata())
            result = parse_runtime_functions(path)
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0].start, 0x140001000)
        self.assertEqual(result[0].end, 0x140001010)
        self.assertEqual(result[0].name, "sub_140001000")
        self.assertEqual(result[1].unwind_info, 0x1400010B0)

    def test_rejects_unaligned_and_overlapping_tables(self):
        unaligned = bytearray(pe_with_pdata())
        struct.pack_into("<I", unaligned, 0x124, 13)
        overlap = bytearray(pe_with_pdata())
        struct.pack_into("<III", overlap, 0x28C, 0x1008, 0x1040, 0x10B0)
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "unaligned.exe"
            first.write_bytes(unaligned)
            second = Path(directory) / "overlap.exe"
            second.write_bytes(overlap)
            with self.assertRaisesRegex(PeRuntimeError, "aligned"):
                parse_runtime_functions(first)
            with self.assertRaisesRegex(PeRuntimeError, "overlaps"):
                parse_runtime_functions(second)

    def test_respects_declared_data_directory_count(self):
        payload = bytearray(pe_with_pdata())
        struct.pack_into("<I", payload, 0x104, 3)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "few-directories.exe"
            path.write_bytes(payload)
            result = parse_runtime_functions(path)
        self.assertEqual(result, ())

    def test_rejects_table_that_crosses_section_raw_data(self):
        payload = bytearray(pe_with_pdata())
        payload.extend(b"\0" * 32)
        struct.pack_into("<II", payload, 0x120, 0x11F0, 24)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "crosses-raw.exe"
            path.write_bytes(payload)
            with self.assertRaisesRegex(PeRuntimeError, "raw-data boundary"):
                parse_runtime_functions(path)

    def test_rejects_runtime_metadata_outside_image(self):
        range_outside = bytearray(pe_with_pdata())
        struct.pack_into("<III", range_outside, 0x280, 0x1FF0, 0x2010, 0x10A0)
        unwind_outside = bytearray(pe_with_pdata())
        struct.pack_into("<III", unwind_outside, 0x280, 0x1000, 0x1010, 0x2000)
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "range-outside.exe"
            first.write_bytes(range_outside)
            second = Path(directory) / "unwind-outside.exe"
            second.write_bytes(unwind_outside)
            with self.assertRaisesRegex(PeRuntimeError, "range exceeds"):
                parse_runtime_functions(first)
            with self.assertRaisesRegex(PeRuntimeError, "unwind RVA"):
                parse_runtime_functions(second)

    def test_rejects_amd64_with_pe32_optional_header(self):
        payload = bytearray(pe_with_pdata())
        struct.pack_into("<H", payload, 0x98, 0x10B)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "mixed-headers.exe"
            path.write_bytes(payload)
            with self.assertRaisesRegex(PeRuntimeError, r"PE32\+"):
                parse_runtime_functions(path)

    def test_limit_is_validated(self):
        with self.assertRaises(ValueError):
            parse_runtime_functions("missing", max_functions=0)


if __name__ == "__main__":
    unittest.main()
