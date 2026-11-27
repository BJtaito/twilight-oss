import struct
import tempfile
import unittest
from pathlib import Path

from twilight.pe_load_config import parse_pe_load_config

_SECTION_VA = 0x2000
_RAW_OFFSET = 0x400

# IMAGE_LOAD_CONFIG_DIRECTORY member offsets per bitness (name -> (offset, width)).
_FIELD_OFFSETS = {
    32: {
        "security_cookie": (60, 4),
        "se_handler_table": (64, 4),
        "se_handler_count": (68, 4),
        "guard_cf_function_table": (80, 4),
        "guard_cf_function_count": (84, 4),
        "guard_flags": (88, 4),
    },
    64: {
        "security_cookie": (88, 8),
        "se_handler_table": (96, 8),
        "se_handler_count": (104, 8),
        "guard_cf_function_table": (128, 8),
        "guard_cf_function_count": (136, 8),
        "guard_flags": (144, 4),
    },
}


def _build_pe_with_load_config(values, *, bits=64, declared_size=0x140, directory=True):
    """Build a PE whose Load Config directory carries the named field values."""

    is64 = bits == 64
    magic = 0x20B if is64 else 0x10B
    offsets = _FIELD_OFFSETS[bits]

    config = bytearray(0x200)
    struct.pack_into("<I", config, 0, declared_size)  # the structure's Size field
    for name, value in values.items():
        offset, width = offsets[name]
        if width == 8:
            struct.pack_into("<Q", config, offset, value)
        else:
            struct.pack_into("<I", config, offset, value)
    content = bytes(config)

    optional_size = 0xF0
    data = bytearray(_RAW_OFFSET + len(content))
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into(
        "<HHIIIHH", data, 0x84, 0x8664 if is64 else 0x14C, 1, 0, 0, 0, optional_size, 0x22
    )
    optional = 0x98
    struct.pack_into("<H", data, optional, magic)
    if is64:
        struct.pack_into("<I", data, optional + 108, 16)
        data_directory = optional + 112
    else:
        struct.pack_into("<I", data, optional + 92, 16)
        data_directory = optional + 96
    if directory:
        struct.pack_into("<II", data, data_directory + 10 * 8, _SECTION_VA, len(content))
    section = optional + optional_size
    data[section:section + 8] = b".data\x00\x00\x00"
    struct.pack_into("<IIII", data, section + 8, len(content), _SECTION_VA, len(content), _RAW_OFFSET)
    struct.pack_into("<I", data, section + 36, 0x40000040)
    data[_RAW_OFFSET:_RAW_OFFSET + len(content)] = content
    return bytes(data)


def _parse(values, **kwargs):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "sample.exe"
        path.write_bytes(_build_pe_with_load_config(values, **kwargs))
        return parse_pe_load_config(path)


class PeLoadConfigTests(unittest.TestCase):
    def test_reads_mitigations_for_both_bitnesses(self):
        for bits in (32, 64):
            with self.subTest(bits=bits):
                config = _parse(
                    {
                        "security_cookie": 0x4560DC,
                        "se_handler_table": 0x453B28,
                        "se_handler_count": 7,
                        "guard_cf_function_table": 0x5000,
                        "guard_cf_function_count": 42,
                        # CF_INSTRUMENTED | CF_FUNCTION_TABLE_PRESENT | stride 1.
                        "guard_flags": 0x100 | 0x400 | 0x10000000,
                    },
                    bits=bits,
                )
                self.assertTrue(config.present)
                self.assertTrue(config.stack_cookie)
                self.assertTrue(config.safe_seh)
                self.assertEqual(config.se_handler_count, 7)
                self.assertTrue(config.control_flow_guard)
                self.assertEqual(config.guard_cf_function_count, 42)
                self.assertIn("CF_INSTRUMENTED", config.guard_flags.names)
                self.assertIn("CF_FUNCTION_TABLE_PRESENT", config.guard_flags.names)
                self.assertEqual(config.guard_flags.cf_function_table_stride, 1)

    def test_absent_mitigations_report_as_disabled(self):
        config = _parse({"security_cookie": 0}, bits=64)
        self.assertTrue(config.present)
        self.assertFalse(config.stack_cookie)
        self.assertFalse(config.safe_seh)
        self.assertFalse(config.control_flow_guard)

    def test_short_structure_truncates_fields_without_reading_out_of_bounds(self):
        # A Size that covers only the cookie leaves later fields unread.
        config = _parse(
            {"security_cookie": 0x1234, "se_handler_count": 9}, bits=64, declared_size=0x60
        )
        self.assertEqual(config.security_cookie, 0x1234)
        self.assertIsNone(config.se_handler_table)
        self.assertIsNone(config.guard_flags)
        self.assertIn("se_handler_table", config.truncated_fields)

    def test_no_directory_is_reported_as_absent(self):
        config = _parse({"security_cookie": 0x1}, bits=64, directory=False)
        self.assertIsNotNone(config)
        self.assertFalse(config.present)

    def test_non_pe_returns_none(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "not.bin"
            path.write_bytes(b"not a pe at all")
            self.assertIsNone(parse_pe_load_config(path))


if __name__ == "__main__":
    unittest.main()
