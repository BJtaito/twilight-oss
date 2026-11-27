import struct
import tempfile
import unittest
from pathlib import Path

from twilight.hex_data import HexDataError, PeAddressMapper, build_hex_view


class HexDataTests(unittest.TestCase):
    def test_pe64_va_maps_to_file_offset_and_section(self):
        payload = _pe64()
        mapper = PeAddressMapper.from_bytes(payload, file_size=len(payload))
        mapped = mapper.resolve(0x140001010)
        self.assertEqual(mapped.file_offset, 0x210)
        self.assertEqual(mapped.rva, 0x1010)
        self.assertEqual(mapped.section, ".text")

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(payload)
            view = build_hex_view(path, address=0x140001010, length=64)
        self.assertTrue(any(row.file_offset == 0x210 for row in view.rows))
        self.assertEqual(view.image_base, 0x140000000)

    def test_raw_file_uses_file_offsets_without_claiming_va(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "raw.bin"
            path.write_bytes(bytes(range(64)))
            view = build_hex_view(path, address=16, length=32)
        row = next(row for row in view.rows if row.file_offset == 16)
        self.assertIsNone(row.va)
        self.assertEqual(row.section, "overlay/raw")

    def test_minimum_view_size_includes_the_requested_file_row(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "raw.bin"
            path.write_bytes(bytes(range(64)))
            view = build_hex_view(path, address=16, length=16, address_kind="file")
        self.assertEqual(view.mapping.file_offset, 16)
        self.assertEqual(view.rows[0].file_offset, 16)

    def test_unmapped_virtual_address_is_rejected(self):
        mapper = PeAddressMapper.from_bytes(_pe64())
        with self.assertRaises(HexDataError):
            mapper.resolve(0x140900000)

    def test_direct_symbolic_link_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.bin"
            target.write_bytes(b"data")
            link = root / "link.bin"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symbolic links are unavailable")
            with self.assertRaises(HexDataError):
                build_hex_view(link)

    def test_empty_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.bin"
            path.write_bytes(b"")
            with self.assertRaises(HexDataError):
                build_hex_view(path)

    def test_malformed_header_size_cannot_cover_raw_sections(self):
        payload = bytearray(_pe64())
        struct.pack_into("<I", payload, 0x98 + 60, 0xFFFFFFFF)

        mapper = PeAddressMapper.from_bytes(bytes(payload))

        self.assertEqual(mapper.header_size, 0x200)
        self.assertEqual(mapper.from_offset(0x210).section, ".text")


def _pe64() -> bytes:
    payload = bytearray(0x600)
    payload[:2] = b"MZ"
    struct.pack_into("<I", payload, 0x3C, 0x80)
    payload[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", payload, 0x84, 0x8664)
    struct.pack_into("<H", payload, 0x86, 1)
    struct.pack_into("<H", payload, 0x94, 0xF0)
    optional = 0x98
    struct.pack_into("<H", payload, optional, 0x20B)
    struct.pack_into("<Q", payload, optional + 24, 0x140000000)
    struct.pack_into("<I", payload, optional + 60, 0x200)
    section = optional + 0xF0
    payload[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", payload, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", payload, section + 36, 0x60000020)
    payload[0x210:0x220] = b"TWILIGHT-HEX-01!"
    return bytes(payload)


if __name__ == "__main__":
    unittest.main()
