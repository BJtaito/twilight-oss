import struct
import tempfile
import unittest
from pathlib import Path

from test_pe import minimal_pe_bytes
from twilight.cross_references import build_cross_references
from twilight.pe_symbols import extract_pe_strings, parse_pe_exports


def pe_with_export_and_strings() -> bytes:
    data = bytearray(minimal_pe_bytes())
    struct.pack_into("<II", data, 0x108, 0x1040, 0x80)
    struct.pack_into(
        "<IIHHIIIIIII",
        data,
        0x240,
        0, 0, 0, 0, 0x1098, 1, 1, 1, 0x1080, 0x1084, 0x1088,
    )
    struct.pack_into("<I", data, 0x280, 0x1010)
    struct.pack_into("<I", data, 0x284, 0x1090)
    struct.pack_into("<H", data, 0x288, 0)
    data[0x290:0x297] = b"Export\0"
    data[0x298:0x29F] = b"demo\0\0\0"
    data[0x2A0:0x2AB] = "hello".encode("utf-16le") + b"\0"
    return bytes(data)


class PeSymbolTests(unittest.TestCase):
    def test_parses_export_and_bounded_ascii_utf16_strings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "symbols.exe"
            path.write_bytes(pe_with_export_and_strings())
            exports = parse_pe_exports(path)
            strings = extract_pe_strings(path)

        self.assertEqual(exports[0].name, "Export")
        self.assertEqual(exports[0].address, 0x140001010)
        by_value = {item.value: item for item in strings}
        self.assertEqual(by_value["demo"].address, 0x140001098)
        self.assertEqual(by_value["hello"].encoding, "utf-16le")

    def test_xref_prefers_export_and_string_symbols(self):
        result = build_cross_references(
            {"instructions": [{"address": 0x1000, "referenced_addresses": [0x2000, 0x3000]}]},
            (),
            {},
            [{"address": 0x2000, "name": "Run", "ordinal": 1}],
            [{"address": 0x3000, "value": "config.json"}],
        )
        self.assertEqual([item.kind for item in result.records], ["export", "string"])
        self.assertEqual(result.records[1].symbol, "config.json")

    def test_limits_are_validated(self):
        with self.assertRaises(ValueError):
            parse_pe_exports("missing", max_exports=0)
        with self.assertRaises(ValueError):
            extract_pe_strings("missing", min_length=3)


if __name__ == "__main__":
    unittest.main()
