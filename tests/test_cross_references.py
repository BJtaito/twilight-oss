import unittest

from twilight.cross_references import build_cross_references


class CrossReferenceTests(unittest.TestCase):
    def test_resolves_import_function_and_unknown_address(self):
        disassembly = {
            "image_base": 0x400000,
            "instructions": [
                {"address": 0x401000, "referenced_addresses": [0x402000, 0x403000]},
                {"address": 0x401005, "target_address": 0x401100},
            ],
        }
        imports = [
            {"dll": "KERNEL32.dll", "name": "Sleep", "ordinal": None, "iat_rva": 0x2000}
        ]
        flow = {"function_candidates": [{"address": 0x401100}]}

        result = build_cross_references(disassembly, imports, flow)

        self.assertEqual([item.kind for item in result.records], ["import", "address", "function"])
        self.assertEqual(result.records[0].symbol, "KERNEL32.dll!Sleep")
        self.assertFalse(result.records[1].resolved)
        self.assertTrue(result.records[2].resolved)

    def test_deduplicates_and_enforces_bound(self):
        document = {
            "instructions": [
                {"address": 1, "referenced_addresses": [0x2000, 0x2000, 0x3000]}
            ]
        }
        result = build_cross_references(document, (), {}, max_records=1)
        self.assertEqual(len(result.records), 1)
        self.assertTrue(result.truncated)

    def test_resolves_unambiguous_ascii_and_utf16_interior_addresses(self):
        result = build_cross_references(
            {
                "instructions": [{
                    "address": 0x1000,
                    "referenced_addresses": [0x3004, 0x4004, 0x4001],
                }]
            },
            (),
            {},
            strings=[
                {"address": 0x3000, "value": "Correct flag", "encoding": "ascii"},
                {"address": 0x4000, "value": "hello", "encoding": "utf-16le"},
            ],
        )

        ascii_xref, wide_xref, misaligned = result.records
        self.assertEqual(ascii_xref.kind, "string")
        self.assertEqual(ascii_xref.symbol_address, 0x3000)
        self.assertEqual(ascii_xref.symbol_offset, 4)
        self.assertEqual(ascii_xref.encoding, "ascii")
        self.assertEqual(wide_xref.kind, "string")
        self.assertEqual(wide_xref.symbol_address, 0x4000)
        self.assertEqual(wide_xref.symbol_offset, 4)
        self.assertEqual(wide_xref.encoding, "utf-16le")
        self.assertEqual(misaligned.kind, "address")

        document = result.to_dict()
        self.assertEqual(document["records"][0]["symbol_address"], 0x3000)
        self.assertEqual(document["records"][0]["symbol_offset"], 4)

    def test_ambiguous_overlapping_string_interiors_remain_unresolved(self):
        result = build_cross_references(
            {"instructions": [{"address": 0x1000, "referenced_addresses": [0x5004]}]},
            (),
            {},
            strings=[
                {"address": 0x5000, "value": "abcdefgh", "encoding": "ascii"},
                {"address": 0x5002, "value": "cdef", "encoding": "ascii"},
            ],
        )

        self.assertEqual(result.records[0].kind, "address")
        self.assertFalse(result.records[0].resolved)

    def test_export_metadata_is_preserved_without_changing_symbol(self):
        result = build_cross_references(
            {"instructions": [{"address": 0x1000, "referenced_addresses": [0x6000]}]},
            (),
            {},
            exports=[{
                "address": 0x6000,
                "name": "ForwardedRun",
                "ordinal": 7,
                "forwarded_to": "OTHER.Run",
            }],
        )

        record = result.records[0]
        self.assertEqual(record.kind, "export")
        self.assertEqual(record.symbol, "ForwardedRun")
        self.assertEqual(record.forwarded_to, "OTHER.Run")
        self.assertEqual(record.to_dict()["symbol_address"], 0x6000)

    def test_rejects_unreasonable_limit(self):
        with self.assertRaises(ValueError):
            build_cross_references({}, (), {}, max_records=0)


if __name__ == "__main__":
    unittest.main()
