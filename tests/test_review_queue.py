import unittest

from twilight.review_queue import build_review_queue


class ReviewQueueTests(unittest.TestCase):
    def test_correlates_and_prioritizes_referenced_string_insights(self):
        xrefs = {
            "records": [
                {"source": 0x1105, "target": 0x3000, "kind": "string"},
                {"source": 0x1010, "target": 0x2000, "kind": "string"},
                {"source": 0x1020, "target": 0x4000, "kind": "address"},
            ]
        }
        insights = {
            "insights": [
                {"address": 0x2000, "value": "https://example.test", "category": "url", "risk": "low", "interpretation": "URL", "uncertainty": "candidate"},
                {"address": 0x3000, "value": "powershell.exe", "category": "powershell", "risk": "high", "interpretation": "PowerShell", "uncertainty": "not confirmed"},
            ]
        }
        flow = {
            "function_candidates": [
                {"address": 0x1000, "end": 0x1100},
                {"address": 0x1100, "end": 0x1200},
            ],
            "basic_blocks": [
                {"id": "b1", "start": 0x1000, "end": 0x1100, "function_address": 0x1000},
                {"id": "b2", "start": 0x1100, "end": 0x1200, "function_address": 0x1100},
            ],
        }

        result = build_review_queue(xrefs, insights, flow)

        self.assertEqual([item.target for item in result.items], [0x3000, 0x2000])
        self.assertEqual(result.items[0].function, 0x1100)
        self.assertEqual(result.items[0].block_id, "b2")
        self.assertGreater(result.items[0].score, result.items[1].score)
        self.assertEqual(result.to_dict()["model_version"], "2.0")

    def test_interior_string_xref_uses_symbol_base_insight_and_metadata(self):
        result = build_review_queue(
            {"records": [{
                "source": 0x1004,
                "target": 0x3004,
                "kind": "string",
                "symbol_address": 0x3000,
                "symbol_offset": 4,
                "encoding": "ascii",
            }]},
            {"insights": [{
                "address": 0x3000,
                "value": "Correct flag",
                "category": "validation",
                "risk": "high",
            }]},
            {
                "function_candidates": [{"address": 0x1000, "end": 0x1010}],
                "basic_blocks": [{
                    "id": "check-b0",
                    "start": 0x1000,
                    "end": 0x1010,
                    "function_address": 0x1000,
                }],
            },
        )

        item = result.items[0]
        self.assertEqual(item.target, 0x3004)
        self.assertEqual(item.symbol_address, 0x3000)
        self.assertEqual(item.symbol_offset, 4)
        self.assertEqual(item.encoding, "ascii")
        self.assertEqual(item.function, 0x1000)

    def test_explicit_function_end_prevents_gap_misattribution(self):
        result = build_review_queue(
            {"records": [{"source": 0x1800, "target": 0x3000, "kind": "string"}]},
            {"insights": [{"address": 0x3000, "risk": "low"}]},
            {"function_candidates": [
                {"address": 0x1000, "end": 0x1100},
                {"address": 0x2000, "end": 0x2100},
            ]},
        )

        self.assertIsNone(result.items[0].function)
        self.assertIsNone(result.items[0].block_id)

    def test_deduplicates_bounds_and_ignores_unreferenced_insights(self):
        records = [
            {"source": 1, "target": 2, "kind": "string"},
            {"source": 1, "target": 2, "kind": "string"},
            {"source": 3, "target": 4, "kind": "string"},
        ]
        result = build_review_queue(
            {"records": records},
            {"insights": [
                {"address": 2, "value": "token", "category": "credential-term", "risk": "medium"},
                {"address": 4, "value": "url", "category": "url", "risk": "low"},
                {"address": 5, "value": "unused", "category": "url", "risk": "low"},
            ]},
            {},
            max_items=1,
        )
        self.assertEqual(len(result.items), 1)
        self.assertTrue(result.truncated)
        self.assertEqual(result.total_items, 2)
        self.assertEqual(result.to_dict()["rendered_items"], 1)

    def test_limit_is_validated(self):
        with self.assertRaises(ValueError):
            build_review_queue({}, {}, {}, max_items=0)


if __name__ == "__main__":
    unittest.main()
