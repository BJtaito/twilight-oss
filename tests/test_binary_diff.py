import unittest

from twilight.binary_diff import compare_reverse_analyses


class BinaryDiffTests(unittest.TestCase):
    def test_diff_matches_stable_function_and_reports_added_function(self):
        before = _analysis(
            [
                (0x1000, "check_flag", (("cmp", "eax, 1"), ("ret", ""))),
            ]
        )
        after = _analysis(
            [
                (0x1100, "check_flag", (("cmp", "eax, 2"), ("jne", "0x1110"), ("ret", ""))),
                (0x2000, "helper", (("ret", ""),)),
            ]
        )

        result = compare_reverse_analyses(before, after)

        self.assertEqual(result.changed_count, 1)
        self.assertEqual(result.added_count, 1)
        changed = next(row for row in result.functions if row.status == "changed")
        self.assertEqual(changed.before_address, 0x1000)
        self.assertEqual(changed.after_address, 0x1100)
        self.assertIn("stable-symbol-name", changed.reasons)

    def test_exact_fingerprint_survives_generated_address_change(self):
        before = _analysis([(0x1000, "sub_1000", (("xor", "eax, eax"), ("ret", "")))])
        after = _analysis([(0x5000, "sub_5000", (("xor", "eax, eax"), ("ret", "")))])
        result = compare_reverse_analyses(before, after)
        self.assertEqual(result.functions[0].status, "unchanged")
        self.assertEqual(result.functions[0].similarity, 1.0)


def _analysis(functions):
    candidates = []
    instructions = []
    for address, name, rows in functions:
        candidates.append({"address": address, "end": address + 0x40, "name": name})
        for index, (mnemonic, operands) in enumerate(rows):
            instructions.append(
                {
                    "address": address + index * 4,
                    "size": 4,
                    "bytes_hex": "90",
                    "mnemonic": mnemonic,
                    "operands": operands,
                    "flow": "return" if mnemonic == "ret" else "",
                }
            )
    return {
        "disassembly": {"entry_point": candidates[0]["address"], "instructions": instructions},
        "control_flow": {"function_candidates": candidates},
        "cross_references": {"records": []},
    }


if __name__ == "__main__":
    unittest.main()
