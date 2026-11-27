import unittest

from twilight.pcode_constants import evaluate_pcode_constant

try:
    import z3
except ImportError:
    z3 = None


def literal(value, size=1):
    return {"id": f"c:{value}:{size}", "constant": True, "offset": value, "size": size}


def fold(op, *inputs, size=1):
    output = {"id": "ssa:result", "size": size}
    row = {"mnemonic": op, "inputs": inputs, "output": output}
    return evaluate_pcode_constant(output, definition=lambda _: row)


class PcodeConstantTests(unittest.TestCase):
    def test_fixed_width_wrap_and_signed_decimal_are_exact(self):
        result = fold("INT_ADD", literal(255), literal(1))
        self.assertEqual(result.value, 0)
        negative = fold("INT_SUB", literal(0), literal(1)).to_dict()
        self.assertEqual(negative["hex"], "0xff")
        self.assertEqual(negative["signed_decimal"], "-1")
        wide = fold("COPY", literal((1 << 64) - 1, 8), size=8).to_dict()
        self.assertEqual(wide["unsigned_decimal"], "18446744073709551615")
        self.assertNotIn("value", wide)

    def test_signed_division_truncates_toward_zero_and_remainder_keeps_dividend_sign(self):
        self.assertEqual(fold("INT_SDIV", literal(-7), literal(3)).value, 254)
        self.assertEqual(fold("INT_SREM", literal(-7), literal(3)).value, 255)
        self.assertEqual(fold("INT_SDIV", literal(7), literal(-3)).value, 254)
        self.assertEqual(fold("INT_SREM", literal(7), literal(-3)).value, 1)

    def test_zero_division_and_signed_overflow_stay_unknown(self):
        for op in ("INT_DIV", "INT_REM", "INT_SDIV", "INT_SREM"):
            self.assertIsNone(fold(op, literal(7), literal(0)).value)
        for op in ("INT_SDIV", "INT_SREM"):
            self.assertIsNone(fold(op, literal(128), literal(255)).value)

    def test_large_shift_counts_are_bounded_and_sign_fill_is_preserved(self):
        huge = literal((1 << 512) - 1, 64)
        self.assertEqual(fold("INT_LEFT", literal(128), huge).value, 0)
        self.assertEqual(fold("INT_RIGHT", literal(128), literal(256, 2)).value, 0)
        self.assertEqual(fold("INT_SRIGHT", literal(128), huge).value, 255)
        self.assertEqual(fold("INT_SRIGHT", literal(127), huge).value, 0)
        self.assertEqual(fold("INT_SRIGHT", literal(128), literal(1)).value, 192)

    def test_extensions_and_piece_subpiece_use_byte_and_bit_widths(self):
        self.assertEqual(fold("INT_ZEXT", literal(128), size=4).value, 128)
        self.assertEqual(fold("INT_SEXT", literal(128), size=4).value, 0xffffff80)
        self.assertEqual(fold("PIECE", literal(0x12), literal(0x34), size=2).value, 0x1234)
        self.assertEqual(fold("SUBPIECE", literal(0x12345678, 4), literal(1), size=2).value, 0x3456)
        self.assertIsNone(fold("SUBPIECE", literal(0x1234, 2), literal(2)).value)

    def test_carry_and_signed_overflow_are_distinct(self):
        cases = (("INT_CARRY", 255, 1, 1), ("INT_SCARRY", 255, 1, 0),
                 ("INT_CARRY", 127, 1, 0), ("INT_SCARRY", 127, 1, 1),
                 ("INT_SBORROW", 128, 1, 1), ("INT_SBORROW", 0, 1, 0))
        for op, a, b, expected in cases:
            with self.subTest(op=op, a=a, b=b):
                self.assertEqual(fold(op, literal(a), literal(b)).value, expected)

    def test_popcount_and_leading_zeros_are_integer_counts(self):
        self.assertEqual(fold("POPCOUNT", literal(0b10101100)).value, 4)
        self.assertEqual(fold("LZCOUNT", literal(0)).value, 8)
        self.assertEqual(fold("LZCOUNT", literal(1)).value, 7)
        self.assertIsNone(fold("POPCOUNT", literal((1 << 512) - 1, 64)).value)

    def test_width_and_shape_errors_do_not_create_constants(self):
        bad = (
            fold("COPY", literal(1, 4)),
            fold("INT_ADD", literal(1), literal(2, 4)),
            fold("INT_ZEXT", literal(1)),
            fold("PIECE", literal(1), literal(2), size=3),
            fold("INT_EQUAL", literal(1), literal(1), size=4),
            fold("INT_ADD", literal(1), literal(2), literal(3)),
            fold("INT_ADD", literal(1), None),
        )
        self.assertTrue(all(item.value is None for item in bad))

    def test_noncanonical_booleans_are_not_assumed_true(self):
        self.assertEqual(fold("BOOL_AND", literal(1), literal(0)).value, 0)
        self.assertEqual(fold("BOOL_NEGATE", literal(0)).value, 1)
        self.assertIsNone(fold("BOOL_OR", literal(2), literal(0)).value)

    def test_register_offsets_and_function_inputs_are_not_literals(self):
        value = {"id": "register:input", "size": 1, "offset": 0x41, "input": True}
        self.assertIsNone(evaluate_pcode_constant(value, definition=lambda _: None).value)
        value.pop("input")
        self.assertIsNone(evaluate_pcode_constant(value, definition=lambda _: None).value)

    def test_memory_phi_calls_and_floats_stay_unknown(self):
        for op in ("LOAD", "CALL", "INDIRECT", "MULTIEQUAL", "FLOAT_EQUAL", "PTRADD"):
            with self.subTest(op=op):
                self.assertIsNone(fold(op, literal(1), literal(1)).value)

    def test_ambiguous_values_and_cycles_are_not_resolved(self):
        value = {"id": "ssa:cycle", "size": 1}
        row = {"mnemonic": "COPY", "inputs": [value], "output": value}
        result = evaluate_pcode_constant(value, definition=lambda _: row)
        self.assertIn("cyclic", result.reason)
        result = evaluate_pcode_constant(value, definition=lambda _: row, ambiguous={"ssa:cycle"})
        self.assertIn("ambiguous", result.reason)

    def test_shared_dag_expansion_remains_bounded(self):
        previous = literal(1)
        rows = {}
        for index in range(8):
            output = {"id": f"ssa:{index}", "size": 1}
            rows[output["id"]] = {"mnemonic": "INT_ADD", "inputs": [previous, previous], "output": output}
            previous = output
        result = evaluate_pcode_constant(previous, definition=lambda value: rows.get(value["id"]))
        self.assertIsNone(result.value)
        self.assertTrue(result.truncated)

    def test_invalid_literals_and_metadata_are_unknown(self):
        for value in (
            {**literal(1), "size": True}, {**literal(1), "size": 65},
            {**literal(1), "constant": "true"}, {**literal(1), "offset": True},
            {**literal(1), "offset": "invalid"}, {**literal(1), "offset": "1" * 200},
            {**literal(1), "input": True}, {**literal(1), "input": "false"},
            {**literal(1), "defining_op": "unexpected-definition"},
        ):
            self.assertIsNone(evaluate_pcode_constant(value, definition=lambda _: None).value)

    @unittest.skipIf(z3 is None, "z3 independent bit-vector oracle is unavailable")
    def test_supported_integer_operations_match_independent_z3_bitvectors(self):
        operations = {
            "INT_ADD": lambda a, b: a + b,
            "INT_SUB": lambda a, b: a - b,
            "INT_MULT": lambda a, b: a * b,
            "INT_AND": lambda a, b: a & b,
            "INT_OR": lambda a, b: a | b,
            "INT_XOR": lambda a, b: a ^ b,
            "INT_DIV": z3.UDiv, "INT_REM": z3.URem,
            "INT_SDIV": lambda a, b: a / b, "INT_SREM": z3.SRem,
            "INT_EQUAL": lambda a, b: a == b, "INT_NOTEQUAL": lambda a, b: a != b,
            "INT_LESS": z3.ULT, "INT_LESSEQUAL": z3.ULE,
            "INT_SLESS": lambda a, b: a < b, "INT_SLESSEQUAL": lambda a, b: a <= b,
            "INT_CARRY": lambda a, b: z3.ULT(a + b, a),
            "INT_SCARRY": lambda a, b: z3.SignExt(1, a) + z3.SignExt(1, b) != z3.SignExt(1, a + b),
            "INT_SBORROW": lambda a, b: z3.SignExt(1, a) - z3.SignExt(1, b) != z3.SignExt(1, a - b),
        }
        for width in (8, 16, 32, 64):
            mask, size = (1 << width) - 1, width // 8
            samples = (0, 1, 7, mask, 1 << (width - 1), (1 << (width - 1)) - 1)
            for a in samples:
                for b in samples:
                    for op, oracle in operations.items():
                        if op in {"INT_DIV", "INT_REM", "INT_SDIV", "INT_SREM"} and b == 0:
                            continue
                        if op in {"INT_SDIV", "INT_SREM"} and a == 1 << (width - 1) and b == mask:
                            continue
                        expression = z3.simplify(oracle(z3.BitVecVal(a, width), z3.BitVecVal(b, width)))
                        boolean = z3.is_bool(expression)
                        expected = int(z3.is_true(expression)) if boolean else expression.as_long()
                        self.assertEqual(fold(op, literal(a, size), literal(b, size), size=1 if boolean else size).value,
                                         expected, (op, width, a, b))

    @unittest.skipIf(z3 is None, "z3 independent bit-vector oracle is unavailable")
    def test_shift_boundaries_match_independent_z3_bitvectors(self):
        operations = {"INT_LEFT": lambda a, b: a << b, "INT_RIGHT": z3.LShR,
                      "INT_SRIGHT": lambda a, b: a >> b}
        for width in (8, 16, 32, 64):
            for a in (0, 1, 1 << (width - 1), (1 << width) - 1):
                for count in (0, width - 1, width, width + 1):
                    for op, oracle in operations.items():
                        expected = z3.simplify(oracle(z3.BitVecVal(a, width), z3.BitVecVal(count, width))).as_long()
                        self.assertEqual(fold(op, literal(a, width // 8), literal(count), size=width // 8).value,
                                         expected, (op, width, a, count))


if __name__ == "__main__":
    unittest.main()
