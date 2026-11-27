from types import SimpleNamespace
import unittest

from twilight.reverse_dataflow import analyze_function_data_flow


class ReverseDataFlowTests(unittest.TestCase):
    def test_revisiting_a_dependency_does_not_report_a_slice_limit(self):
        first = _value("ssa:1", "copy")
        total = _value("ssa:2", "sum")
        function = _function(
            _operation("copy", 0x1000, "COPY", first, _constant(21)),
            _operation("sum", 0x1004, "INT_ADD", total, first, first),
        )

        exact = analyze_function_data_flow(function, address=0x1000, max_nodes=2)
        limited = analyze_function_data_flow(function, address=0x1000, max_nodes=1)

        self.assertEqual([row["id"] for row in exact.nodes], ["copy", "sum"])
        self.assertEqual(len(exact.edges), 1)
        self.assertFalse(exact.truncated)
        self.assertTrue(limited.truncated)

    def test_unmapped_instruction_has_a_distinct_anchor_from_function_overview(self):
        function = _function(_branch(_constant(1, size=1)))
        for address, expected in (
            (0x1010, "address-match"),
            (0x1004, "address-unmapped"),
            (None, "function-default"),
        ):
            with self.subTest(address=address):
                result = analyze_function_data_flow(function, address=address).to_dict()
                self.assertEqual(result["selected_address"], address)
                self.assertEqual(result["anchor_status"], expected)
                self.assertEqual(result["branch_constraints"][0]["address"], 0x1010)

    def test_literal_chain_adds_exact_constants_without_claiming_reachability(self):
        total = _value("ssa:sum", "sum", size=1)
        condition = _value("ssa:condition", "compare", size=1)
        function = _function(
            _operation("sum", 0x1000, "INT_ADD", total, _constant(255, size=1), _constant(1, size=1)),
            _operation("compare", 0x1004, "INT_EQUAL", condition, total, _constant(0, size=1)),
            _branch(condition),
        )
        result = analyze_function_data_flow(function, address=0x1010)
        self.assertEqual(result.nodes[0]["constant"]["hex"], "0x00")
        self.assertEqual(result.to_dict()["constant_count"], 2)
        self.assertEqual(result.branch_constraints[0]["constant_condition"]["hex"], "0x01")
        self.assertEqual(result.branch_constraints[0]["static_outcome"], "taken")
        self.assertTrue(any("실제 분기" in value for value in result.limitations))

    def test_unknown_input_and_non_byte_condition_are_not_evaluated_as_branch_outcomes(self):
        unknown = analyze_function_data_flow(_function(_branch(_input("input"))))
        self.assertEqual(unknown.branch_constraints[0]["static_outcome"], "unknown")
        wide = analyze_function_data_flow(_function(_branch(_constant(1, size=4))))
        self.assertEqual(wide.branch_constraints[0]["static_outcome"], "unknown")
        self.assertIn("8-bit", wide.branch_constraints[0]["static_outcome_reason"])
        zero = analyze_function_data_flow(_function(_branch(_constant(0, size=1))))
        self.assertEqual(zero.branch_constraints[0]["static_outcome"], "not-taken")

    def test_extra_or_untyped_branch_inputs_cannot_create_a_constant_outcome(self):
        for inputs in (
            [_constant(0x1020, size=8), _constant(0, size=1), None],
            [_constant(0x1020, size=8), _constant(0, size=1), {}],
            [_constant(0x1020, size=8), "missing condition"],
        ):
            row = {"id": "branch", "address": 0x1000, "mnemonic": "CBRANCH", "inputs": inputs}
            result = analyze_function_data_flow(_function(row))
            branch = result.branch_constraints[0]
            self.assertEqual(branch["static_outcome"], "unknown")
            self.assertEqual(branch["constant_condition"]["status"], "unknown")
            self.assertEqual(branch["confidence"], "incomplete")

    def test_ssa_values_at_the_same_register_keep_their_own_definitions(self):
        first = _value("ssa:1", "first-write", offset=0)
        second = _value("ssa:2", "second-write", offset=0)
        comparison = _value("ssa:3", "compare", size=1, offset=0x200)
        function = _function(
            _operation("first-write", 0x1000, "COPY", first, _input("first")),
            _operation("second-write", 0x1004, "COPY", second, _input("second")),
            _operation("compare", 0x1008, "INT_EQUAL", comparison, first, _constant(0x41)),
            _branch(comparison),
        )

        result = analyze_function_data_flow(function, address=0x1010, direction="backward")

        self.assertEqual(result.identity_status, "ssa")
        self.assertEqual(result.ambiguous_variable_count, 0)
        self.assertEqual({node["id"] for node in result.nodes}, {"first-write", "compare", "branch"})
        expression = result.branch_constraints[0]["expression"]
        self.assertIn("first", expression)
        self.assertNotIn("second", expression)
        self.assertEqual(result.edges[0]["source"], "first-write")

    def test_legacy_reused_storage_is_not_connected_to_the_last_write(self):
        value = {"id": "(register, 0x0, 4)"}
        comparison = {"id": "comparison"}
        function = _function(
            _operation("first", 0x1000, "COPY", value, _constant(0x41)),
            _operation("second", 0x1004, "COPY", value, _constant(0x42)),
            _operation("compare", 0x1008, "INT_EQUAL", comparison, value, _constant(0x41)),
            _branch(comparison),
        )

        result = analyze_function_data_flow(function, address=0x1010, direction="backward")

        self.assertEqual(result.ambiguous_variable_count, 1)
        self.assertEqual({node["id"] for node in result.nodes}, {"compare", "branch"})
        self.assertEqual(result.branch_constraints[0]["confidence"], "incomplete")
        self.assertNotIn("0x42", result.branch_constraints[0]["expression"])

    def test_inconsistent_definition_binding_is_not_used(self):
        value = _value("ssa:1", "definition")
        inconsistent = {**value, "defining_op": "unrelated"}
        function = _function(
            _operation("definition", 0x1000, "COPY", value, _constant(1)),
            _branch(inconsistent),
        )

        result = analyze_function_data_flow(function, address=0x1010)

        self.assertEqual(result.edges, ())
        self.assertEqual(result.ambiguous_variable_count, 1)
        self.assertIn("ambiguous", result.branch_constraints[0]["expression"])

    def test_signed_comparison_preserves_extension_and_constant_width(self):
        extended = _value("ssa:2", "extend", size=4)
        condition = _value("ssa:3", "compare", size=1)
        function = _function(
            _operation("extend", 0x1000, "INT_SEXT", extended, _constant(0x1FF, size=1)),
            _operation("compare", 0x1004, "INT_SLESS", condition, extended, _constant(0, size=4)),
            _branch(condition),
        )

        result = analyze_function_data_flow(function, address=0x1010)
        constraint = result.branch_constraints[0]

        self.assertIn("int_sext_8_to_32(0xff:8)", constraint["expression"])
        self.assertIn("s32(", constraint["expression"])
        self.assertEqual(constraint["condition_bits"], 8)
        self.assertEqual(constraint["taken_when"], "condition != 0")
        self.assertEqual(constraint["not_taken_when"], "condition == 0")

    def test_unsigned_comparison_and_wrapping_arithmetic_remain_explicit(self):
        total = _value("ssa:1", "add", size=1)
        condition = _value("ssa:2", "compare", size=1)
        function = _function(
            _operation("add", 0x1000, "INT_ADD", total, _constant(0xFF, size=1), _constant(1, size=1)),
            _operation("compare", 0x1004, "INT_LESS", condition, total, _constant(2, size=1)),
            _branch(condition),
        )

        expression = analyze_function_data_flow(function).branch_constraints[0]["expression"]

        self.assertIn("bv8(", expression)
        self.assertIn("u8(", expression)

    def test_forward_slice_does_not_expand_into_sibling_uses_of_inputs(self):
        shared = _input("shared")
        selected = _value("ssa:1", "selected")
        sibling = _value("ssa:2", "sibling")
        user = _value("ssa:3", "user")
        function = _function(
            _operation("selected", 0x1000, "COPY", selected, shared),
            _operation("sibling", 0x1004, "COPY", sibling, shared),
            _operation("user", 0x1008, "COPY", user, selected),
        )

        result = analyze_function_data_flow(function, address=0x1000, direction="forward")

        self.assertEqual({node["id"] for node in result.nodes}, {"selected", "user"})
        self.assertEqual(result.direction, "forward")

    def test_phi_and_loop_values_are_reported_for_review(self):
        merged = _value("ssa:1", "merge")
        function = _function(
            _operation("merge", 0x1000, "MULTIEQUAL", merged, _constant(0), merged),
            _branch(merged),
        )

        constraint = analyze_function_data_flow(function).branch_constraints[0]

        self.assertIn("phi(", constraint["expression"])
        self.assertIn("loop(", constraint["expression"])
        self.assertEqual(constraint["confidence"], "incomplete")
        self.assertEqual(len(constraint["issues"]), 2)

    def test_expression_expansion_is_bounded_for_a_shared_exponential_dag(self):
        previous = _input("seed")
        rows = []
        for index in range(30):
            output = _value(f"ssa:{index}", f"add-{index}")
            rows.append(_operation(f"add-{index}", 0x1000 + index, "INT_ADD", output, previous, previous))
            previous = output
        rows.append(_branch(previous))

        result = analyze_function_data_flow(_function(*rows))

        self.assertTrue(result.truncated)
        constraint = result.branch_constraints[0]
        self.assertTrue(constraint["expression_truncated"])
        self.assertLessEqual(len(constraint["expression"]), 2048)

    def test_malformed_branch_inputs_and_addresses_do_not_crash_the_view(self):
        result = analyze_function_data_flow(_function(
            {"id": "bad", "address": "not-address", "mnemonic": "CBRANCH", "inputs": None},
        ))

        self.assertEqual(result.nodes[0]["address"], 0)
        self.assertEqual(result.branch_constraints[0]["confidence"], "incomplete")
        self.assertEqual(
            analyze_function_data_flow(_function(
                {"id": "bad", "address": "not-address", "mnemonic": "COPY"},
            ), address=0).anchor_status,
            "address-unmapped",
        )
        with self.assertRaises(ValueError):
            analyze_function_data_flow(_function(), direction="sideways")

    def test_pcode_slice_builds_def_use_edges_and_branch_expression(self):
        function = SimpleNamespace(
            pcode=(
                {
                    "id": "op1",
                    "address": 0x1000,
                    "mnemonic": "INT_EQUAL",
                    "output": {"id": "u1"},
                    "inputs": (
                        {"id": "input", "name": "input"},
                        {"id": "c41", "offset": 0x41, "constant": True},
                    ),
                },
                {
                    "id": "op2",
                    "address": 0x1003,
                    "mnemonic": "CBRANCH",
                    "output": None,
                    "inputs": (
                        {"id": "dest", "offset": 0x1010, "constant": True},
                        {"id": "u1"},
                    ),
                },
            ),
            instructions=(),
        )

        result = analyze_function_data_flow(function, address=0x1003, max_nodes=16)

        self.assertEqual(result.backend, "ghidra-pcode")
        self.assertEqual(len(result.nodes), 2)
        self.assertEqual(result.edges[0]["variable"], "u1")
        self.assertIn("==", result.branch_constraints[0]["expression"])
        self.assertEqual(result.branch_constraints[0]["target"], "0x1010")

    def test_assembly_fallback_is_explicitly_heuristic(self):
        function = SimpleNamespace(
            pcode=(),
            instructions=(
                {"address": 0x1000, "mnemonic": "cmp", "operands": "eax, 1"},
                {"address": 0x1003, "mnemonic": "je", "operands": "0x1010", "target_address": 0x1010},
            ),
        )
        result = analyze_function_data_flow(function, address=0x1003)
        self.assertEqual(result.backend, "assembly-heuristic")
        self.assertEqual(result.anchor_status, "address-match")
        self.assertEqual(result.branch_constraints[0]["confidence"], "assembly-heuristic")

    def test_branch_constraints_are_bounded_and_report_truncation(self):
        function = SimpleNamespace(
            pcode=tuple(
                {
                    "id": f"branch-{index}",
                    "address": 0x1000 + index,
                    "mnemonic": "CBRANCH",
                    "output": None,
                    "inputs": (
                        {"id": f"dest-{index}", "offset": 0x2000 + index, "constant": True},
                        {"id": f"cond-{index}"},
                    ),
                }
                for index in range(129)
            ),
            instructions=(),
            rich_truncated=False,
        )

        result = analyze_function_data_flow(function, max_nodes=16)

        self.assertEqual(len(result.branch_constraints), 128)
        self.assertTrue(result.truncated)


def _value(identifier, definition=None, *, size=4, offset=0, space="register", name="", input=False):
    return {
        "id": identifier, "defining_op": definition, "size": size, "space": space,
        "offset": hex(offset), "input": input, "name": name,
        "storage_id": f"({space}, {offset:#x}, {size})",
    }


def _input(name):
    return _value(f"ssa:input-{name}", name=name, input=True)


def _constant(offset, *, size=4):
    return {"id": f"const:{offset}:{size}", "offset": offset, "size": size, "constant": True}


def _operation(identifier, address, mnemonic, output, *inputs):
    return {"id": identifier, "address": address, "mnemonic": mnemonic, "output": output, "inputs": inputs}


def _branch(condition):
    return _operation("branch", 0x1010, "CBRANCH", None, _constant(0x1020, size=8), condition)


def _function(*rows):
    return SimpleNamespace(pcode=rows, instructions=(), rich_truncated=False)


if __name__ == "__main__":
    unittest.main()
