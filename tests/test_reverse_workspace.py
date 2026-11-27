import unittest

from twilight.reverse_workspace import build_reverse_workspace, render_pseudocode


class ReverseWorkspaceTests(unittest.TestCase):
    def test_functions_are_prioritized_and_scoped_to_their_own_evidence(self):
        primary = {
            "disassembly": {
                "entry_point": 0x1000,
                "truncated": False,
                "instructions": [
                    _instruction(0x1000, "cmp", "eax, 1"),
                    _instruction(0x1003, "jne", "0x1010", "branch", 0x1010),
                    _instruction(0x1005, "call", "0x2000", "call", 0x2000),
                    _instruction(0x100A, "ret", "", "return"),
                    _instruction(0x2000, "ret", "", "return"),
                ],
            },
            "control_flow": {
                "function_candidates": [
                    {"address": 0x1000, "end": 0x1010, "name": "sub_1000", "sources": ["entry-point"]},
                    {"address": 0x2000, "end": 0x2010, "name": "sub_2000", "sources": ["pdata-runtime-function"]},
                ]
            },
            "cross_references": {
                "records": [
                    {"source": 0x1005, "target": 0x2000, "kind": "function", "symbol": "sub_2000", "resolved": True},
                    {"source": 0x1003, "target": 0x3000, "kind": "string", "symbol": "Correct flag", "resolved": True},
                ]
            },
            "review_queue": {"items": [{"function": 0x1000, "score": 33}]},
        }

        workspace = build_reverse_workspace(primary)

        self.assertEqual(workspace.functions[0].address, 0x1000)
        self.assertGreater(workspace.functions[0].review_score, workspace.functions[1].review_score)
        self.assertEqual(workspace.functions[0].callees, 1)
        self.assertEqual(workspace.functions[1].callers, 1)
        self.assertEqual(len(workspace.functions[0].instructions), 4)

    def test_pseudocode_is_explicitly_approximate_and_lifts_common_flow(self):
        workspace = build_reverse_workspace(
            {
                "disassembly": {
                    "entry_point": 0x1000,
                    "instructions": [
                        _instruction(0x1000, "mov", "eax, 1"),
                        _instruction(0x1003, "cmp", "eax, 2"),
                        _instruction(0x1006, "je", "0x1010", "branch", 0x1010),
                        _instruction(0x1008, "ret", "", "return"),
                    ],
                },
                "control_flow": {"function_candidates": [{"address": 0x1000, "end": 0x1010}]},
            }
        )
        rendered = render_pseudocode(workspace.functions[0])
        self.assertIn("static pseudocode approximation", rendered)
        self.assertIn("eax = 1", rendered)
        self.assertIn("goto loc_1010", rendered)
        self.assertIn("return;", rendered)

    def test_real_ghidra_output_replaces_only_the_matching_function_approximation(self):
        workspace = build_reverse_workspace(
            {
                "disassembly": {
                    "entry_point": 0x140001000,
                    "instructions": [_instruction(0x140001000, "ret", "", "return")],
                },
                "control_flow": {
                    "function_candidates": [
                        {"address": 0x140001000, "end": 0x140001010, "name": "sub_140001000"}
                    ]
                },
                "decompilation": {
                    "backend": "ghidra-headless",
                    "status": "success",
                    "message": "done",
                    "functions": [
                        {
                            "address": 0x140001000,
                            "end": 0x140001010,
                            "name": "check_flag",
                            "signature": "int check_flag(char *input)",
                            "status": "success",
                            "code": "int check_flag(char *input) { return input[0] == 'A'; }",
                            "error": "",
                        },
                        {
                            "address": 0x140002000,
                            "end": 0x140002020,
                            "name": "FUN_140002000",
                            "signature": "void FUN_140002000(void)",
                            "status": "success",
                            "code": "void FUN_140002000(void) { return; }",
                            "error": "",
                        },
                    ],
                },
            }
        )
        self.assertEqual(workspace.total_function_count, 2)
        self.assertEqual(workspace.decompiled_function_count, 2)
        check_flag = next(item for item in workspace.functions if item.address == 0x140001000)
        self.assertEqual(check_flag.display_name, "check_flag")
        rendered = render_pseudocode(check_flag)
        self.assertIn("actual decompiler output: Ghidra", rendered)
        self.assertIn("input[0] == 'A'", rendered)

    def test_padding_and_decoded_gap_candidates_are_marked_low_value(self):
        workspace = build_reverse_workspace(
            {
                "disassembly": {
                    "entry_point": 0x1000,
                    "instructions": [
                        _instruction(0x1000, "cmp", "eax, 1"),
                        _instruction(0x1003, "jne", "0x1010", "branch", 0x1010),
                        _instruction(0x1006, "ret", "", "return"),
                        _instruction(0x2000, "int3", ""),
                        _instruction(0x2001, "int3", ""),
                    ],
                },
                "control_flow": {
                    "function_candidates": [
                        {
                            "address": 0x1000,
                            "end": 0x1010,
                            "name": "sub_1000",
                            "sources": ["entry-point"],
                        },
                        {
                            "address": 0x2000,
                            "end": 0x2002,
                            "name": "decoded_gap_2000",
                        },
                        {
                            "address": 0x3000,
                            "end": 0x3010,
                            "name": "sub_3000",
                        },
                    ]
                },
            }
        )

        functions = {item.address: item for item in workspace.functions}
        self.assertFalse(functions[0x1000].low_value)
        self.assertTrue(functions[0x2000].low_value)
        self.assertTrue(functions[0x3000].low_value)

    def test_rich_ghidra_model_fills_assembly_variables_and_call_edges(self):
        workspace = build_reverse_workspace(
            {
                "disassembly": {"entry_point": 0x1000, "instructions": []},
                "control_flow": {
                    "function_candidates": [
                        {"address": 0x1000, "end": 0x1010, "name": "entry"},
                        {"address": 0x2000, "end": 0x2010, "name": "helper"},
                    ]
                },
                "decompilation": {
                    "backend": "ghidra-headless",
                    "functions": [
                        {
                            "address": 0x1000,
                            "end": 0x1010,
                            "name": "entry",
                            "instructions": [
                                {
                                    "address": 0x1000,
                                    "size": 5,
                                    "bytes_hex": "e8fb0f0000",
                                    "mnemonic": "CALL",
                                    "operands": "0x2000",
                                    "flow": "call",
                                    "target_address": 0x2000,
                                }
                            ],
                            "references": [
                                {
                                    "source": 0x1000,
                                    "target": 0x2000,
                                    "type": "UNCONDITIONAL_CALL",
                                    "call": True,
                                }
                            ],
                            "parameters": [{"name": "input", "type": "char *"}],
                            "locals": [{"name": "ok", "stack_offset": -8}],
                            "stack_frame": {"frame_size": 32},
                            "callees": [{"address": 0x2000, "name": "helper"}],
                            "pcode": [{"id": "1", "address": 0x1000, "mnemonic": "CALL"}],
                            "decompiler_lines": [
                                {"line": 1, "text": "helper();", "min_address": 0x1000, "max_address": 0x1004}
                            ],
                        },
                        {
                            "address": 0x2000,
                            "end": 0x2010,
                            "name": "helper",
                            "callers": [{"address": 0x1000, "name": "entry"}],
                        },
                    ],
                },
            }
        )

        functions = {row.address: row for row in workspace.functions}
        entry = functions[0x1000]
        self.assertEqual(len(entry.instructions), 1)
        self.assertEqual(entry.instructions[0]["instruction_source"], "ghidra")
        self.assertEqual(entry.references[0]["kind"], "function")
        self.assertEqual(entry.callees, 1)
        self.assertEqual(functions[0x2000].callers, 1)
        self.assertEqual(entry.parameters[0]["name"], "input")
        self.assertEqual(workspace.pcode_operation_count, 1)


def _instruction(address, mnemonic, operands, flow="", target=None):
    return {
        "address": address,
        "size": 3,
        "bytes_hex": "90",
        "mnemonic": mnemonic,
        "operands": operands,
        "flow": flow,
        "target_address": target,
        "target_kind": "direct" if target is not None else "",
    }


if __name__ == "__main__":
    unittest.main()
