import unittest

from twilight.ctf_tools import CtfToolSession, MAX_STACK_VARIABLES


class CtfToolSessionTests(unittest.TestCase):
    def setUp(self):
        self.primary = {
            "strings": [
                {"address": 0x3000, "value": "Correct flag", "encoding": "ascii"},
                {"address": 0x3010, "value": "Wrong password", "encoding": "ascii"},
            ],
            "string_analysis": {
                "insights": [
                    {"address": 0x3000, "category": "validation", "risk": "high"}
                ]
            },
            "disassembly": {
                "entry_point": 0x1000,
                "instructions": [
                    _instruction(0x1000, "cmp", "eax, 1"),
                    _instruction(0x1003, "jne", "0x1010", 0x1010),
                    _instruction(0x1005, "call", "0x2000", 0x2000),
                    _instruction(0x100A, "ret", ""),
                    _instruction(0x2000, "ret", ""),
                ],
            },
            "control_flow": {
                "function_candidates": [
                    {"address": 0x1000, "end": 0x1010, "name": "check_flag", "sources": ["entry-point"]},
                    {"address": 0x2000, "end": 0x2010, "name": "helper"},
                ],
                "basic_blocks": [
                    {"id": "f1000-b0", "function_address": 0x1000, "start": 0x1000, "end": 0x100A}
                ],
                "edges": [
                    {"source": "f1000-b0", "target": "f1000-b1", "kind": "branch", "source_function": 0x1000}
                ],
            },
            "cross_references": {
                "records": [
                    {
                        "source": 0x1003,
                        "target": 0x3000,
                        "kind": "string",
                        "symbol": "Correct flag",
                        "resolved": True,
                        "symbol_address": 0x3000,
                        "symbol_offset": 0,
                        "encoding": "ascii",
                    },
                    {"source": 0x1005, "target": 0x2000, "kind": "function", "symbol": "helper", "resolved": True},
                ]
            },
            "review_queue": {"items": [{"function": 0x1000, "score": 35}]},
        }
        self.session = CtfToolSession(self.primary)

    def test_catalog_is_read_only_and_bounded(self):
        names = {row["name"] for row in self.session.tool_catalog()}

        self.assertEqual(
            names,
            {
                "search_strings",
                "get_xrefs",
                "open_function",
                "get_pseudocode",
                "get_disassembly",
                "get_callers",
                "get_callees",
                "get_call_path",
                "get_cfg",
                "get_stack_variables",
                "get_data_flow",
                "get_branch_constraints",
            },
        )
        self.assertTrue(
            all(not row["input_schema"]["additionalProperties"] for row in self.session.tool_catalog())
        )

    def test_string_search_returns_address_and_reference_function(self):
        result = self.session.invoke("search_strings", {"query": "correct", "limit": 10})

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["result"]["items"][0]["address"], "0x3000")
        self.assertEqual(result["result"]["items"][0]["reference_functions"], ["0x1000"])
        self.assertTrue(result["boundary"]["read_only"])
        self.assertFalse(result["boundary"]["target_executed"])

    def test_symbol_address_resolves_to_referencing_function(self):
        result = self.session.invoke(
            "open_function",
            {"address": "0x3000", "prefer_incoming": True},
        )

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["result"]["address"], "0x1000")
        self.assertEqual(result["result"]["selected_instruction"], "0x1003")
        self.assertEqual(result["result"]["reference_target"], "0x3000")

    def test_xrefs_and_call_graph_keep_evidence_addresses(self):
        xrefs = self.session.invoke("get_xrefs", {"address": "0x3000"})
        callers = self.session.invoke("get_callers", {"address": 0x2000})
        callees = self.session.invoke("get_callees", {"address": 0x1000})

        self.assertEqual(xrefs["result"]["items"][0]["source"], "0x1003")
        self.assertEqual(xrefs["result"]["items"][0]["symbol_address"], "0x3000")
        self.assertEqual(xrefs["result"]["items"][0]["symbol_offset"], 0)
        self.assertEqual(xrefs["result"]["items"][0]["encoding"], "ascii")
        self.assertEqual(callers["result"]["items"][0]["function_address"], "0x1000")
        self.assertEqual(callees["result"]["items"][0]["function_address"], "0x2000")

    def test_pseudocode_and_disassembly_are_bounded(self):
        pseudocode = self.session.invoke(
            "get_pseudocode",
            {"address": 0x1000, "max_chars": 256},
        )
        disassembly = self.session.invoke(
            "get_disassembly",
            {"address": 0x1003, "count": 2},
        )

        self.assertEqual(pseudocode["status"], "ok")
        self.assertLessEqual(pseudocode["result"]["characters"], 256)
        self.assertEqual(disassembly["result"]["returned_count"], 2)
        self.assertEqual(disassembly["result"]["items"][0]["address"], "0x1003")

    def test_cfg_is_scoped_to_one_function(self):
        result = self.session.invoke("get_cfg", {"address": 0x1000})

        self.assertEqual(result["result"]["block_count"], 1)
        self.assertEqual(result["result"]["edge_count"], 1)
        self.assertEqual(result["result"]["blocks"][0]["start"], "0x1000")
        self.assertEqual(
            result["result"]["edges"][0]["source_function"],
            "0x1000",
        )

    def test_invalid_tool_and_unbounded_request_fail_structurally(self):
        unknown = self.session.invoke("run_target", {})
        oversized = self.session.invoke(
            "get_disassembly",
            {"address": 0x1000, "count": 10_000},
        )

        self.assertEqual(unknown["status"], "invalid_request")
        self.assertEqual(oversized["status"], "invalid_request")
        self.assertFalse(oversized["boundary"]["network_used"])

        huge = self.session.invoke("missing", {"query": "A" * 10_000})
        self.assertEqual(len(huge["request"]["query"]), 512)

    def test_data_flow_and_stack_tools_are_bounded_read_only_evidence(self):
        self.primary["decompilation"] = {
            "backend": "ghidra-headless",
            "functions": [
                {
                    "address": 0x1000,
                    "end": 0x1010,
                    "name": "check_flag",
                    "parameters": [
                        {"name": "input", "type": "char *", "storage": "RCX"}
                    ],
                    "locals": [
                        {"name": "ok", "type": "bool", "stack_offset": -8}
                    ],
                    "stack_frame": {"frame_size": 32, "local_size": 8},
                    "pcode": [
                        {
                            "id": "1",
                            "address": 0x1000,
                            "mnemonic": "INT_EQUAL",
                            "output": {"id": "u1"},
                            "inputs": [
                                {"id": "input", "name": "input"},
                                {"id": "const:41", "offset": 0x41, "constant": True},
                            ],
                        },
                        {
                            "id": "2",
                            "address": 0x1003,
                            "mnemonic": "CBRANCH",
                            "output": None,
                            "inputs": [
                                {"id": "target", "offset": 0x1010, "constant": True},
                                {"id": "u1"},
                            ],
                        },
                    ],
                }
            ],
        }
        session = CtfToolSession(self.primary)

        variables = session.invoke("get_stack_variables", {"address": 0x1000})
        flow = session.invoke(
            "get_data_flow", {"address": 0x1003, "max_nodes": 16}
        )
        constraints = session.invoke(
            "get_branch_constraints", {"address": 0x1003, "max_nodes": 16}
        )

        self.assertEqual(variables["result"]["parameters"][0]["name"], "input")
        self.assertEqual(flow["result"]["backend"], "ghidra-pcode")
        self.assertEqual(flow["result"]["anchor_status"], "address-match")
        unmapped = session.invoke("get_data_flow", {"address": 0x1002})
        self.assertEqual(unmapped["result"]["anchor_status"], "address-unmapped")
        self.assertIn("==", constraints["result"]["items"][0]["expression"])
        self.assertTrue(flow["boundary"]["read_only"])
        self.assertFalse(flow["boundary"]["target_executed"])

    def test_ghidra_function_links_fill_callers_without_inventing_call_sites(self):
        self.primary["cross_references"] = {"records": []}
        self.primary["decompilation"] = {
            "backend": "ghidra-headless",
            "functions": [
                {
                    "address": 0x1000,
                    "end": 0x1010,
                    "name": "check_flag",
                    "callees": [{"address": 0x2000, "name": "helper"}],
                },
                {
                    "address": 0x2000,
                    "end": 0x2010,
                    "name": "helper",
                    "callers": [{"address": 0x1000, "name": "check_flag"}],
                },
            ],
        }
        session = CtfToolSession(self.primary)

        callers = session.invoke("get_callers", {"address": 0x2000})
        callees = session.invoke("get_callees", {"address": 0x1000})

        self.assertIsNone(callers["result"]["items"][0]["xref"])
        self.assertEqual(
            callees["result"]["items"][0]["link_source"],
            "ghidra-function-link",
        )

    def test_call_path_resolves_interior_source_and_retains_site(self):
        result = self.session.invoke("get_call_path", {
            "source": "0x1005", "target": "0x2000", "max_depth": 1,
        })
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["result"]["status"], "found")
        self.assertEqual(result["result"]["path"], ["0x1000", "0x2000"])
        self.assertEqual(result["result"]["hops"][0]["call_site"], "0x1005")
        self.assertTrue(result["boundary"]["read_only"])
        self.assertFalse(result["result"]["boundary"]["argument_or_return_flow_proven"])

    def test_call_path_unknown_and_bounded_search_remain_distinct(self):
        unknown = self.session.invoke("get_call_path", {"source": 0x1000, "target": 0x9000})
        self.assertEqual(unknown["status"], "not_found")
        bounded = self.session.invoke("get_call_path", {
            "source": 0x1000, "target": 0x2000, "max_depth": 0,
        })
        self.assertEqual(bounded["result"]["status"], "incomplete")
        invalid = self.session.invoke("get_call_path", {
            "source": 0x1000, "target": 0x2000, "max_depth": True,
        })
        self.assertEqual(invalid["status"], "invalid_request")

    def test_data_flow_direction_is_available_to_copilot(self):
        value = {"id": "ssa:1", "size": 1, "defining_op": "cmp"}
        self.primary["decompilation"] = {
            "functions": [{
                "address": 0x1000, "end": 0x1010, "name": "check_flag",
                "pcode": [
                    {"id": "cmp", "address": 0x1000, "mnemonic": "INT_EQUAL",
                     "output": value, "inputs": [
                         {"id": "input", "size": 4, "input": True},
                         {"id": "const", "size": 4, "constant": True, "offset": 1},
                     ]},
                    {"id": "branch", "address": 0x1003, "mnemonic": "CBRANCH",
                     "output": None, "inputs": [
                         {"id": "target", "size": 8, "constant": True, "offset": 0x1010},
                         value,
                     ]},
                ],
            }],
        }
        session = CtfToolSession(self.primary)
        backwards = session.invoke("get_data_flow", {"address": 0x1000, "direction": "backward"})
        forwards = session.invoke("get_data_flow", {"address": 0x1000, "direction": "forward"})
        self.assertEqual(backwards["result"]["direction"], "backward")
        self.assertEqual([row["id"] for row in backwards["result"]["nodes"]], ["cmp"])
        self.assertEqual([row["id"] for row in forwards["result"]["nodes"]], ["cmp", "branch"])
        self.assertEqual(session.invoke("get_data_flow", {
            "address": 0x1000, "direction": "sideways",
        })["status"], "invalid_request")

    def test_constant_conditions_remain_read_only_and_explicitly_local(self):
        self.primary["decompilation"] = {
            "functions": [{
                "address": 0x1000, "end": 0x1010, "name": "constant_check",
                "pcode": [{
                    "id": "branch", "address": 0x1003, "mnemonic": "CBRANCH", "output": None,
                    "inputs": [
                        {"id": "target", "constant": True, "size": 8, "offset": 0x1009},
                        {"id": "false", "constant": True, "size": 1, "offset": 0},
                    ],
                }],
            }],
        }
        session = CtfToolSession(self.primary)
        result = session.invoke("get_branch_constraints", {"address": 0x1003})
        self.assertEqual(result["result"]["evaluated_condition_count"], 1)
        item = result["result"]["items"][0]
        self.assertEqual(item["static_outcome"], "not-taken")
        self.assertFalse(item["path_feasibility_proven"])
        self.assertEqual(item["constant_condition"]["hex"], "0x00")
        self.assertTrue(result["boundary"]["read_only"])
        self.assertFalse(result["boundary"]["target_executed"])
        flow = session.invoke("get_data_flow", {"address": 0x1003})
        self.assertFalse(flow["result"]["constant_boundary"]["solver_started"])

    def test_stack_variable_tool_applies_its_own_response_bound(self):
        self.primary["decompilation"] = {
            "backend": "ghidra-headless",
            "functions": [
                {
                    "address": 0x1000,
                    "end": 0x1010,
                    "name": "check_flag",
                    "parameters": [
                        {"name": f"arg_{index}", "type": "int"}
                        for index in range(MAX_STACK_VARIABLES + 1)
                    ],
                }
            ],
        }
        session = CtfToolSession(self.primary)

        variables = session.invoke("get_stack_variables", {"address": 0x1000})

        self.assertEqual(variables["result"]["returned_count"], MAX_STACK_VARIABLES)
        self.assertTrue(variables["result"]["truncated"])


def _instruction(address, mnemonic, operands, target=None):
    return {
        "address": address,
        "size": 3,
        "bytes_hex": "90",
        "mnemonic": mnemonic,
        "operands": operands,
        "flow": "call" if mnemonic == "call" else "branch" if mnemonic.startswith("j") else "",
        "target_address": target,
        "target_kind": "direct" if target is not None else "",
    }


if __name__ == "__main__":
    unittest.main()
