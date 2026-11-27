import unittest

from twilight.control_flow import analyze_control_flow


class ControlFlowTests(unittest.TestCase):
    def test_function_blocks_edges_and_call_xrefs_are_bounded_to_decoded_code(self):
        document = {
            "entry_point": 0x1000,
            "regions": [{"virtual_address": 0x1000}],
            "instructions": [
                _instruction(0x1000, 5, "call", "call", 0x1100, "direct"),
                _instruction(0x1005, 2, "cmp"),
                _instruction(0x1007, 2, "jne", "branch", 0x1010, "direct"),
                _instruction(0x1009, 1, "ret", "return"),
                _instruction(0x1010, 5, "jmp", "jump", 0x1020, "direct"),
                _instruction(0x1020, 1, "ret", "return"),
                _instruction(0x1100, 1, "ret", "return"),
            ],
        }
        result = analyze_control_flow(document, (0x1100,))
        functions = {item.address: item for item in result.function_candidates}
        edges = {(item.source, item.target, item.kind) for item in result.edges}
        self.assertEqual(functions[0x1000].confidence, "high")
        self.assertIn("direct-call:0x1000", functions[0x1100].sources)
        self.assertIn("tls-callback", functions[0x1100].sources)
        self.assertTrue(result.call_xrefs[0].resolved)
        self.assertIn(("block-0x1000", "block-0x1010", "taken"), edges)
        self.assertIn(("block-0x1000", "block-0x1009", "fallthrough"), edges)

    def test_indirect_out_of_range_call_remains_unresolved(self):
        result = analyze_control_flow(
            {
                "entry_point": 0x1000,
                "regions": [],
                "instructions": [
                    _instruction(
                        0x1000,
                        6,
                        "call",
                        "call",
                        0x401000,
                        "rip-indirect-slot",
                    )
                ],
            }
        )
        self.assertFalse(result.call_xrefs[0].resolved)
        self.assertEqual(len(result.function_candidates), 1)

    def test_pdata_ranges_add_high_confidence_named_functions(self):
        result = analyze_control_flow(
            {"entry_point": 0x1000, "regions": [], "instructions": [_instruction(0x1000, 1, "ret", "return")]},
            runtime_functions=[
                {"start": 0x1000, "end": 0x1010, "name": "sub_1000"},
                {"start": 0x2000, "end": 0x2020, "name": "sub_2000"},
            ],
        )
        functions = {item.address: item for item in result.function_candidates}
        self.assertEqual(functions[0x1000].end, 0x1010)
        self.assertEqual(functions[0x1000].confidence, "high")
        self.assertIn("pdata-runtime-function", functions[0x2000].sources)

    def test_function_graphs_separate_internal_and_cross_function_edges(self):
        result = analyze_control_flow(
            {
                "entry_point": 0x1000,
                "regions": [],
                "instructions": [
                    _instruction(0x1000, 5, "call", "call", 0x2000, "direct"),
                    _instruction(0x1005, 2, "jne", "branch", 0x1010, "direct"),
                    _instruction(0x1007, 1, "ret", "return"),
                    _instruction(0x1010, 5, "jmp", "jump", 0x2000, "direct"),
                    _instruction(0x2000, 1, "ret", "return"),
                ],
            },
            runtime_functions=[
                {"start": 0x1000, "end": 0x1020, "name": "entry"},
                {"start": 0x2000, "end": 0x2010, "name": "callee"},
            ],
        )
        blocks = {block.start: block for block in result.basic_blocks}
        edges = {
            (edge.source, edge.target): edge
            for edge in result.edges
        }
        graphs = {graph.address: graph for graph in result.function_graphs}

        self.assertEqual(result.graph_model_version, "2.0")
        self.assertEqual(result.default_function, 0x1000)
        self.assertEqual(blocks[0x1010].function_address, 0x1000)
        self.assertEqual(blocks[0x2000].function_address, 0x2000)
        self.assertEqual(
            edges[("block-0x1010", "block-0x2000")].scope,
            "cross-function",
        )
        self.assertEqual(
            edges[("block-0x1000", "block-0x1010")].scope,
            "intra-function",
        )
        self.assertEqual(graphs[0x1000].block_count, 3)
        self.assertEqual(graphs[0x1000].internal_edge_count, 2)
        self.assertEqual(graphs[0x1000].outbound_edge_count, 1)
        self.assertEqual(graphs[0x2000].inbound_edge_count, 1)
        self.assertEqual(result.call_xrefs[0].source_function, 0x1000)
        self.assertEqual(result.call_xrefs[0].target_function, 0x2000)

    def test_unowned_decoded_blocks_become_low_confidence_gap_scopes(self):
        result = analyze_control_flow(
            {
                "entry_point": 0x1000,
                "regions": [],
                "instructions": [
                    _instruction(0x1000, 1, "ret", "return"),
                    _instruction(0x1001, 1, "nop", ""),
                    _instruction(0x1002, 1, "ret", "return"),
                ],
            },
            runtime_functions=[
                {"start": 0x1000, "end": 0x1001, "name": "entry"},
            ],
        )
        gaps = [
            graph
            for graph in result.function_graphs
            if graph.boundary == "decoded-gap"
        ]

        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0].address, 0x1001)
        self.assertEqual(gaps[0].end, 0x1003)
        self.assertEqual(gaps[0].confidence, "low")
        self.assertEqual(gaps[0].sources, ("decoded-gap",))
        self.assertTrue(all(
            block.function_address is not None
            for block in result.basic_blocks
        ))


def _instruction(
    address,
    size,
    mnemonic,
    flow="",
    target_address=None,
    target_kind="",
):
    return {
        "address": address,
        "size": size,
        "mnemonic": mnemonic,
        "operands": "",
        "flow": flow,
        "target_address": target_address,
        "target_kind": target_kind,
    }


if __name__ == "__main__":
    unittest.main()
