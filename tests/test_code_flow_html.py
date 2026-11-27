import unittest

from twilight.gui.code_flow_html import (
    build_code_flow_view,
    render_code_flow_html,
)


class CodeFlowHtmlTests(unittest.TestCase):
    def test_graph_is_self_contained_and_filterable(self):
        document = {
            "function_candidates": [],
            "basic_blocks": [
                {
                    "id": "block-0x1000",
                    "start": 0x1000,
                    "end": 0x1005,
                    "instruction_count": 2,
                    "terminator": "branch",
                }
            ],
            "edges": [],
            "call_xrefs": [],
        }
        html = render_code_flow_html(document, nonce="fixed")
        self.assertIn("TWILIGHT Control Flow Graph", html)
        self.assertIn('id="taken"', html)
        self.assertIn('id="fall"', html)
        self.assertIn("script-src 'nonce-fixed'", html)
        self.assertNotIn("https://cdn", html)

    def test_review_block_is_highlighted_without_mutating_input(self):
        document = {
            "basic_blocks": [{"id": "block-1", "start": 1, "end": 2, "instruction_count": 1, "terminator": "return"}],
            "edges": [],
        }
        html = render_code_flow_html(document, nonce="fixed", highlighted_blocks=("block-1",))
        self.assertIn('new Set(["block-1"])', html)
        self.assertIn("node review", html)
        self.assertNotIn("highlighted_blocks", document)

    def test_untrusted_block_id_cannot_close_script(self):
        document = {
            "basic_blocks": [
                {
                    "id": "</script><img src=x>",
                    "start": 1,
                    "end": 2,
                    "instruction_count": 1,
                    "terminator": "return",
                }
            ],
            "edges": [],
        }
        html = render_code_flow_html(document, nonce="fixed")
        self.assertEqual(html.count("</script>"), 1)
        self.assertNotIn("<img src=x>", html)
        self.assertIn("\\u003c/script\\u003e", html)

    def test_default_function_scope_excludes_other_function_blocks(self):
        document = {
            "default_function": 0x1000,
            "function_graphs": [
                {
                    "address": 0x1000,
                    "name": "entry",
                    "entry_block": "block-a",
                },
                {
                    "address": 0x2000,
                    "name": "other",
                    "entry_block": "block-b",
                },
            ],
            "basic_blocks": [
                {
                    "id": "block-a",
                    "start": 0x1000,
                    "end": 0x1001,
                    "instruction_count": 1,
                    "terminator": "return",
                    "function_address": 0x1000,
                },
                {
                    "id": "block-b",
                    "start": 0x2000,
                    "end": 0x2001,
                    "instruction_count": 1,
                    "terminator": "return",
                    "function_address": 0x2000,
                },
            ],
            "edges": [],
        }
        view = build_code_flow_view(document)

        self.assertEqual(view["selected_function"], 0x1000)
        self.assertEqual(
            [row["id"] for row in view["basic_blocks"]],
            ["block-a"],
        )
        self.assertEqual(view["graph_view"]["scope_label"], "entry · 0x1000")

    def test_function_scope_keeps_cross_function_edges_in_the_table_only(self):
        document = {
            "default_function": 0x1000,
            "function_graphs": [
                {
                    "address": 0x1000,
                    "name": "caller",
                    "entry_block": "block-a",
                },
                {
                    "address": 0x2000,
                    "name": "callee",
                    "entry_block": "block-b",
                },
            ],
            "basic_blocks": [
                {
                    "id": "block-a",
                    "start": 0x1000,
                    "end": 0x1001,
                    "instruction_count": 1,
                    "terminator": "jump",
                    "function_address": 0x1000,
                },
                {
                    "id": "block-b",
                    "start": 0x2000,
                    "end": 0x2001,
                    "instruction_count": 1,
                    "terminator": "return",
                    "function_address": 0x2000,
                },
            ],
            "edges": [{
                "source": "block-a",
                "target": "block-b",
                "kind": "taken",
                "scope": "cross-function",
                "source_function": 0x1000,
                "target_function": 0x2000,
            }],
        }

        view = build_code_flow_view(document)

        self.assertEqual(view["edges"], [])
        self.assertEqual(len(view["edge_rows"]), 1)
        self.assertEqual(view["edge_rows"][0]["scope"], "cross-function")
        self.assertEqual(view["graph_view"]["boundary_edges"], 1)

    def test_large_scope_is_connected_bounded_and_source_is_not_mutated(self):
        blocks = [
            {
                "id": f"block-{index}",
                "start": 0x1000 + index,
                "end": 0x1001 + index,
                "instruction_count": 1,
                "terminator": "linear",
                "function_address": 0x1000,
            }
            for index in range(1_000)
        ]
        edges = [
            {
                "source": f"block-{index}",
                "target": f"block-{index + 1}",
                "kind": "fallthrough",
                "source_function": 0x1000,
                "target_function": 0x1000,
                "scope": "intra-function",
            }
            for index in range(999)
        ]
        document = {
            "default_function": 0x1000,
            "function_graphs": [
                {
                    "address": 0x1000,
                    "name": "large",
                    "entry_block": "block-0",
                }
            ],
            "basic_blocks": blocks,
            "edges": edges,
        }
        view = build_code_flow_view(
            document,
            highlighted_blocks=("block-900",),
            max_blocks=120,
            max_edges=80,
        )
        html = render_code_flow_html(
            document,
            nonce="fixed",
            highlighted_blocks=("block-900",),
            max_blocks=120,
            max_edges=80,
        )

        self.assertEqual(view["graph_view"]["total_blocks"], 1_000)
        self.assertEqual(view["graph_view"]["rendered_blocks"], 120)
        self.assertEqual(view["graph_view"]["rendered_edges"], 80)
        self.assertEqual(len(view["edge_rows"]), 80)
        self.assertTrue(view["graph_view"]["truncated"])
        self.assertTrue(view["graph_view"]["table_truncated"])
        self.assertEqual(view["graph_view"]["omitted_edge_rows"], 919)
        self.assertIn(
            "block-900",
            {row["id"] for row in view["basic_blocks"]},
        )
        self.assertEqual(len(document["basic_blocks"]), 1_000)
        self.assertIn("원본 CFG Evidence는 변경되지 않았습니다", html)
        self.assertNotIn("for(let round=0", html)

    def test_graph_view_limits_are_validated(self):
        with self.assertRaisesRegex(ValueError, "max_blocks"):
            build_code_flow_view({}, max_blocks=0)
        with self.assertRaisesRegex(ValueError, "max_edges"):
            build_code_flow_view({}, max_edges=10_001)
        with self.assertRaisesRegex(ValueError, "max_xrefs"):
            build_code_flow_view({}, max_xrefs=20_001)

    def test_interactive_view_integrates_xrefs_and_selects_address_block(self):
        document = {
            "default_function": 0x1000,
            "function_graphs": [{
                "address": 0x1000,
                "name": "check_flag",
                "entry_block": "block-a",
            }],
            "basic_blocks": [
                {
                    "id": "block-a",
                    "start": 0x1000,
                    "end": 0x1010,
                    "instruction_count": 3,
                    "terminator": "branch",
                    "function_address": 0x1000,
                },
                {
                    "id": "block-b",
                    "start": 0x1010,
                    "end": 0x1020,
                    "instruction_count": 2,
                    "terminator": "return",
                    "function_address": 0x1000,
                },
            ],
            "edges": [],
        }
        xrefs = {
            "records": [
                {
                    "source": 0x1004,
                    "target": 0x3000,
                    "kind": "string",
                    "symbol": "Correct flag",
                    "resolved": True,
                    "symbol_address": 0x2FFC,
                    "symbol_offset": 4,
                    "encoding": "ascii",
                },
                {
                    "source": 0x9000,
                    "target": 0x1014,
                    "kind": "function",
                    "symbol": "check_flag",
                    "resolved": True,
                },
            ]
        }

        view = build_code_flow_view(
            document,
            cross_references=xrefs,
            selected_address=0x1004,
        )
        by_id = {row["id"]: row for row in view["basic_blocks"]}

        self.assertEqual(view["graph_view"]["interaction_version"], "1.0")
        self.assertEqual(view["graph_view"]["selected_block"], "block-a")
        self.assertEqual(view["graph_view"]["total_xrefs"], 2)
        self.assertEqual(by_id["block-a"]["outgoing_xref_count"], 1)
        self.assertEqual(by_id["block-b"]["incoming_xref_count"], 1)
        self.assertEqual(by_id["block-a"]["xref_kinds"], ["string"])
        self.assertEqual(by_id["block-a"]["xrefs"][0]["symbol_offset"], 4)
        self.assertEqual(by_id["block-a"]["xrefs"][0]["encoding"], "ascii")
        self.assertEqual(document["basic_blocks"][0].get("xref_count"), None)

        rendered = render_code_flow_html(
            document,
            nonce="fixed",
            cross_references=xrefs,
            selected_address=0x1004,
        )
        self.assertIn("twilight://cfg/address/", rendered)
        self.assertIn("Correct flag", rendered)
        self.assertIn("CTF Workspace에서 열기", rendered)

    def test_xref_symbol_is_script_safe_and_bounded(self):
        marker = "</script><img src=x>" + "A" * 800
        document = {
            "basic_blocks": [{
                "id": "block-a",
                "start": 0x1000,
                "end": 0x1010,
                "instruction_count": 1,
                "terminator": "return",
            }],
            "edges": [],
        }
        view = build_code_flow_view(
            document,
            cross_references={"records": [{
                "source": 0x1000,
                "target": 0x2000,
                "kind": "string",
                "symbol": marker,
                "resolved": True,
            }]},
        )
        rendered = render_code_flow_html(view, nonce="fixed")

        self.assertEqual(len(view["xref_rows"][0]["symbol"]), 512)
        self.assertEqual(rendered.count("</script>"), 1)
        self.assertNotIn("<img src=x>", rendered)
        self.assertIn("\\u003c/script\\u003e", rendered)


if __name__ == "__main__":
    unittest.main()
