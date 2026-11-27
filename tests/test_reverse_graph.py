import unittest

from twilight.reverse_graph import build_call_graph, call_rows
from twilight.reverse_workspace import build_reverse_workspace


class ReverseGraphTests(unittest.TestCase):
    def test_graph_keeps_call_sites_and_finds_bounded_path(self):
        primary = {
            "disassembly": {
                "entry_point": 0x1000,
                "instructions": [
                    _instruction(0x1000, 0x2000),
                    _instruction(0x2000, 0x3000),
                    _instruction(0x3000, None),
                ],
            },
            "control_flow": {
                "function_candidates": [
                    {"address": 0x1000, "end": 0x1010, "name": "a"},
                    {"address": 0x2000, "end": 0x2010, "name": "b"},
                    {"address": 0x3000, "end": 0x3010, "name": "c"},
                ]
            },
            "cross_references": {
                "records": [
                    {"source": 0x1000, "target": 0x2000, "kind": "function"},
                    {"source": 0x2000, "target": 0x3000, "kind": "function"},
                ]
            },
        }
        workspace = build_reverse_workspace(primary)
        graph = build_call_graph(workspace)

        self.assertEqual(graph.shortest_path(0x1000, 0x3000), (0x1000, 0x2000, 0x3000))
        rows = call_rows(graph, 0x2000, workspace.functions)
        self.assertEqual({row["direction"] for row in rows}, {"caller", "callee"})
        self.assertEqual(graph.callers(0x2000)[0].call_site, 0x1000)


def _instruction(address, target):
    return {
        "address": address,
        "size": 1,
        "bytes_hex": "90",
        "mnemonic": "call" if target is not None else "ret",
        "operands": f"0x{target:x}" if target is not None else "",
        "flow": "call" if target is not None else "return",
        "target_address": target,
    }


if __name__ == "__main__":
    unittest.main()
