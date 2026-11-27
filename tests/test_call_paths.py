import unittest
from types import SimpleNamespace

from twilight.reverse_graph import (
    CallGraph, CallGraphEdge, CallGraphNode, build_call_graph, trace_call_path,
)


def graph(edges=(), *, nodes=(1, 2, 3, 4), truncated=False):
    return CallGraph(
        tuple(CallGraphNode(n, f"f{n}", "", 0) for n in nodes),
        tuple(CallGraphEdge(*edge) for edge in edges),
        truncated,
    )


class CallPathTests(unittest.TestCase):
    def test_shortest_path_keeps_one_real_call_site_per_hop(self):
        value = graph((
            (1, 2, None, "ghidra-call", False),
            (1, 2, 0x12, "call", True),
            (1, 2, 0x11, "call", False),
            (2, 3, 0x23, "call", False),
            (1, 4, 0x14, "call", False),
            (4, 2, 0x42, "call", False),
        ))
        result = trace_call_path(value, 1, 3)
        self.assertEqual(result.status, "found")
        self.assertEqual(result.path, (1, 2, 3))
        self.assertEqual([edge.call_site for edge in result.hops], [0x11, 0x23])
        self.assertFalse(result.to_dict()["boundary"]["runtime_reachability_proven"])
        self.assertFalse(result.to_dict()["boundary"]["argument_or_return_flow_proven"])

    def test_depth_counts_edges_and_does_not_claim_a_missing_path(self):
        value = graph(((1, 2, 0x12, "call", False), (2, 3, 0x23, "call", False)))
        limited = trace_call_path(value, 1, 3, max_depth=1)
        self.assertEqual(limited.status, "incomplete")
        self.assertTrue(limited.truncated)
        self.assertEqual(value.shortest_path(1, 3, max_depth=1), ())
        self.assertEqual(value.shortest_path(1, 3, max_depth=2), (1, 2, 3))

    def test_visited_budget_is_explicit(self):
        value = graph(((1, 2, 0x12, "call", False), (1, 3, 0x13, "call", False),
                       (2, 4, 0x24, "call", False)))
        result = trace_call_path(value, 1, 4, max_visited=2)
        self.assertEqual(result.status, "incomplete")
        self.assertLessEqual(result.visited_count, 2)
        self.assertTrue(any("visited" in reason for reason in result.reasons))

    def test_cycles_terminate_and_disconnected_target_is_not_found_in_this_graph(self):
        value = graph(((1, 2, 0x12, "call", False), (2, 1, 0x21, "call", False)))
        result = trace_call_path(value, 1, 4)
        self.assertEqual(result.status, "not_found")
        self.assertFalse(result.truncated)
        self.assertEqual(result.visited_count, 2)

    def test_truncated_graph_negative_is_incomplete_but_observed_path_survives(self):
        value = graph(((1, 2, 0x12, "call", False),), truncated=True)
        self.assertEqual(trace_call_path(value, 1, 4).status, "incomplete")
        found = trace_call_path(value, 1, 2)
        self.assertEqual(found.status, "found")
        self.assertTrue(found.truncated)

    def test_known_self_path_is_zero_hops_and_unknown_self_is_not_fabricated(self):
        self.assertEqual(trace_call_path(graph(), 1, 1, max_depth=0).path, (1,))
        self.assertEqual(trace_call_path(graph(), 8, 8).status, "unknown_function")
        self.assertEqual(graph().shortest_path(8, 8), ())
        self.assertEqual(trace_call_path(graph(((1, 2, None, "ghidra-call", False),)),
                                         1, 2, max_depth=0).status, "incomplete")

    def test_function_hint_has_no_invented_call_site(self):
        result = trace_call_path(graph(((1, 2, None, "ghidra-call", False),)), 1, 2)
        self.assertIsNone(result.hops[0].call_site)

    def test_bad_addresses_and_budgets_are_rejected(self):
        for source, target, kwargs in (
            (True, 2, {}), (-1, 2, {}), (1, 1 << 64, {}),
            (1, 2, {"max_depth": True}), (1, 2, {"max_depth": 33}),
            (1, 2, {"max_visited": 0}), (1, 2, {"max_visited": 10001}),
        ):
            with self.subTest(source=source, target=target, kwargs=kwargs):
                with self.assertRaises(ValueError):
                    trace_call_path(graph(), source, target, **kwargs)

    def test_rich_export_truncation_reaches_path_status(self):
        workspace = SimpleNamespace(functions=(
            SimpleNamespace(address=1, references=(), rich_truncated=True),
            SimpleNamespace(address=2, references=()),
        ))
        result = trace_call_path(build_call_graph(workspace), 1, 2)
        self.assertEqual(result.status, "incomplete")

    def test_caller_callee_indexes_match_a_linear_scan(self):
        # The precomputed indexes must return exactly what an edge scan would,
        # in the same order, so the optimization is behaviour-preserving.
        edges = (
            (1, 2, 0x12, "call", False),
            (3, 2, 0x32, "call", False),
            (1, 4, 0x14, "call", True),
            (2, 3, None, "ghidra-call", False),
        )
        value = graph(edges)
        for address in (1, 2, 3, 4):
            self.assertEqual(
                value.callers(address),
                tuple(e for e in value.edges if e.target == address),
            )
            self.assertEqual(
                value.callees(address),
                tuple(e for e in value.edges if e.source == address),
            )
        self.assertEqual(value.callers(99), ())

    def test_cached_indexes_do_not_affect_graph_equality(self):
        edges = ((1, 2, 0x12, "call", False), (2, 3, 0x23, "call", False))
        self.assertEqual(graph(edges), graph(edges))

    def test_repeated_traces_are_stable(self):
        # Reusing a shared adjacency index must not mutate it between calls.
        value = graph((
            (1, 2, 0x12, "call", False),
            (1, 2, 0x11, "call", False),
            (2, 3, 0x23, "call", False),
        ))
        first = trace_call_path(value, 1, 3)
        second = trace_call_path(value, 1, 3)
        self.assertEqual(first.path, second.path)
        self.assertEqual(
            [e.call_site for e in first.hops],
            [e.call_site for e in second.hops],
        )


if __name__ == "__main__":
    unittest.main()
