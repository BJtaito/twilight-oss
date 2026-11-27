import unittest

from twilight.function_roles import analyze_function_roles, apply_function_roles


class FunctionRoleTests(unittest.TestCase):
    def test_combines_api_and_string_evidence_inside_pdata_range(self):
        flow = {
            "function_candidates": [
                {"address": 0x1000, "end": 0x1100, "name": "sub_1000"},
                {"address": 0x2000, "end": None, "name": "sub_2000"},
            ]
        }
        xrefs = {
            "records": [
                {"source": 0x1010, "target": 0x3000, "kind": "import", "symbol": "WINHTTP.dll!WinHttpOpen"},
                {"source": 0x1020, "target": 0x4000, "kind": "string", "symbol": "https://example.test"},
                {"source": 0x2010, "target": 0x5000, "kind": "import", "symbol": "KERNEL32.dll!CreateFileW"},
            ]
        }
        insights = {
            "insights": [
                {"address": 0x4000, "category": "url", "value": "https://example.test"}
            ]
        }

        result = analyze_function_roles(flow, xrefs, insights)
        apply_function_roles(flow, result)

        self.assertEqual(len(result.roles), 1)
        self.assertEqual(result.roles[0].role, "network_activity")
        self.assertEqual(result.roles[0].confidence, "medium")
        self.assertEqual(flow["function_candidates"][0]["recommended_name"], "network_activity_candidate_1000")
        self.assertNotIn("recommended_name", flow["function_candidates"][1])

    def test_high_confidence_requires_multiple_strong_signals(self):
        flow = {"function_candidates": [{"address": 1, "end": 100}]}
        xrefs = {"records": [
            {"source": 2, "kind": "import", "symbol": "ADVAPI32.dll!RegOpenKeyExW"},
            {"source": 3, "kind": "import", "symbol": "ADVAPI32.dll!RegSetValueExW"},
        ]}
        result = analyze_function_roles(flow, xrefs, {})
        self.assertEqual(result.roles[0].role, "registry_access")
        self.assertEqual(result.roles[0].confidence, "high")

    def test_unknown_evidence_does_not_force_a_role(self):
        result = analyze_function_roles(
            {"function_candidates": [{"address": 1, "end": 10}]},
            {"records": [{"source": 2, "kind": "import", "symbol": "KERNEL32.dll!GetLastError"}]},
            {},
        )
        self.assertEqual(result.roles, ())


if __name__ == "__main__":
    unittest.main()
