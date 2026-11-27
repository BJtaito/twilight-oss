import unittest

from twilight.web.surface import build_surface_map


class WebSurfaceMapTests(unittest.TestCase):
    def test_nuclei_matches_are_attached_to_same_origin_endpoints(self):
        surface = build_surface_map(
            "https://example.test/",
            [
                [
                    {
                        "matched-at": "https://example.test/api/upload?id=7#fragment",
                        "method": "POST",
                        "template-id": "unsafe-upload",
                        "matcher-name": "extension-bypass",
                        "info": {
                            "name": "Unrestricted file upload",
                            "severity": "critical",
                            "classification": {
                                "cvss-score": 9.1,
                                "cwe-id": ["CWE-434"],
                                "cve-id": ["CVE-2099-0001"],
                            },
                        },
                    }
                ]
            ],
        )
        self.assertEqual(len(surface.nodes), 2)
        self.assertEqual(len(surface.edges), 1)
        self.assertEqual(len(surface.findings), 1)
        finding = surface.findings[0]
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.score, 9.1)
        self.assertEqual(finding.cwe_ids, ("CWE-434",))
        endpoint = next(node for node in surface.nodes if node.id == finding.node_id)
        self.assertEqual(endpoint.method, "POST")
        self.assertNotIn("fragment", endpoint.url)

    def test_cross_origin_plugin_records_are_not_added(self):
        surface = build_surface_map(
            "https://example.test/app",
            [[{"matched-at": "https://outside.test/leak", "info": {"severity": "high"}}]],
        )
        self.assertEqual(len(surface.nodes), 1)
        self.assertEqual(surface.findings, [])

    def test_invalid_cvss_and_severity_are_not_presented_as_authoritative(self):
        surface = build_surface_map(
            "https://example.test/",
            [
                [
                    {
                        "url": "https://example.test/check",
                        "template-id": "custom",
                        "info": {
                            "severity": "severe",
                            "classification": {"cvss-score": 12},
                        },
                    }
                ]
            ],
        )
        self.assertEqual(surface.findings[0].severity, "unknown")
        self.assertIsNone(surface.findings[0].score)


if __name__ == "__main__":
    unittest.main()
