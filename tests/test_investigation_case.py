import json
import tempfile
import unittest
from pathlib import Path

from twilight.investigation_case import (
    add_analysis_to_case,
    build_case_dashboard,
    case_summary,
    load_case,
)
from twilight.models import AnalysisResult, Classification
from twilight.network_correlation import correlate_network_outputs
from twilight.pipeline import IntegratedAnalysisResult


def _result(analysis_id, target, domain, alert="", severity=None):
    row = {"timestamp": 1, "src_ip": "a", "src_port": 1, "dest_ip": "b",
           "dest_port": 443, "proto": "TCP", "event_type": "alert" if alert else "tls",
           "tls": {"sni": domain}}
    if alert:
        row["alert"] = {"signature": alert, "severity": severity}
    evidence = correlate_network_outputs((("suricata", [row]),))
    primary = AnalysisResult("1.0", analysis_id, str(target), Path(target).name, "s", "f", "done",
                             Classification("network-capture", "pcap"), "test", [], [], [], [])
    primary.analysis_policy = {
        "name": "Offline PCAP",
        "policy_digest": "c" * 64,
        "run_configuration_digest": "d" * 64,
        "replay_requires_fresh_approval": True,
    }
    return IntegratedAnalysisResult("1.5", primary, [], "done", network_evidence=evidence)


def _snapshot(analysis_id, domains, alerts, score):
    return {
        "analysis_id": analysis_id,
        "added_at": f"time-{analysis_id}",
        "target": {
            "name": f"{analysis_id}.pcap",
            "path": f"/{analysis_id}.pcap",
            "sha256": "a" * 64,
        },
        "network_evidence": [
            {
                "domains": domains,
                "alerts": alerts,
                "risk_score": score,
            }
        ],
    }


class InvestigationCaseTests(unittest.TestCase):
    def test_case_preserves_snapshots_hash_and_comparison(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); capture = root / "sample.pcap"; capture.write_bytes(b"pcap")
            case_path = root / "incident.json"
            add_analysis_to_case(case_path, _result("one", capture, "old.test", "candidate", 2), case_name="Incident")
            document = add_analysis_to_case(case_path, _result("two", capture, "new.test", "candidate", 1))
            self.assertEqual(document["name"], "Incident")
            self.assertEqual(len(document["analyses"]), 2)
            self.assertEqual(len(document["analyses"][0]["target"]["sha256"]), 64)
            comparison = document["analyses"][1]["comparison_to_previous"]
            self.assertEqual(comparison["new_domains"], ["new.test"])
            self.assertEqual(comparison["removed_domains"], ["old.test"])
            self.assertGreater(comparison["risk_delta"], 0)
            self.assertIn("indicators", document["analyses"][1])
            self.assertEqual(
                document["analyses"][1]["indicators"]["domains"][0]["value"],
                "new.test",
            )
            self.assertEqual(len(document["analyses"][1]["artifacts"]), 1)
            self.assertEqual(
                document["analyses"][1]["artifacts"][0]["kind"], "target"
            )
            self.assertEqual(
                document["analyses"][1]["artifacts"][0]["recorded_sha256"],
                document["analyses"][1]["target"]["sha256"],
            )
            self.assertEqual(
                document["analyses"][1]["analysis_policy"]["name"],
                "Offline PCAP",
            )
            self.assertTrue(
                document["analyses"][1]["analysis_policy"][
                    "replay_requires_fresh_approval"
                ]
            )
            self.assertFalse((root / "incident.json.tmp").exists())

    def test_duplicate_analysis_is_rejected_without_changing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "case.json"
            result = _result("same", Path(directory) / "missing.pcap", "same.test")
            add_analysis_to_case(path, result)
            before = path.read_bytes()
            with self.assertRaisesRegex(ValueError, "already exists"):
                add_analysis_to_case(path, result)
            self.assertEqual(path.read_bytes(), before)

    def test_summary_unions_case_evidence(self):
        document = {"name": "x", "analyses": [
            {"network_evidence": [{"domains": ["a.test"], "alerts": [], "risk_score": 0}]},
            {"network_evidence": [{"domains": ["b.test"], "alerts": ["rule"], "risk_score": 40}]},
        ]}
        self.assertEqual(case_summary(document), {"name": "x", "analysis_count": 2,
                         "domains": ["a.test", "b.test"], "alerts": ["rule"], "max_risk": 40})

    def test_invalid_case_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"; path.write_text(json.dumps([]), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid"):
                load_case(path)

    def test_dashboard_compares_risk_and_observations_without_mutating_case(self):
        document = {
            "schema_version": "1.0",
            "name": "Incident 42",
            "created_at": "start",
            "updated_at": "finish",
            "analyses": [
                _snapshot("one", ["common.test", "old.test"], ["old-rule"], 30),
                _snapshot("two", ["common.test", "new.test"], ["old-rule", "new-rule"], 75),
                _snapshot("three", ["common.test", "new.test"], ["new-rule"], 50),
            ],
        }
        before = json.dumps(document, sort_keys=True)

        dashboard = build_case_dashboard(document)

        self.assertEqual(json.dumps(document, sort_keys=True), before)
        self.assertEqual(dashboard["schema_version"], "1.2")
        self.assertEqual(dashboard["summary"]["analysis_count"], 3)
        self.assertEqual(dashboard["summary"]["max_risk"], 75)
        self.assertEqual(dashboard["summary"]["latest_max_risk"], 50)
        self.assertEqual(dashboard["summary"]["latest_risk_delta"], -25)
        self.assertEqual(dashboard["analyses"][1]["new_domains"], ["new.test"])
        self.assertEqual(dashboard["analyses"][1]["removed_domains"], ["old.test"])
        self.assertEqual(dashboard["analyses"][2]["removed_alerts"], ["old-rule"])
        self.assertEqual(dashboard["analyses"][1]["risk_levels"]["high"], 1)
        domains = {row["value"]: row for row in dashboard["domains"]}
        self.assertEqual(domains["common.test"]["state"], "persistent")
        self.assertEqual(domains["new.test"]["state"], "recurring")
        self.assertEqual(domains["old.test"]["state"], "historical")
        self.assertTrue(domains["new.test"]["present_in_latest"])
        self.assertEqual(dashboard["summary"]["correlation_link_count"], 3)
        self.assertEqual(dashboard["summary"]["strong_correlation_count"], 3)
        self.assertEqual(dashboard["correlation"]["edges"][0]["score"], 100)
        self.assertEqual(dashboard["progression"]["counts"]["steps"], 3)
        self.assertEqual(
            dashboard["summary"]["progression_change_count"],
            dashboard["progression"]["counts"]["changes"],
        )
        self.assertEqual(
            dashboard["summary"]["pivot_count"],
            dashboard["progression"]["counts"]["pivots"],
        )

    def test_dashboard_handles_empty_case_and_rejects_unknown_schema(self):
        empty = {"schema_version": "1.0", "name": "Empty", "analyses": []}
        dashboard = build_case_dashboard(empty)
        self.assertEqual(dashboard["summary"]["analysis_count"], 0)
        self.assertEqual(dashboard["domains"], [])
        with self.assertRaisesRegex(ValueError, "unsupported"):
            build_case_dashboard({"schema_version": "2.0", "analyses": []})


if __name__ == "__main__":
    unittest.main()
