import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from twilight.case_report import (
    build_case_handoff_document,
    render_case_handoff_report,
    write_case_handoff_json,
    write_case_handoff_report,
)


def _snapshot(analysis_id, domain, sha256, risk):
    return {
        "analysis_id": analysis_id,
        "added_at": f"time-{analysis_id}",
        "target": {
            "name": f"{analysis_id}<unsafe>.pcap",
            "path": f"C:/evidence/{analysis_id}.pcap",
            "sha256": sha256,
        },
        "network_evidence": [
            {
                "domains": [domain],
                "alerts": ["candidate & review"],
                "risk_score": risk,
            }
        ],
        "indicators": {
            "sha256": [{"value": sha256, "sources": ["quick-triage"]}],
            "domains": [{"value": domain, "sources": ["sysmon-dns"]}],
            "ips": [],
            "files": [],
            "registry": [],
            "attack_techniques": [],
        },
    }


def _case():
    return {
        "schema_version": "1.0",
        "name": "Incident <script>",
        "created_at": "start",
        "updated_at": "finish",
        "analyses": [
            _snapshot("one", "shared.example", "a" * 64, 20),
            _snapshot("two", "shared.example", "b" * 64, 70),
        ],
    }


class CaseReportTests(unittest.TestCase):
    def test_document_preserves_case_and_computed_investigation_scope(self):
        source = _case()
        before = copy.deepcopy(source)

        report = build_case_handoff_document(
            source, generated_at="2026-01-01T00:00:00+00:00"
        )

        self.assertEqual(report["document_type"], "twilight-case-handoff-report")
        self.assertEqual(report["generated_at"], "2026-01-01T00:00:00+00:00")
        self.assertEqual(report["scope"]["analysis_count"], 2)
        self.assertEqual(report["scope"]["evidence_link_count"], 1)
        self.assertEqual(report["scope"]["pivot_count"], 1)
        self.assertEqual(report["scope"]["integrity_reference_count"], 2)
        self.assertEqual(
            report["scope"]["integrity_missing_count"]
            + report["scope"]["integrity_unverifiable_count"],
            2,
        )
        self.assertEqual(
            report["integrity"]["document_type"],
            "twilight-case-integrity-report",
        )
        self.assertEqual(report["case_evidence"], source)
        self.assertIsNot(report["case_evidence"], source)
        self.assertEqual(source, before)

    def test_source_digest_covers_exact_case_json_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "incident.twilight-case.json"
            payload = json.dumps(_case(), ensure_ascii=False, indent=2).encode("utf-8")
            source.write_bytes(payload)

            report = build_case_handoff_document(
                _case(), source_path=source, generated_at="fixed"
            )

        self.assertEqual(
            report["source_case"]["sha256"], hashlib.sha256(payload).hexdigest()
        )
        self.assertEqual(report["source_case"]["size_bytes"], len(payload))
        self.assertEqual(report["source_case"]["hash_scope"], "exact-case-json-bytes")
        self.assertIn("사건 JSON 원본 바이트", report["integrity_notice"])

    def test_html_is_standalone_escaped_and_keeps_interpretation_boundary(self):
        report = render_case_handoff_report(_case(), generated_at="fixed")

        self.assertIn("Content-Security-Policy", report)
        self.assertNotIn("<script", report.lower())
        self.assertIn("Incident &lt;script&gt;", report)
        self.assertIn("one&lt;unsafe&gt;.pcap", report)
        self.assertIn("candidate &amp; review", report)
        self.assertIn("Evidence Links", report)
        self.assertIn("Pivot Queue", report)
        self.assertIn("Case Integrity", report)
        self.assertIn("안전성·진위·연속 보관", report)
        self.assertIn("악성·침해·동일 행위자", report)

    def test_writers_add_suffix_and_replace_atomically(self):
        with tempfile.TemporaryDirectory() as directory:
            html_path = write_case_handoff_report(
                _case(), Path(directory) / "handoff"
            )
            json_path = write_case_handoff_json(
                _case(), Path(directory) / "handoff-evidence"
            )

            self.assertEqual(html_path.suffix, ".html")
            self.assertEqual(json_path.suffix, ".json")
            self.assertTrue(
                html_path.read_text(encoding="utf-8").startswith("<!doctype html>")
            )
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["document_type"], "twilight-case-handoff-report")
            self.assertFalse(html_path.with_name(html_path.name + ".tmp").exists())
            self.assertFalse(json_path.with_name(json_path.name + ".tmp").exists())

    def test_legacy_case_without_indicator_cache_remains_exportable(self):
        legacy = {
            "schema_version": "1.0",
            "name": "Legacy",
            "analyses": [
                {
                    "analysis_id": "one",
                    "added_at": "first",
                    "target": {"path": "one.pcap", "sha256": "a" * 64},
                    "network_evidence": [
                        {
                            "domains": ["legacy.example"],
                            "source": "10.0.0.2",
                            "destination": "8.8.8.8",
                            "alerts": [],
                            "risk_score": 10,
                        }
                    ],
                }
            ],
        }

        report = build_case_handoff_document(legacy, generated_at="fixed")

        self.assertEqual(report["scope"]["analysis_count"], 1)
        self.assertEqual(
            report["dashboard"]["progression"]["steps"][0]["analysis_id"], "one"
        )

    def test_unknown_schema_and_missing_source_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "unsupported"):
            build_case_handoff_document(
                {"schema_version": "2.0", "analyses": []}, generated_at="fixed"
            )
        with self.assertRaises(FileNotFoundError):
            build_case_handoff_document(
                _case(), source_path="missing-case.json", generated_at="fixed"
            )

    def test_source_changed_after_load_is_rejected_before_export(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "case.json"
            source.write_text(json.dumps(_case()), encoding="utf-8")
            loaded = json.loads(source.read_text(encoding="utf-8"))
            changed = _case()
            changed["name"] = "Changed elsewhere"
            source.write_text(json.dumps(changed), encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "changed after"):
                build_case_handoff_document(
                    loaded, source_path=source, generated_at="fixed"
                )


if __name__ == "__main__":
    unittest.main()
