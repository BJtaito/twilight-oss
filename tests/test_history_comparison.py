import unittest

from twilight.history_comparison import (
    build_history_comparison,
    extract_target_sha256,
    no_baseline_comparison,
)


SHA_A = "a" * 64
SHA_B = "b" * 64


def _result(*, sha256=SHA_A, sysmon="completed", include_new=False):
    static_findings = [
        {
            "id": "packed", "title": "Packed candidate", "severity": "medium",
            "confidence": "medium", "fact": "entropy", "interpretation": "review",
            "uncertainty": "candidate", "evidence_ids": [],
        }
    ]
    events = [
        {
            "source": "sysmon", "category": "dns", "action": "dns_query",
            "target": "old.example", "process": "sample.exe",
        },
        {
            "source": "sysmon", "category": "file", "action": "file_created",
            "target": r"C:\\Temp\\old.dll", "process": "sample.exe",
        },
    ]
    findings = [
        {
            "id": "dynamic-0001", "rule_id": "module.unsigned_user_path",
            "title": "Unsigned module", "severity": "medium", "confidence": "high",
            "technique_id": "", "technique_name": "", "process": "sample.exe",
            "target": r"C:\\Temp\\old.dll", "source": "sysmon",
        }
    ]
    if include_new:
        static_findings.append(
            {
                "id": "anti-debug", "title": "Anti-debug candidate", "severity": "high",
                "confidence": "medium", "fact": "api", "interpretation": "review",
                "uncertainty": "candidate", "evidence_ids": [],
            }
        )
        events.extend(
            [
                {
                    "source": "sysmon", "category": "dns", "action": "dns_query",
                    "target": "new.example", "process": "sample.exe",
                },
                {
                    "source": "sysmon", "category": "registry", "action": "value_set",
                    "target": r"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Demo",
                    "process": "sample.exe",
                },
            ]
        )
        findings.append(
            {
                "id": "dynamic-0002", "rule_id": "persistence.run_key",
                "title": "Run key", "severity": "high", "confidence": "high",
                "technique_id": "T1547.001", "technique_name": "Run Keys",
                "process": "sample.exe",
                "target": r"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Demo",
                "source": "sysmon",
            }
        )
    return {
        "schema_version": "1.8",
        "primary": {
            "schema_version": "1.0", "analysis_id": "current" if include_new else "base",
            "target_path": "sample.exe", "target_name": "sample.exe",
            "scanner_backend": "python-fallback",
            "classification": {"family": "executable", "kind": "pe64"},
            "evidence": [{"id": "file.sha256", "value": sha256}],
            "findings": static_findings,
            "dynamic_analysis": {
                "status": "completed", "sysmon": {"status": sysmon},
                "events": events,
                "behavior_analysis": {
                    "findings": findings,
                    "technique_counts": {"T1547.001": 1} if include_new else {},
                },
            },
        },
        "plugin_results": [{"plugin_id": "mandiant.capa"}],
        "network_evidence": [],
    }


class HistoryComparisonTests(unittest.TestCase):
    def test_same_digest_diff_prioritizes_new_high_severity_observations(self):
        baseline = {
            "id": "history-base", "created_at": "2026-07-01T00:00:00+00:00",
            "status": "completed", "result": _result(),
        }
        comparison = build_history_comparison(
            baseline, _result(include_new=True), target_sha256=SHA_A
        )
        self.assertEqual(comparison["status"], "compared")
        self.assertEqual(comparison["confidence"], "high")
        self.assertEqual(comparison["baseline"]["history_id"], "history-base")
        self.assertEqual(comparison["categories"]["static_findings"]["added_count"], 1)
        self.assertEqual(comparison["categories"]["domains"]["added_count"], 1)
        self.assertEqual(comparison["categories"]["registry"]["added_count"], 1)
        self.assertGreaterEqual(comparison["counts"]["high_priority_added"], 2)
        self.assertEqual(comparison["priority"][0]["severity"], "high")
        self.assertIn("재관찰되지", " ".join(comparison["limitations"]))

    def test_collector_scope_change_lowers_confidence(self):
        baseline = {
            "id": "history-base", "created_at": "before", "status": "completed",
            "result": _result(sysmon="completed"),
        }
        current = _result(sysmon="fallback")
        current["primary"]["dynamic_analysis"]["events"][0]["source"] = "snapshot"
        comparison = build_history_comparison(
            baseline, current, target_sha256=SHA_A
        )
        self.assertEqual(comparison["confidence"], "low")
        self.assertFalse(comparison["collection_compatibility"]["comparable"])
        fields = {
            row["field"] for row in comparison["collection_compatibility"]["differences"]
        }
        self.assertIn("sysmon_status", fields)
        self.assertIn("event_sources", fields)

    def test_vm_agent_and_agent_digest_are_collection_scope(self):
        baseline = {
            "id": "history-base",
            "created_at": "before",
            "status": "completed",
            "result": _result(),
        }
        current = _result()
        dynamic = current["primary"]["dynamic_analysis"]
        dynamic["backend"] = "vm-agent-etw"
        dynamic["sysmon"] = {"status": "not_requested"}
        dynamic["etw"] = {"status": "completed"}
        dynamic["profile"] = {
            "adapter_sha256": "c" * 64,
            "agent_sha256": "d" * 64,
        }
        dynamic["dynamic_anti_debugging"] = {
            "status": "completed",
            "observer": "guest-anti-debug-observer",
            "findings": [
                {
                    "id": "dynamic-anti-debug-001",
                    "family": "debugger-presence",
                    "technique_id": "T1622",
                    "technique_name": "Debugger Evasion",
                    "confidence": "medium",
                    "observation_count": 1,
                }
            ],
        }
        dynamic["events"][0]["source"] = "vm-agent-etw"
        comparison = build_history_comparison(
            baseline,
            current,
            target_sha256=SHA_A,
        )
        fields = {
            row["field"]
            for row in comparison["collection_compatibility"]["differences"]
        }
        self.assertEqual(comparison["confidence"], "low")
        self.assertIn("dynamic_backend", fields)
        self.assertIn("etw_status", fields)
        self.assertIn("vm_agent_digest", fields)
        self.assertIn("anti_debug_observer_status", fields)
        self.assertEqual(
            comparison["categories"]["dynamic_findings"]["added_count"],
            1,
        )

    def test_different_digest_is_rejected(self):
        baseline = {
            "id": "history-base", "created_at": "before", "status": "completed",
            "result": _result(sha256=SHA_B),
        }
        with self.assertRaisesRegex(ValueError, "same SHA-256"):
            build_history_comparison(baseline, _result(), target_sha256=SHA_A)

    def test_no_baseline_distinguishes_first_file_run_from_missing_digest(self):
        first = no_baseline_comparison(_result(), SHA_A)
        unavailable = no_baseline_comparison({"analysis_id": "web"}, "")
        self.assertEqual(first["status"], "no_baseline")
        self.assertEqual(unavailable["status"], "unavailable")
        self.assertEqual(extract_target_sha256(_result()), SHA_A)


if __name__ == "__main__":
    unittest.main()
