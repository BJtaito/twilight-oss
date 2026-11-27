import json
import tempfile
import unittest
from pathlib import Path

from twilight.application import AnalysisRequest
from twilight.history import HistoryStore
from twilight.models import AnalysisResult, Classification, Evidence
from twilight.pipeline import AnalysisExecutionActivity, IntegratedAnalysisResult
from twilight.recovery import build_recovery_report


class _Result:
    summary = "분석 요약"

    def to_dict(self):
        return {"schema_version": "1.0", "value": "result"}


class HistoryStoreTests(unittest.TestCase):
    def test_success_is_recorded_atomically_and_listed(self):
        with tempfile.TemporaryDirectory() as directory:
            request = AnalysisRequest(
                "sample.exe",
                workspace=Path(directory),
                verify_authenticode_offline=True,
                approve_authenticode_trust=True,
                check_authenticode_revocation_online=True,
                approve_authenticode_network=True,
                dynamic_sandbox=True,
                approve_dynamic_execution=True,
                dynamic_use_sysmon=True,
                accept_sysmon_eula=True,
            )
            store = HistoryStore(directory)
            written = store.record_success(request, _Result())
            entries = store.list()
            document = store.load(entries[0])
            temporary_files = list((Path(directory) / "history").glob("*.tmp"))
        self.assertEqual(entries[0].id, written.id)
        self.assertEqual(document["status"], "completed")
        self.assertEqual(document["result"]["value"], "result")
        self.assertTrue(document["request"]["dynamic_use_sysmon"])
        self.assertTrue(document["request"]["accept_sysmon_eula"])
        self.assertTrue(
            document["request"]["verify_authenticode_offline"]
        )
        self.assertTrue(
            document["request"]["approve_authenticode_trust"]
        )
        self.assertTrue(
            document["request"]["check_authenticode_revocation_online"]
        )
        self.assertTrue(
            document["request"]["approve_authenticode_network"]
        )
        self.assertEqual(temporary_files, [])

    def test_corrupt_history_is_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            store = HistoryStore(directory)
            healthy = store.record_terminal(
                AnalysisRequest("sample.exe"), status="cancelled", summary="stopped"
            )
            invalid = {
                "broken.json": "{",
                "array.json": "[]",
                "bad-status.json": '{"status":[]}',
                "nested.json": "[" * 1200 + "0" + "]" * 1200,
            }
            for name, raw in invalid.items():
                (store.root / name).write_text(raw, encoding="utf-8")
            self.assertEqual(store.list(), [healthy])
            report = build_recovery_report(directory)
        self.assertEqual(report["workspace"]["invalid_history"], len(invalid))
        self.assertEqual(report["counts"]["cancelled"], 1)


    def test_vm_agent_request_snapshot_records_backend_but_not_replay_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory) / "vm-agent-profile.json"
            request = AnalysisRequest(
                "sample.exe",
                workspace=Path(directory),
                dynamic_vm_agent=True,
                vm_agent_profile=profile,
                approve_dynamic_execution=True,
                dynamic_anti_debug_observation=True,
                approve_dynamic_anti_debug_observation=True,
            )
            store = HistoryStore(directory)
            entry = store.record_success(request, _Result())
            document = store.load(entry)

        self.assertTrue(document["request"]["dynamic_vm_agent"])
        self.assertEqual(document["request"]["vm_agent_profile"], str(profile))
        self.assertTrue(
            document["request"]["analysis_policy"][
                "replay_requires_fresh_approval"
            ]
        )
        self.assertTrue(
            document["request"]["analysis_policy"]["run_authorizations"][
                "approve_dynamic_execution"
            ]
        )
        self.assertTrue(
            document["request"]["dynamic_anti_debug_observation"]
        )
        self.assertTrue(
            document["request"]["analysis_policy"]["run_authorizations"][
                "approve_dynamic_anti_debug_observation"
            ]
        )

    def test_terminal_status_is_restricted(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                HistoryStore(directory).record_terminal(
                    AnalysisRequest("sample.exe"), status="completed", summary="no"
                )

    def test_completed_history_restores_the_saved_analysis_not_the_latest_result(self):
        primary = AnalysisResult(
            schema_version="1.0", analysis_id="saved-id", target_path="saved.exe",
            target_name="saved.exe", started_at="start", finished_at="finish",
            summary="saved summary", classification=Classification("executable", "pe64"),
            scanner_backend="test", evidence=[], findings=[], recommendations=[], limitations=[],
            disassembly={"entry_point": 0x1000, "instructions": [{"address": 0x1000}]},
            control_flow={"function_candidates": [{"address": 0x1000, "end": 0x1010}]},
            api_hash_analysis={
                "model_version": "1.0",
                "dictionary": {"sha256": "a" * 64},
                "matches": [],
            },
            dynamic_analysis={"status": "completed", "events": [{"category": "process"}]},
        )
        integrated = IntegratedAnalysisResult(
            "1.8", primary, [], "integrated", execution_activity=AnalysisExecutionActivity(
                False, 0, 0, 0, 0, "read-only"
            )
        )
        with tempfile.TemporaryDirectory() as directory:
            store = HistoryStore(directory)
            entry = store.record_success(
                AnalysisRequest("saved.exe", workspace=Path(directory)), integrated
            )
            restored = store.restore(entry)
        self.assertEqual(restored.primary.analysis_id, "saved-id")
        self.assertEqual(restored.primary.disassembly["entry_point"], 0x1000)
        self.assertEqual(
            restored.primary.api_hash_analysis["dictionary"]["sha256"],
            "a" * 64,
        )
        self.assertEqual(restored.primary.dynamic_analysis["status"], "completed")
        self.assertEqual(restored.execution_activity.summary, "read-only")

    def test_same_sha256_uses_latest_matching_completed_run_as_baseline(self):
        def result(analysis_id: str, digest: str, finding_id: str) -> AnalysisResult:
            return AnalysisResult(
                schema_version="1.0", analysis_id=analysis_id, target_path="sample.exe",
                target_name="sample.exe", started_at="start", finished_at="finish",
                summary="summary", classification=Classification("executable", "pe64"),
                scanner_backend="test",
                evidence=[Evidence("file.sha256", "quick-triage", "SHA-256", digest)],
                findings=[], recommendations=[], limitations=[],
                dynamic_analysis={
                    "status": "completed", "sysmon": {"status": "completed"},
                    "events": [],
                    "behavior_analysis": {
                        "findings": [
                            {
                                "id": finding_id, "rule_id": finding_id,
                                "title": finding_id, "severity": "high",
                                "process": "sample.exe", "target": finding_id,
                                "source": "sysmon",
                            }
                        ],
                        "technique_counts": {},
                    },
                },
            )

        with tempfile.TemporaryDirectory() as directory:
            store = HistoryStore(directory)
            first = result("first", "a" * 64, "old")
            unrelated = result("other", "b" * 64, "different")
            current = result("current", "a" * 64, "new")
            first_entry = store.record_success(
                AnalysisRequest("first.exe", workspace=Path(directory)), first
            )
            store.record_success(
                AnalysisRequest("other.exe", workspace=Path(directory)), unrelated
            )
            (store.root / "z-invalid.json").write_text(
                "[" * 1200 + "0" + "]" * 1200, encoding="utf-8"
            )
            current_entry = store.record_success(
                AnalysisRequest("renamed.exe", workspace=Path(directory)), current
            )
            restored = store.restore(current_entry)

        comparison = restored.history_comparison
        self.assertEqual(comparison["status"], "compared")
        self.assertEqual(comparison["baseline"]["history_id"], first_entry.id)
        self.assertEqual(comparison["categories"]["dynamic_findings"]["added_count"], 1)
        self.assertEqual(current_entry.target_sha256, "a" * 64)


if __name__ == "__main__":
    unittest.main()
