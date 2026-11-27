import json
import tempfile
import unittest
from pathlib import Path

from twilight.application import AnalysisRequest
from twilight.history import HistoryStore
from twilight.recovery import build_failure_record


class HistoryRecoveryTests(unittest.TestCase):
    def test_terminal_history_preserves_request_stage_and_recovery_actions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request = AnalysisRequest(
                target=str(root / "missing.bin"),
                workspace=root,
                decompile_with_ghidra=True,
                plugin_ids=("mandiant.capa",),
            )
            failure = build_failure_record(
                status="failed",
                summary="cannot find the file",
                error_type="FileNotFoundError",
                stage="분석 대상을 확인하는 중",
                progress_percent=5,
            )

            entry = HistoryStore(root).record_terminal(
                request,
                status="failed",
                summary="cannot find the file",
                failure=failure,
            )
            document = json.loads(entry.path.read_text(encoding="utf-8"))

            self.assertEqual(document["status"], "failed")
            self.assertEqual(document["failure"]["category"], "target_missing")
            self.assertEqual(
                document["failure"]["stage"], "분석 대상을 확인하는 중"
            )
            self.assertEqual(document["failure"]["progress_percent"], 5)
            self.assertTrue(document["failure"]["actions"])
            self.assertTrue(document["request"]["decompile_with_ghidra"])
            self.assertEqual(
                document["request"]["plugin_ids"], ["mandiant.capa"]
            )
            self.assertFalse(document["request"]["approve_network"])
            policy = document["request"]["analysis_policy"]
            self.assertEqual(policy["name"], "Ad-hoc")
            self.assertEqual(
                document["request"]["policy_digest"],
                policy["policy_digest"],
            )
            self.assertEqual(
                document["request"]["run_configuration_digest"],
                policy["run_configuration_digest"],
            )
            self.assertTrue(
                document["request"]["replay_requires_fresh_approval"]
            )
            self.assertFalse(
                policy["run_authorizations"]["approve_network"]
            )

    def test_legacy_terminal_record_gets_a_recovery_document(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = HistoryStore(root).record_terminal(
                AnalysisRequest(target="sample.bin", workspace=root),
                status="cancelled",
                summary="사용자 요청으로 분석을 취소했습니다.",
            )
            document = json.loads(entry.path.read_text(encoding="utf-8"))

            self.assertEqual(document["failure"]["category"], "cancelled")
            self.assertTrue(document["failure"]["retryable"])


if __name__ == "__main__":
    unittest.main()
