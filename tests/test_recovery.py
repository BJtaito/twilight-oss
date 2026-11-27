import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from twilight.recovery import (
    build_failure_record,
    build_recovery_report,
    write_recovery_json,
)


class RecoveryTests(unittest.TestCase):
    def test_failure_categories_provide_bounded_safe_actions(self):
        permission = build_failure_record(
            status="failed",
            summary="Access is denied",
            error_type="PermissionError",
            stage="대상 읽기",
            progress_percent=9,
        )
        scope = build_failure_record(
            status="failed",
            summary="private target requires explicit approval",
            error_type="WebScopeError",
            stage="URL 범위 확인",
            progress_percent=120,
        )
        cancelled = build_failure_record(
            status="cancelled",
            summary="사용자 요청",
            stage="Plugin 실행 전",
        )

        self.assertEqual(permission["category"], "permission_denied")
        self.assertEqual(permission["progress_percent"], 9)
        self.assertTrue(permission["actions"])
        self.assertEqual(scope["category"], "scope_blocked")
        self.assertEqual(scope["progress_percent"], 100)
        self.assertEqual(cancelled["category"], "cancelled")
        self.assertTrue(cancelled["retryable"])
        self.assertEqual(len(permission["fingerprint"]), 16)

    def test_report_reads_terminal_history_and_reports_damage_without_mutation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            history = root / "history"
            history.mkdir()
            completed = {
                "id": "completed",
                "target": str(root / "done.bin"),
                "status": "completed",
                "created_at": "2026-07-28T00:00:00+00:00",
                "summary": "done",
            }
            failed = {
                "id": "failed",
                "target": str(root / "sample.bin"),
                "status": "failed",
                "created_at": "2026-07-28T00:01:00+00:00",
                "summary": "Access is denied",
                "request": {
                    "approve_network": False,
                    "plugin_ids": ["one", "two"],
                    "analysis_policy": {"name": "Safe Static"},
                    "policy_digest": "a" * 64,
                    "run_configuration_digest": "b" * 64,
                    "replay_requires_fresh_approval": True,
                },
                "failure": build_failure_record(
                    status="failed",
                    summary="Access is denied",
                    error_type="PermissionError",
                    stage="대상 읽기",
                    progress_percent=5,
                ),
            }
            cancelled = {
                "id": "cancelled",
                "target": str(root / "cancel.bin"),
                "status": "cancelled",
                "created_at": "2026-07-28T00:02:00+00:00",
                "summary": "사용자 요청으로 분석을 취소했습니다.",
            }
            for name, payload in (
                ("1.json", completed),
                ("2.json", failed),
                ("3.json", cancelled),
            ):
                (history / name).write_text(
                    json.dumps(payload), encoding="utf-8"
                )
            (history / "broken.json").write_text("{", encoding="utf-8")
            leftover = history / "interrupted.tmp"
            leftover.write_text("partial", encoding="utf-8")
            before = {
                path.name: path.read_bytes() for path in history.iterdir()
            }

            report = build_recovery_report(root)

            self.assertEqual(report["document_type"], "twilight-recovery-report")
            self.assertEqual(report["counts"]["total"], 2)
            self.assertEqual(report["counts"]["failed"], 1)
            self.assertEqual(report["counts"]["cancelled"], 1)
            self.assertEqual(report["workspace"]["invalid_history"], 1)
            self.assertEqual(
                report["workspace"]["incomplete_temporary_files"], 1
            )
            failed_entry = next(
                row for row in report["entries"] if row["status"] == "failed"
            )
            self.assertEqual(failed_entry["category"], "permission_denied")
            self.assertEqual(failed_entry["requested_options"]["plugin_count"], 2)
            self.assertEqual(
                failed_entry["requested_options"]["policy_name"],
                "Safe Static",
            )
            self.assertEqual(
                failed_entry["requested_options"]["policy_digest"],
                "a" * 64,
            )
            self.assertEqual(
                failed_entry["requested_options"]["run_configuration_digest"],
                "b" * 64,
            )
            self.assertTrue(
                failed_entry["requested_options"][
                    "replay_requires_fresh_approval"
                ]
            )
            self.assertIn("%WORKSPACE%", failed_entry["target"])
            after = {
                path.name: path.read_bytes() for path in history.iterdir()
            }
            self.assertEqual(before, after)
            self.assertEqual(
                build_recovery_report(root, limit=0)["entries"], []
            )

    def test_report_redacts_user_temp_workspace_and_url_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            history = root / "history"
            history.mkdir()
            secret_url = "https://user:password@example.test/api?token=secret#fragment"
            document = {
                "id": "network",
                "target": secret_url,
                "status": "failed",
                "created_at": "2026-07-28T00:00:00+00:00",
                "summary": (
                    f"failed at {root}/runs/one and {Path.home()}/private "
                    f"while fetching {secret_url}"
                ),
                "failure": build_failure_record(
                    status="failed",
                    summary=(
                        f"failed at {root}/runs/one and {Path.home()}/private "
                        f"while fetching {secret_url}"
                    ),
                    error_type="WebFetchError",
                    stage="HTTP 요청",
                ),
            }
            (history / "network.json").write_text(
                json.dumps(document), encoding="utf-8"
            )

            report = build_recovery_report(root)
            encoded = json.dumps(report, ensure_ascii=False)

            self.assertNotIn("password", encoded)
            self.assertNotIn("token=secret", encoded)
            self.assertNotIn(str(Path.home()), encoded)
            self.assertNotIn(str(root), encoded)
            self.assertIn("https://example.test/api", encoded)
            self.assertIn("%WORKSPACE%", encoded)
            self.assertIn("%USERPROFILE%", encoded)

    def test_writer_replaces_destination_atomically(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "exports" / "recovery.json"
            document = {"document_type": "twilight-recovery-report", "entries": []}
            saved = write_recovery_json(document, destination)

            self.assertEqual(saved, destination.resolve())
            self.assertEqual(
                json.loads(saved.read_text(encoding="utf-8")), document
            )
            self.assertFalse(destination.with_suffix(".json.tmp").exists())

    def test_temp_environment_value_is_redacted_when_present(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            history = root / "history"
            history.mkdir()
            temporary = root / "private-temp"
            document = {
                "id": "temp",
                "target": "missing.bin",
                "status": "failed",
                "created_at": "2026-07-28T00:00:00+00:00",
                "summary": f"failure in {temporary}/secret.txt",
            }
            (history / "temp.json").write_text(
                json.dumps(document), encoding="utf-8"
            )

            with patch.dict(os.environ, {"TEMP": str(temporary)}):
                report = build_recovery_report(root)

            self.assertIn("%TEMP%", report["entries"][0]["message"])


if __name__ == "__main__":
    unittest.main()
