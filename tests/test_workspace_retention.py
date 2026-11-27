import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from twilight.workspace import WorkspaceLayout
from twilight.workspace_retention import (
    PLAN_DOCUMENT_TYPE,
    RESULT_DOCUMENT_TYPE,
    RetentionPolicy,
    WorkspaceRetentionError,
    apply_retention_plan,
    build_retention_plan,
    load_retention_plan,
    write_retention_json,
)


NOW = datetime(2026, 7, 28, 12, 0, tzinfo=timezone.utc)


class WorkspaceRetentionTests(unittest.TestCase):
    def _old(self, *paths: Path, days: int = 45) -> None:
        timestamp = (NOW - timedelta(days=days)).timestamp()
        for path in paths:
            os.utime(path, (timestamp, timestamp))

    def _workspace(self, root: Path) -> dict[str, Path]:
        WorkspaceLayout(root).initialize()
        history = root / "history"
        failed = history / "failed.json"
        failed.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "id": "failed",
                    "target": "missing.bin",
                    "status": "failed",
                    "created_at": "2026-06-01T00:00:00+00:00",
                    "summary": "missing",
                }
            ),
            encoding="utf-8",
        )
        completed = history / "completed.json"
        completed.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "id": "completed",
                    "target": "sample.bin",
                    "status": "completed",
                    "created_at": "2026-06-01T00:00:00+00:00",
                    "summary": "done",
                }
            ),
            encoding="utf-8",
        )
        temporary = history / "interrupted.tmp"
        temporary.write_text("partial", encoding="utf-8")
        run = root / "runs" / "old-run"
        run.mkdir()
        run_log = run / "stdout.log"
        run_log.write_text("plugin output", encoding="utf-8")
        dynamic = root / "dynamic" / "old-session"
        dynamic.mkdir()
        event_log = dynamic / "events.jsonl"
        event_log.write_text('{"event":"process"}\n', encoding="utf-8")
        case = root / "cases" / "incident.json"
        case.write_text('{"analyses":[]}', encoding="utf-8")
        report = root / "reports" / "investigation.html"
        report.write_text("<html></html>", encoding="utf-8")
        exported = root / "exports" / "evidence.json"
        exported.write_text("{}", encoding="utf-8")
        self._old(
            failed,
            completed,
            temporary,
            run_log,
            run,
            event_log,
            dynamic,
            case,
            report,
            exported,
        )
        return {
            "failed": failed,
            "completed": completed,
            "temporary": temporary,
            "run": run,
            "dynamic": dynamic,
            "case": case,
            "report": report,
            "exported": exported,
        }

    def test_plan_is_read_only_and_protects_completed_and_user_exports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            paths = self._workspace(root)
            before = {
                path.relative_to(root).as_posix(): path.read_bytes()
                for path in root.rglob("*")
                if path.is_file()
            }

            plan = build_retention_plan(root, now=NOW)

            after = {
                path.relative_to(root).as_posix(): path.read_bytes()
                for path in root.rglob("*")
                if path.is_file()
            }
            candidates = {
                row["relative_path"]: row["kind"] for row in plan["candidates"]
            }
            self.assertEqual(plan["document_type"], PLAN_DOCUMENT_TYPE)
            self.assertEqual(len(plan["plan_digest"]), 64)
            self.assertEqual(before, after)
            self.assertEqual(
                candidates,
                {
                    "history/failed.json": "failed-history",
                    "history/interrupted.tmp": "incomplete-temporary",
                    "runs/old-run": "plugin-run",
                    "dynamic/old-session": "dynamic-session",
                },
            )
            self.assertNotIn("history/completed.json", candidates)
            self.assertTrue(paths["case"].exists())
            self.assertTrue(paths["report"].exists())
            self.assertTrue(paths["exported"].exists())
            self.assertEqual(
                plan["protected"]["roots"],
                ["fuzzing", "cases", "reports", "exports"],
            )

    def test_apply_requires_approval_and_skips_a_changed_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            paths = self._workspace(root)
            plan = build_retention_plan(root, now=NOW)
            with self.assertRaisesRegex(WorkspaceRetentionError, "approval"):
                apply_retention_plan(root, plan, approve_cleanup=False)

            paths["failed"].write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "id": "failed",
                        "target": "missing.bin",
                        "status": "failed",
                        "created_at": "2026-06-01T00:00:00+00:00",
                        "summary": "changed after preview",
                    }
                ),
                encoding="utf-8",
            )
            result = apply_retention_plan(root, plan, approve_cleanup=True)

            self.assertEqual(result["document_type"], RESULT_DOCUMENT_TYPE)
            self.assertEqual(result["counts"]["removed"], 3)
            self.assertEqual(result["counts"]["changed"], 1)
            self.assertTrue(paths["failed"].exists())
            self.assertFalse(paths["temporary"].exists())
            self.assertFalse(paths["run"].exists())
            self.assertFalse(paths["dynamic"].exists())
            self.assertTrue(paths["completed"].exists())
            self.assertTrue(paths["case"].exists())
            self.assertTrue(paths["report"].exists())
            self.assertTrue(paths["exported"].exists())

    def test_plan_round_trip_and_tampering_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            self._workspace(root)
            plan = build_retention_plan(
                root,
                policy=RetentionPolicy(
                    temporary_min_age_hours=12,
                    terminal_history_min_age_days=20,
                    run_min_age_days=20,
                    dynamic_min_age_days=20,
                    max_candidates=50,
                ),
                now=NOW,
            )
            path = write_retention_json(plan, root / "exports" / "retention")
            loaded = load_retention_plan(path)
            self.assertEqual(loaded["plan_digest"], plan["plan_digest"])
            loaded["candidates"][0]["relative_path"] = "../escaped"
            path.write_text(json.dumps(loaded), encoding="utf-8")
            with self.assertRaises(WorkspaceRetentionError):
                load_retention_plan(path)

    def test_plan_for_a_different_workspace_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "first"
            second = Path(directory) / "second"
            self._workspace(first)
            self._workspace(second)
            plan = build_retention_plan(first, now=NOW)
            with self.assertRaisesRegex(WorkspaceRetentionError, "different"):
                apply_retention_plan(second, plan, approve_cleanup=True)
            self.assertTrue((second / "history" / "failed.json").exists())

    def test_symlink_inside_run_is_not_a_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "workspace"
            WorkspaceLayout(root).initialize()
            outside = Path(directory) / "outside.txt"
            outside.write_text("preserve", encoding="utf-8")
            run = root / "runs" / "linked-run"
            run.mkdir()
            try:
                (run / "outside-link").symlink_to(outside)
            except (OSError, NotImplementedError):
                self.skipTest("symbolic links are unavailable")
            self._old(run)

            plan = build_retention_plan(root, now=NOW)

            self.assertEqual(plan["candidates"], [])
            self.assertGreaterEqual(plan["scan"]["unverifiable"], 1)
            self.assertTrue(outside.exists())


if __name__ == "__main__":
    unittest.main()
