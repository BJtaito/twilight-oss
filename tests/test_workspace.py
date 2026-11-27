import json
import tempfile
import unittest
from pathlib import Path

from twilight.workspace import WorkspaceLayout


class WorkspaceLayoutTests(unittest.TestCase):
    def test_initialize_creates_a_visible_project_structure_without_overwriting_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "case-work"
            layout = WorkspaceLayout(root)
            first = layout.initialize()
            metadata = json.loads((root / "workspace.json").read_text(encoding="utf-8"))
            (root / "workspace.json").write_text(
                json.dumps({**metadata, "name": "My case"}), encoding="utf-8"
            )
            second = layout.initialize()
            directory_names = {path.name for path in root.iterdir() if path.is_dir()}
        self.assertEqual(first.name, "case-work")
        self.assertEqual(second.name, "My case")
        self.assertEqual(
            directory_names,
            {
                "history",
                "runs",
                "dynamic",
                "fuzzing",
                "cases",
                "reports",
                "exports",
                "annotations",
            },
        )
        self.assertEqual(
            metadata["directories"].get("annotations"),
            "파일 SHA-256별 함수 별칭과 코드 형광 마커",
        )
        self.assertEqual(layout.default_export_path("evidence.json").name, "evidence.json")

    def test_snapshot_counts_workspace_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            layout = WorkspaceLayout(directory)
            layout.initialize()
            (Path(directory) / "history" / "one.json").write_text("{}")
            (Path(directory) / "runs" / "run-one").mkdir()
            (Path(directory) / "cases" / "case.json").write_text("{}")
            (Path(directory) / "reports" / "report.html").write_text("html")
            (Path(directory) / "dynamic" / "session-one").mkdir()
            (Path(directory) / "fuzzing" / "job-one").mkdir()
            snapshot = layout.snapshot()
        self.assertEqual(snapshot.history_count, 1)
        self.assertEqual(snapshot.run_count, 1)
        self.assertEqual(snapshot.case_count, 1)
        self.assertEqual(snapshot.report_count, 1)
        self.assertEqual(snapshot.dynamic_session_count, 1)
        self.assertEqual(snapshot.fuzz_job_count, 1)


if __name__ == "__main__":
    unittest.main()
