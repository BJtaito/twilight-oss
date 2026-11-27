import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from twilight.cli import main
from twilight.crash_triage import MAX_TRIAGE_REPORT_BYTES, MAX_TRIAGE_REPORT_FILES
from twilight.fuzzing import FuzzingWorkspace


_REPORT = (
    "ERROR: LeakSanitizer: detected memory leaks\n"
    "    #0 0x1234 in allocate_sample /project/sample.c:4\n"
)


class FuzzReportCliTests(unittest.TestCase):
    def _run_command(self, *args):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main(["fuzz", *map(str, args)])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_triage_groups_utf8_and_utf16_with_shifted_addresses(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = root / "first.log"
            second = root / "second.log"
            first.write_text(_REPORT, encoding="utf-8")
            second.write_text(_REPORT.replace("0x1234", "0x4321"), encoding="utf-16")
            result, output, _ = self._run_command("report-triage", first, second, "--json")
            self.assertEqual(sorted(path.name for path in root.iterdir()), ["first.log", "second.log"])
        self.assertEqual(result, 0)
        document = json.loads(output)
        self.assertTrue(document["complete"])
        self.assertEqual(document["classified_count"], 2)
        self.assertEqual(len(document["buckets"]), 1)
        self.assertEqual(document["buckets"][0]["count"], 2)
        self.assertEqual(document["buckets"][0]["crash_type"], "memory-leak")
        self.assertEqual(document["buckets"][0]["representative_file"], "first.log")
        self.assertEqual(document["buckets"][0]["user_frames"], ["allocate_sample (sample.c:4)"])
        self.assertNotIn("project/sample.c", output)

    def test_cp949_windows_path_is_classified_and_reported_without_parent_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "검사.log"
            text = _REPORT.replace("/project/sample.c:4", r"C:\프로젝트\한글 폴더\sample.c:4:7")
            encoded = text.encode("cp949")
            with self.assertRaises(UnicodeDecodeError):
                encoded.decode("utf-8")
            path.write_bytes(encoded)
            code, output, _ = self._run_command("report-triage", path, "--json")
            text_code, displayed, _ = self._run_command("report-triage", path)
        self.assertEqual(code, 0)
        self.assertEqual(text_code, 0)
        bucket = json.loads(output)["buckets"][0]
        self.assertEqual(bucket["representative_file"], "검사.log")
        self.assertEqual(bucket["user_frames"], ["allocate_sample (sample.c:4)"])
        self.assertIn("검사.log", displayed)
        self.assertIn("allocate_sample (sample.c:4)", displayed)
        self.assertNotIn("C:\\", displayed)

    def test_triage_keeps_classifications_when_other_files_cannot_be_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            valid = root / "valid.log"
            valid.write_text(_REPORT, encoding="utf-8")
            unknown = root / "unknown.txt"
            unknown.write_text("An ordinary text file.", encoding="utf-8")
            large = root / "large.log"
            with large.open("wb") as stream:
                stream.truncate(MAX_TRIAGE_REPORT_BYTES + 1)
            result, output, _ = self._run_command(
                "report-triage", valid, unknown, large, root / "missing.log", "--json",
            )
        self.assertEqual(result, 2)
        document = json.loads(output)
        self.assertFalse(document["complete"])
        self.assertEqual(document["classified_count"], 1)
        self.assertEqual([row["status"] for row in document["reports"]], ["classified", "unrecognized", "error", "error"])
        self.assertIn("byte limit", document["reports"][2]["detail"])

    def test_excessive_report_count_is_rejected_before_reading_paths(self):
        result, output, error = self._run_command(
            "report-triage", *["missing.log"] * (MAX_TRIAGE_REPORT_FILES + 1), "--json",
        )
        self.assertEqual(result, 2)
        self.assertEqual(output, "")
        self.assertIn(f"between 1 and {MAX_TRIAGE_REPORT_FILES}", error)

    def test_crash_record_infers_missing_fields_and_preserves_the_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workspace = FuzzingWorkspace(root / "workspace")
            inert = root / "data.txt"
            inert.write_bytes(b"ordinary test data")
            job = workspace.create_job(inert, engine="report-reader", harness_profile="fixture")
            report = root / "asan.log"
            report_bytes = _REPORT.encode("utf-16")
            report.write_bytes(report_bytes)
            code, output, _ = self._run_command(
                "crash-record", workspace.workspace, job["job_id"], inert, "--report", report, "--json",
            )
            self.assertEqual(code, 0)
            recorded = json.loads(output)
            engine_report = recorded["engine_report"]
            self.assertEqual((workspace.workspace / engine_report["relative_path"]).read_bytes(), report_bytes)
            self.assertEqual(engine_report["sha256"], hashlib.sha256(report_bytes).hexdigest())
            self.assertEqual(recorded["reported_facts"]["crash_type"], "memory-leak")
            self.assertTrue(recorded["reported_facts"]["signature"].startswith("memory-leak|stack:"))
            self.assertFalse(recorded["boundary"]["crash_reproduced_by_twilight"])
            self.assertTrue(workspace.verify_job(job["job_id"])["healthy"])

    def test_manual_labels_still_allow_an_unrecognized_engine_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workspace = FuzzingWorkspace(root / "workspace")
            inert = root / "data.txt"
            inert.write_text("plain fixture", encoding="utf-8")
            job = workspace.create_job(inert, engine="report-reader", harness_profile="fixture")
            report = root / "external.log"
            report.write_text("external recorder report", encoding="utf-8")
            argv = ("crash-record", workspace.workspace, job["job_id"], inert, "--report", report)
            status, _, error = self._run_command(*argv)
            self.assertEqual(status, 2)
            self.assertIn("was not recognized", error)
            self.assertEqual(workspace.list_crashes(job["job_id"]), [])
            status, output, _ = self._run_command(
                *argv, "--crash-type", "external", "--signature", "manual-label", "--json",
            )
            self.assertEqual(status, 0)
            self.assertEqual(json.loads(output)["reported_facts"]["signature"], "manual-label")
