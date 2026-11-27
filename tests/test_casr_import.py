from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from twilight.casr_report import MAX_CASR_FRAMES, CasrReportError, load_casr_report
from twilight.cli import main


class CasrImportTests(unittest.TestCase):
    def test_cli_reads_utf8_bom_and_never_follows_references(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.casrep"
            report = {
                "ExecutablePath": r"C:\Nonexistent\demo.exe",
                "CrashSeverity": {"ShortDescription": "MemoryLeak"},
                "Stacktrace": ["#0 example", "#1 main"],
                "ProcEnviron": ["TOKEN=not-part-of-import"],
                "ProcCmdline": "not-executed",
            }
            path.write_text(json.dumps(report), encoding="utf-8-sig")
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(main(["fuzz", "casr-import", str(path), "--json"]), 0)
            document = json.loads(output.getvalue())
            self.assertEqual(sorted(file.name for file in path.parent.iterdir()), ["evidence.casrep"])
        self.assertEqual(document["program"], "demo.exe")
        self.assertEqual(document["reported_type"], "MemoryLeak")
        self.assertEqual(document["frames"], ["#0 example", "#1 main"])
        self.assertNotIn("Nonexistent", output.getvalue())
        self.assertNotIn("TOKEN=", output.getvalue())

    def test_preview_keeps_frame_count_when_rows_are_limited(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "many.casrep"
            path.write_text(json.dumps({
                "ExecutablePath": "demo", "Stacktrace": ["#0 example"] * (MAX_CASR_FRAMES + 5),
            }), encoding="utf-8")
            result = load_casr_report(path)
        self.assertEqual(len(result.frames), MAX_CASR_FRAMES)
        self.assertEqual(result.frame_count, MAX_CASR_FRAMES + 5)

    def test_invalid_reports_return_a_cli_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.casrep"
            path.write_text(json.dumps({"ExecutablePath": "demo", "Stacktrace": "invalid"}), encoding="utf-8")
            with self.assertRaisesRegex(CasrReportError, "Stacktrace"):
                load_casr_report(path)
            with redirect_stderr(io.StringIO()):
                self.assertEqual(main(["fuzz", "casr-import", str(path)]), 2)
