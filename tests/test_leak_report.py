from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from twilight.cli import main
from twilight.web.leak_report import LeakReportError, load_leak_report

SECRET = "FAKE-SECRET-ghp_000000000000000000000000000000000000"


def finding(file, line=3, rule="github-pat", **extra):
    return {"Description": "GitHub Personal Access Token", "StartLine": line, "EndLine": line,
            "StartColumn": 5, "EndColumn": 45, "Match": f"token = {SECRET}", "Secret": SECRET,
            "File": file, "Commit": "", "Entropy": 4.5, "Author": "kim", "Email": "kim@example.com",
            "Fingerprint": f"{file}:{rule}:{line}", "RuleID": rule, "Tags": [], **extra}


class LeakReportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "report.json"

    def write(self, document):
        self.path.write_text(json.dumps(document), encoding="utf-8")

    def test_keeps_rule_file_and_lines_only(self):
        self.write([
            finding("C:\\Users\\kim\\submission\\poc\\request.txt", 12),
            finding("C:\\Users\\kim\\submission\\notes.md", 3, rule="generic-api-key"),
        ])
        report = load_leak_report(self.path)
        self.assertEqual([item.row() for item in report.findings], [
            ("generic-api-key", "notes.md", "3"), ("github-pat", "poc/request.txt", "12"),
        ])
        self.assertEqual(report.rules, (("generic-api-key", 1), ("github-pat", 1)))
        rendered = json.dumps(report.to_dict()) + report.display_text()
        for value in (SECRET, "kim@example.com", "Users", "token ="):
            self.assertNotIn(value, rendered)

    def test_empty_report_is_clean(self):
        self.write([])
        report = load_leak_report(self.path)
        self.assertTrue(report.clean)
        self.assertIn("no suspected leaks", report.display_text())

    def test_invalid_items_name_the_item_without_values(self):
        cases = [
            ({"x": 1}, "not a gitleaks JSON report"),
            ([finding("a.txt", rule=f"bad rule {SECRET}")], "item 1: RuleID"),
            ([finding("a.txt"), finding("b.txt", line=True)], "item 2: StartLine"),
            ([finding("a.txt", EndLine=1)], "item 1: EndLine is before StartLine"),
            ([finding("a.txt"), "x"], "item 2: not an object"),
        ]
        for document, message in cases:
            with self.subTest(message=message):
                self.write(document)
                with self.assertRaises(LeakReportError) as caught:
                    load_leak_report(self.path)
                self.assertIn(message, str(caught.exception))
                self.assertNotIn(SECRET, str(caught.exception))

    def test_cli_exit_codes(self):
        def run(argv):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                return main(argv), out.getvalue()

        self.write([])
        self.assertEqual(run(["web", "leak-report", str(self.path)])[0], 0)
        self.write([finding("a.txt")])
        code, out = run(["web", "leak-report", str(self.path), "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["findings"][0]["rule_id"], "github-pat")
        self.path.write_text("not json", encoding="utf-8")
        self.assertEqual(run(["web", "leak-report", str(self.path)])[0], 2)
