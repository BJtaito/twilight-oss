import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from threading import Event
from unittest.mock import patch

from twilight.cli import main
from twilight import yara_scan
from twilight.yara_scan import MAX_YARA_RULE_BYTES, YaraScanError, scan_yara_file, scan_yara_folder


_EXAMPLES = Path(__file__).resolve().parents[1] / "assets" / "yara-example"


class YaraScanTests(unittest.TestCase):
    def test_single_file_match_identifies_exact_bytes_and_rule(self):
        example = _EXAMPLES / "sample.txt"
        rule = _EXAMPLES / "sample.yar"
        original = example.read_bytes()
        report = scan_yara_file(example, rule)
        self.assertEqual(report.match_count, 1)
        self.assertEqual(report.matches[0].name, "TwilightExample")
        self.assertEqual(report.file_sha256, hashlib.sha256(original).hexdigest())
        self.assertEqual(report.rule_sha256, hashlib.sha256(rule.read_bytes()).hexdigest())
        self.assertEqual(example.read_bytes(), original)

        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "different.txt"
            file.write_bytes(b"Unrelated text")
            no_match = scan_yara_file(file, rule)
        self.assertEqual(no_match.match_count, 0)
        self.assertEqual(no_match.matches, ())

    def test_rule_file_cannot_include_another_file(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "another.yar").write_text("rule example { condition: true }", encoding="utf-8")
            rules = folder / "root.yar"
            rules.write_text('include "another.yar"', encoding="utf-8")
            with self.assertRaisesRegex(YaraScanError, "include"):
                scan_yara_file(_EXAMPLES / "sample.txt", rules)

    def test_rule_size_limit_is_checked_before_compilation(self):
        with tempfile.TemporaryDirectory() as directory:
            rules = Path(directory) / "large.yar"
            rules.write_bytes(b" " * (MAX_YARA_RULE_BYTES + 1))
            with self.assertRaisesRegex(YaraScanError, "exceeds .*byte limit"):
                scan_yara_file(_EXAMPLES / "sample.txt", rules)

    def test_recursive_folder_scan_reads_only_selected_scope_and_skips_rule_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nested = root / "nested"
            nested.mkdir()
            rules = root / "chosen.yar"
            rules.write_bytes((_EXAMPLES / "sample.yar").read_bytes())
            (root / "regular.txt").write_text("ordinary file", encoding="utf-8")
            (nested / "match.txt").write_bytes((_EXAMPLES / "sample.txt").read_bytes())

            flat = scan_yara_folder(root, rules)
            self.assertTrue(flat.complete)
            self.assertEqual(flat.files_scanned, 1)
            self.assertEqual(flat.files_matched, 0)
            recursive = scan_yara_folder(root, rules, recursive=True)
            self.assertTrue(recursive.complete)
            self.assertEqual(recursive.files_scanned, 2)
            self.assertEqual(recursive.files_matched, 1)
            rows = {row.relative_path: row for row in recursive.entries}
            self.assertEqual(rows["chosen.yar"].status, "excluded")
            self.assertEqual(rows["regular.txt"].status, "no-match")
            self.assertEqual(rows["nested/match.txt"].matches[0].name, "TwilightExample")
            self.assertEqual(recursive.rule_sha256, hashlib.sha256(rules.read_bytes()).hexdigest())

    def test_links_to_files_outside_folder_are_not_followed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selected = root / "selected"
            selected.mkdir()
            outside = root / "outside"
            outside.mkdir()
            (outside / "matching.txt").write_bytes((_EXAMPLES / "sample.txt").read_bytes())
            try:
                (selected / "link").symlink_to(outside, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("Link creation is unavailable")
            batch = scan_yara_folder(selected, _EXAMPLES / "sample.yar", recursive=True)
            self.assertEqual(batch.files_scanned, 0)
            self.assertEqual(batch.entries[0].relative_path, "link")
            self.assertEqual(batch.entries[0].status, "excluded")

    def test_cli_returns_partial_result_when_a_file_is_over_the_scan_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "too-big.txt").write_bytes(b"12345")
            (root / "fits.txt").write_bytes(b"1")
            with patch("twilight.yara_scan.MAX_YARA_FILE_BYTES", 4), redirect_stdout(io.StringIO()) as stream:
                code = main(["yara", str(root), "--rules", str(_EXAMPLES / "sample.yar"), "--folder", "--json"])
            result = json.loads(stream.getvalue())
        self.assertEqual(code, 2)
        self.assertFalse(result["complete"])
        self.assertEqual(result["files_scanned"], 1)
        self.assertEqual(result["not_scanned"], 1)
        self.assertEqual([row["status"] for row in result["entries"]], ["no-match", "skipped"])

    def test_folder_byte_budget_can_skip_large_candidate_and_scan_later_small_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, data in (("a.txt", b"123"), ("b.txt", b"123"), ("c.txt", b"1")):
                (root / name).write_bytes(data)
            with patch("twilight.yara_scan.MAX_YARA_FOLDER_BYTES", 4):
                report = scan_yara_folder(root, _EXAMPLES / "sample.yar")
        self.assertFalse(report.complete)
        self.assertEqual(report.limit_reasons, ("bytes",))
        self.assertEqual([row.status for row in report.entries], ["no-match", "skipped", "no-match"])

    def test_cancelled_folder_scan_retains_completed_files(self):
        stopped = Event()
        original_match = yara_scan._match

        def match_and_stop(scanner, data, timeout):
            result = original_match(scanner, data, timeout)
            stopped.set()
            return result

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.txt").write_bytes((_EXAMPLES / "sample.txt").read_bytes())
            (root / "b.txt").write_text("ordinary", encoding="utf-8")
            with patch("twilight.yara_scan._match", side_effect=match_and_stop):
                report = scan_yara_folder(root, _EXAMPLES / "sample.yar", cancelled=stopped.is_set)
        self.assertFalse(report.complete)
        self.assertEqual(report.limit_reasons, ("cancelled",))
        self.assertEqual(report.files_scanned, 1)
        self.assertEqual(report.entries[0].status, "matched")
