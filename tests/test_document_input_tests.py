import io
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from twilight.cli import main
from twilight.document_input_tests import (
    MAX_DOCUMENT_SAMPLE_BYTES,
    SECLISTS_TABLE_EXAMPLE,
    DocumentInputError,
    run_document_input_tests,
)


class DocumentInputTests(unittest.TestCase):
    def test_selected_seclists_example_runs_in_each_format(self):
        for kind in ("json", "jsonl", "csv", "tsv"):
            with self.subTest(kind=kind), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(["fuzz", "sample-test", kind, "--example", SECLISTS_TABLE_EXAMPLE]), 0)
                self.assertIn("(seclists-html-table) Input Test:", output.getvalue())

    def test_user_sample_variants_keep_unicode_and_quoted_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            for kind, content in (
                ("json", '\ufeff{"enabled": false, "message": "안녕\\n여러 줄", "n": [0, 1]}'),
                ("jsonl", '\ufeff{"message":"한글\u2028유니코드"}\r\n{"n":0.123456789012345678901}'),
                ("csv", '\ufeffname,note\r\n황혼,"one,two\r\nthree"\r\n'),
                ("tsv", '\ufeffname\tnote\r\n황혼\t"one\ttwo\r\nthree"\r\n'),
            ):
                with self.subTest(kind=kind):
                    sample = Path(directory) / f"example.{kind}"
                    data = content.encode("utf-8")
                    sample.write_bytes(data)
                    results = run_document_input_tests(kind, sample)
                    observed = {case.name: case.actual for case in results}
                    self.assertTrue(all(case.passed for case in results))
                    self.assertEqual(observed["UTF-8 BOM"], "accepted")
                    self.assertEqual(observed["Invalid UTF-8"], "rejected")
                    self.assertEqual(sample.read_bytes(), data)

    def test_jsonl_places_invalid_records_at_the_correct_input_line(self):
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "bad.jsonl"
            for content in (b'{}\n\n{}\n', b'{}\n{"a":1,"a":2}\n', b'{}\n\xef\xbb\xbf{}\n'):
                with self.subTest(content=content):
                    sample.write_bytes(content)
                    with self.assertRaisesRegex(DocumentInputError, "JSONL line 2"):
                        run_document_input_tests("jsonl", sample)

    def test_tsv_rejects_rows_with_different_column_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "bad.tsv"
            sample.write_bytes(b"a,b\tc\nonly-one-column\n")
            with self.assertRaisesRegex(DocumentInputError, "TSV record 2 has a different column count"):
                run_document_input_tests("tsv", sample)

    def test_changed_parsed_content_is_a_failure_even_if_the_reader_accepts_it(self):
        with patch("twilight.document_input_tests._normalize_csv", return_value=b"different"):
            cases = {result.name: result for result in run_document_input_tests("csv")}
        self.assertEqual(cases["LF line endings"].actual, "changed")
        self.assertFalse(cases["LF line endings"].passed)
        self.assertEqual(cases["Unclosed CSV field"].actual, "accepted")
        self.assertFalse(cases["Unclosed CSV field"].passed)

    def test_sample_size_and_format_are_checked_before_testing(self):
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "sample.json"
            sample.write_bytes(b"0" + b" " * (MAX_DOCUMENT_SAMPLE_BYTES - 1))
            self.assertTrue(all(case.passed for case in run_document_input_tests("json", sample)))
            sample.write_bytes(b"0" + b" " * MAX_DOCUMENT_SAMPLE_BYTES)
            with self.assertRaisesRegex(DocumentInputError, "64 KiB"):
                run_document_input_tests("json", sample)
            with self.assertRaisesRegex(DocumentInputError, r"\.csv"):
                run_document_input_tests("csv", sample)

    def test_sample_links_and_special_files_are_refused(self):
        # The sample is read through the shared bounded reader, which refuses
        # links and non-regular files (a FIFO would otherwise block the read).
        with tempfile.TemporaryDirectory() as directory:
            real = Path(directory) / "real.csv"
            real.write_bytes(b"a,b\r\n1,2\r\n")
            self.assertTrue(all(case.passed for case in run_document_input_tests("csv", real)))
            link = Path(directory) / "link.csv"
            try:
                link.symlink_to(real)
            except (OSError, NotImplementedError):
                pass  # Creating links can require extra privileges on Windows.
            else:
                with self.assertRaisesRegex(DocumentInputError, "regular"):
                    run_document_input_tests("csv", link)
            if hasattr(os, "mkfifo"):
                pipe = Path(directory) / "pipe.csv"
                os.mkfifo(pipe)
                with self.assertRaisesRegex(DocumentInputError, "regular"):
                    run_document_input_tests("csv", pipe)

    def test_cli_sample_test_does_not_create_a_job_and_reports_an_invalid_original(self):
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "bad.csv"
            sample.write_bytes(b"a,b\r\nonly-one-column\r\n")
            output, errors = io.StringIO(), io.StringIO()
            with (
                patch("twilight.cli.FuzzingWorkspace") as workspace,
                redirect_stdout(output), redirect_stderr(errors),
            ):
                self.assertEqual(main(["fuzz", "sample-test", "csv", str(sample)]), 2)
                self.assertEqual(main(["fuzz", "sample-test", "json"]), 0)
            workspace.assert_not_called()
        self.assertIn("invalid sample", errors.getvalue())
        self.assertNotIn("only-one-column", errors.getvalue())
        self.assertIn("9/9 passed", output.getvalue())
