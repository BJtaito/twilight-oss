import contextlib
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from twilight.cli import main
from twilight.ctf_regression import (
    built_in_regression_cases,
    regression_suite_document,
    run_regression_suite,
    verify_regression_record,
    write_regression_record,
)
from twilight.ctf_solver import execute_solver_draft


class CtfRegressionTests(unittest.TestCase):
    def test_suite_is_digest_bound_and_fixture_sources_are_exact(self):
        first = regression_suite_document()
        second = regression_suite_document()

        self.assertEqual(first, second)
        self.assertEqual(len(first["suite_digest"]), 64)
        self.assertEqual(len(first["cases"]), 3)
        fixture_root = Path(__file__).parent / "fixtures" / "ctf"
        paths = {
            "xor-loop-01": fixture_root / "crackme_xor.c",
            "add-xor-01": fixture_root / "crackme_add_xor.c",
            "z3-bytevec-01": fixture_root / "crackme_z3.c",
        }
        for case in built_in_regression_cases():
            self.assertEqual(paths[case.case_id].read_text(encoding="utf-8"), case.source)

    def test_wrong_suite_approval_never_starts_a_runner(self):
        calls = []

        def runner(*args, **kwargs):
            calls.append((args, kwargs))
            raise AssertionError("runner must not start")

        result = run_regression_suite(
            approved_suite_digest="0" * 64,
            runner=runner,
        )

        self.assertEqual(result["status"], "approval_required")
        self.assertFalse(result["execution_started"])
        self.assertEqual(result["case_results"], [])
        self.assertEqual(calls, [])

    def test_all_baselines_execute_and_verify_without_running_targets(self):
        suite = regression_suite_document()

        record = run_regression_suite(
            approved_suite_digest=suite["suite_digest"],
            runner=_in_process_runner,
        )
        verification = verify_regression_record(record)

        self.assertEqual(record["status"], "passed")
        self.assertEqual(record["matched_case_count"], 3)
        self.assertFalse(record["boundary"]["target_binaries_executed"])
        self.assertFalse(record["boundary"]["candidate_validated_against_target"])
        self.assertTrue(verification["healthy"])
        self.assertFalse(verification["rerun_started"])
        self.assertFalse(verification["boundary"]["solver_executed"])

    def test_verifier_rejects_output_tampering(self):
        suite = regression_suite_document()
        record = run_regression_suite(
            approved_suite_digest=suite["suite_digest"],
            runner=_in_process_runner,
        )
        record["case_results"][0]["stdout"] = "TWILIGHT{TAMPERED}\n"

        verification = verify_regression_record(record)

        self.assertFalse(verification["healthy"])
        self.assertIn("record digest does not match its content", verification["issues"])
        self.assertTrue(
            any("xor-loop-01" in issue for issue in verification["issues"])
        )

    def test_cli_describe_and_mismatched_run_are_non_executing(self):
        output = StringIO()
        with contextlib.redirect_stdout(output):
            describe_status = main(["ctf-regression", "describe", "--json"])
        described = json.loads(output.getvalue())

        with TemporaryDirectory() as directory:
            record_path = Path(directory) / "record.json"
            output = StringIO()
            with contextlib.redirect_stdout(output):
                run_status = main(
                    [
                        "ctf-regression",
                        "run",
                        "--approve-suite-digest",
                        "0" * 64,
                        "--record",
                        str(record_path),
                        "--json",
                    ]
                )
            rejected = json.loads(output.getvalue())
            self.assertFalse(record_path.exists())

        self.assertEqual(describe_status, 0)
        self.assertEqual(described["document_type"], "twilight-ctf-regression-suite")
        self.assertEqual(run_status, 2)
        self.assertFalse(rejected["execution_started"])

    def test_cli_verifies_a_saved_record_without_rerunning(self):
        suite = regression_suite_document()
        record = run_regression_suite(
            approved_suite_digest=suite["suite_digest"],
            runner=_in_process_runner,
        )
        with TemporaryDirectory() as directory:
            path = Path(directory) / "record.json"
            write_regression_record(path, record)
            output = StringIO()
            with contextlib.redirect_stdout(output):
                status = main(["ctf-regression", "verify", str(path), "--json"])

        verification = json.loads(output.getvalue())
        self.assertEqual(status, 0)
        self.assertEqual(verification["status"], "verified")
        self.assertFalse(verification["rerun_started"])


def _in_process_runner(draft, *, timeout_seconds):
    del timeout_seconds
    return execute_solver_draft(
        draft,
        approved_digest=draft.digest,
        apply_process_limits=False,
    )


if __name__ == "__main__":
    unittest.main()
