import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from twilight.analysis_policy import load_policy, parse_policy_json
from twilight.cli import main
from twilight.policy_input_tests import run_policy_input_tests


class PolicyInputTests(unittest.TestCase):
    def test_generated_cases_check_both_sides_of_the_contract(self):
        results = run_policy_input_tests()
        self.assertEqual(results, run_policy_input_tests())
        self.assertTrue(all(case.passed for case in results))
        by_name = {case.name: case for case in results}
        self.assertEqual(len(by_name), len(results))
        self.assertEqual(by_name['require_native: false'].actual, 'accepted')
        self.assertEqual(by_name['require_native: "false"'].actual, 'rejected')
        self.assertEqual(by_name['max_redirects: 10'].actual, 'accepted')
        self.assertEqual(by_name['max_redirects: 11'].actual, 'rejected')
        self.assertEqual(by_name['Incomplete JSON'].actual, 'rejected')

    def test_cli_flags_a_parser_regression_and_continues_checking_other_inputs(self):
        valid = json.dumps(load_policy("safe-static").to_document()).encode("utf-8")

        def incorrect_parser(data):
            return parse_policy_json(valid if data == b"[]" else data)

        output = io.StringIO()
        with patch("twilight.policy_input_tests.parse_policy_json", incorrect_parser), redirect_stdout(output):
            self.assertEqual(main(["fuzz", "self-test"]), 2)

        self.assertIn("Array instead of an object: expected rejected, got accepted", output.getvalue())
        count = len(run_policy_input_tests())
        self.assertIn(f"{count - 1}/{count} passed", output.getvalue())

    def test_self_test_requires_no_job_and_accepts_no_external_target_argument(self):
        with patch("twilight.cli.FuzzingWorkspace") as workspace, redirect_stdout(io.StringIO()):
            self.assertEqual(main(["fuzz", "self-test"]), 0)
        workspace.assert_not_called()

        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            main(["fuzz", "self-test", "test.exe"])
        self.assertEqual(error.exception.code, 2)
