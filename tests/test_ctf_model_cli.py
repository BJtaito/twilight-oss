import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

from twilight.cli import main


class LocalCtfModelCliTests(unittest.TestCase):
    def test_validate_is_offline_and_reports_explicit_boundary(self):
        stdout = StringIO()
        with redirect_stdout(stdout):
            exit_code = main(
                [
                    "ctf-model",
                    "validate",
                    "--provider",
                    "ollama",
                    "--model",
                    "package-smoke-model",
                    "--json",
                ]
            )

        self.assertEqual(exit_code, 0)
        document = json.loads(stdout.getvalue())
        self.assertEqual(document["document_type"], "twilight-local-ctf-model-profile")
        self.assertEqual(document["network_scope"], "loopback-only")
        self.assertFalse(document["server_contacted"])
        self.assertFalse(document["automatic_model_download"])
        self.assertFalse(document["automatic_model_start"])

    def test_external_endpoint_is_rejected(self):
        stderr = StringIO()
        with redirect_stderr(stderr):
            exit_code = main(
                [
                    "ctf-model",
                    "validate",
                    "--provider",
                    "ollama",
                    "--model",
                    "model",
                    "--base-url",
                    "http://example.com:11434",
                    "--json",
                ]
            )

        self.assertEqual(exit_code, 2)
        self.assertIn("loopback", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
