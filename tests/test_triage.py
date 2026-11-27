import tempfile
import unittest
from pathlib import Path

from twilight.native import PythonScanner
from twilight.triage import analyze_file


class TriageTests(unittest.TestCase):
    def test_quick_triage_never_executes_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "executed.txt"
            script = root / "sample.py"
            script.write_text(f"from pathlib import Path\nPath({str(marker)!r}).write_text('bad')\n")
            result = analyze_file(script, scanner=PythonScanner())
            self.assertFalse(marker.exists())
        self.assertEqual(result.classification.kind, "python")
        self.assertIn("실행하지 않고", result.summary)
        self.assertTrue(result.recommendations)
        self.assertEqual(result.schema_version, "1.0")

    def test_high_entropy_is_explained_as_uncertain(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "entropy.bin"
            path.write_bytes(bytes(range(256)) * 32)
            result = analyze_file(path, scanner=PythonScanner())
        self.assertEqual(len(result.findings), 1)
        self.assertIn("확정할 수 없습니다", result.findings[0].uncertainty)


if __name__ == "__main__":
    unittest.main()

