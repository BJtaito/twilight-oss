from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
EXPORTER = ROOT / "tools" / "export_public.py"


def _in_git_checkout() -> bool:
    try:
        subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        return False
    return True


@unittest.skipUnless(EXPORTER.exists() and _in_git_checkout(), "the exporter exists only in the development repository")
class PublicExportTests(unittest.TestCase):
    def test_export_applies_public_rewrites_and_passes_its_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "public"
            result = subprocess.run(
                [sys.executable, str(EXPORTER), str(out)], capture_output=True, text=True, timeout=300,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((out / "tools").exists())
            self.assertFalse((out / "docs" / ("BUG_BOUNTY" + "_ROADMAP.md")).exists())
            for name in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md", "CONTRIBUTING.md", "SECURITY.md"):
                self.assertTrue((out / name).is_file(), name)
            updates = (out / "backend" / "twilight" / "updates.py").read_text(encoding="utf-8")
            self.assertIn('UPDATE_REPOSITORY = "BJtaito/twilight-oss"', updates)
            self.assertIn("UPDATE_FEED_REQUIRES_TOKEN = False", updates)
            self.assertTrue((out / "README.md").read_text(encoding="utf-8").startswith("> **Twilight Open Source Project**"))

    def test_scan_reports_rule_and_line_without_the_value(self):
        sys.path.insert(0, str(EXPORTER.parent))
        self.addCleanup(sys.path.remove, str(EXPORTER.parent))
        import export_public

        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            value = "ghp_" + "A1b2C3d4" * 5
            domain = "naver" + ".com"
            (out / "a.py").write_text(f"x = 1\ntoken = '{value}'\nmail = 'someone@{domain}'\n", encoding="utf-8")
            findings = export_public.scan(out, ["a.py"])
        self.assertEqual(findings, ["a.py:2: GitHub token", "a.py:3: private e-mail"])
        self.assertNotIn(value, "\n".join(findings))


if __name__ == "__main__":
    unittest.main()
