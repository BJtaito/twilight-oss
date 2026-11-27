import ast
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import twilight
from test_pe import minimal_pe_bytes

# Feature-only third-party packages. Any one of them failing to load (a missing
# wheel, a blocked native extension) must disable only its own check.
_OPTIONAL = ("yara_x", "pefile", "simplejson", "lief")
_BLOCK_OPTIONAL = (
    "import sys\n"
    f"for name in {_OPTIONAL!r}:\n"
    "    sys.modules[name] = None\n"
)
_PACKAGE = Path(twilight.__file__).resolve().parent


def _imports_on_load(tree: ast.Module) -> list[tuple[int, str]]:
    """List (line, module) for feature-package imports that run on module load."""
    found = []
    pending = list(tree.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue  # runs only when called
        if isinstance(node, ast.If) and _is_type_checking(node.test):
            pending.extend(node.orelse)  # the body never runs
            continue
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and not node.level:
            modules = [node.module or ""]
        else:
            modules = []
        found += [(node.lineno, name) for name in modules if name.partition(".")[0] in _OPTIONAL]
        pending.extend(ast.iter_child_nodes(node))
    return sorted(found)


def _is_type_checking(test: ast.expr) -> bool:
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


class OptionalDependencyTests(unittest.TestCase):
    def test_no_module_imports_a_feature_package_on_load(self):
        # The doctor test below covers only the CLI's import chain; this covers
        # every module, the GUI included, without needing PySide6.
        modules = sorted(_PACKAGE.rglob("*.py"))
        self.assertGreater(len(modules), 50)
        offenders = [
            f"{module.relative_to(_PACKAGE).as_posix()}:{line} imports {name}"
            for module in modules
            for line, name in _imports_on_load(ast.parse(module.read_bytes(), str(module)))
        ]
        self.assertEqual(
            offenders, [], "Import feature-only packages inside the function that uses them."
        )

    def test_load_scan_skips_function_bodies_and_type_checking_blocks(self):
        tree = ast.parse(
            "from typing import TYPE_CHECKING\n"
            "if TYPE_CHECKING:\n"
            "    import yara_x\n"
            "def check():\n"
            "    import pefile\n"
            "try:\n"
            "    import simplejson.decoder\n"
            "except ImportError:\n"
            "    pass\n"
            "class Reader:\n"
            "    from pefile import PE\n"
        )
        self.assertEqual(_imports_on_load(tree), [(7, "simplejson.decoder"), (11, "pefile")])

    def test_cli_imports_and_doctor_runs_without_feature_packages(self):
        code = _BLOCK_OPTIONAL + "from twilight.cli import main\nraise SystemExit(main(['doctor']))\n"
        # The CLI writes UTF-8 even when the Windows runner uses another code page.
        result = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr[-2000:].decode("utf-8", errors="replace"))
        self.assertIn(b"TWILIGHT External Tool Doctor", result.stdout)

    def test_pe_check_marks_pefile_skipped_and_keeps_twilights_reader(self):
        from twilight.pe_check import check_pe_snapshot

        with patch.dict(sys.modules, {"pefile": None}):
            result = check_pe_snapshot(minimal_pe_bytes(), file_name="sample.exe")
        self.assertEqual(result.twilight.status, "parsed")
        self.assertEqual(result.pefile.status, "skipped")
        self.assertEqual(result.status, "incomplete")

    def test_yara_check_reports_a_missing_engine_clearly(self):
        from twilight.yara_scan import YaraScanError, scan_yara_file

        with tempfile.TemporaryDirectory() as directory:
            rules = Path(directory) / "rule.yar"
            rules.write_text("rule r { condition: true }\n", encoding="utf-8")
            target = Path(directory) / "target.bin"
            target.write_bytes(b"sample")
            with patch.dict(sys.modules, {"yara_x": None}):
                with self.assertRaisesRegex(YaraScanError, "YARA-X is not available"):
                    scan_yara_file(target, rules)

    def test_csv_input_tests_run_without_simplejson(self):
        from twilight.document_input_tests import DocumentInputError, run_document_input_tests

        with patch.dict(sys.modules, {"simplejson": None}):
            self.assertTrue(all(case.passed for case in run_document_input_tests("csv")))
            with self.assertRaisesRegex(DocumentInputError, "simplejson"):
                run_document_input_tests("json")


if __name__ == "__main__":
    unittest.main()
