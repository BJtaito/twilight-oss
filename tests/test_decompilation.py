import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from twilight.application import AnalysisRequest, execute_analysis
from twilight.decompilation import (
    _GHIDRA_EXPORT_SCRIPT,
    _normalize_function,
    build_ghidra_command,
    build_windows_batch_invocation,
    load_ghidra_output,
    run_ghidra_decompilation,
)
from twilight.tool_discovery import discover_ghidra_headless, read_ghidra_version


class GhidraDecompilationTests(unittest.TestCase):
    def test_command_uses_headless_import_post_script_and_disposable_project(self):
        command = build_ghidra_command(
            "C:/Ghidra/support/analyzeHeadless.bat",
            Path("C:/samples/challenge.dll"),
            Path("C:/work/project"),
            Path("C:/work/scripts"),
            Path("C:/work/decompilation.json"),
            project_name="twilight_test",
            max_functions=2500,
            function_timeout_seconds=30,
        )
        self.assertEqual(command[0], "C:/Ghidra/support/analyzeHeadless.bat")
        self.assertIn("-import", command)
        self.assertIn("TwilightExportDecompilation.java", command)
        self.assertEqual(command[-1], "-deleteProject")

    def test_windows_batch_invocation_isolates_shell_characters_in_environment(self):
        logical = [
            r"C:\Program Files (x86)\Ghidra & Tools\support\analyzeHeadless.bat",
            r"C:\Samples\challenge (final)! 100%.exe",
            "-import",
            r"C:\Work\project ^ review",
        ]
        comspec = r"C:\Windows\System32\cmd.exe"

        invocation, environment = build_windows_batch_invocation(
            logical,
            environment={"COMSPEC": comspec},
        )

        self.assertTrue(
            invocation.startswith(
                subprocess.list2cmdline(
                    [comspec, "/d", "/v:off", "/s", "/c"]
                )
                + " "
            )
        )
        self.assertNotIn(logical[0], invocation)
        self.assertNotIn(logical[1], invocation)
        for index, value in enumerate(logical):
            self.assertEqual(environment[f"TWILIGHT_GHIDRA_ARG_{index}"], value)
            self.assertIn(f"%TWILIGHT_GHIDRA_ARG_{index}%", invocation)

    def test_windows_batch_invocation_rejects_command_line_breakout(self):
        for unsafe in ("line\nbreak", "carriage\rreturn", 'embedded"quote', "nul\x00byte"):
            with self.subTest(unsafe=repr(unsafe)):
                with self.assertRaises(ValueError):
                    build_windows_batch_invocation(
                        [r"C:\Ghidra\support\analyzeHeadless.bat", unsafe],
                        environment={"COMSPEC": r"C:\Windows\System32\cmd.exe"},
                    )

    @unittest.skipUnless(os.name == "nt", "Windows cmd integration test")
    def test_windows_batch_invocation_executes_special_character_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "Ghidra & Tools (100%)!"
            root.mkdir()
            script = root / "analyzeHeadless.cmd"
            script.write_text(
                "@echo off\r\n"
                "python -c \"import json,sys; print(json.dumps(sys.argv[1:]))\" %*\r\n",
                encoding="utf-8",
            )
            expected = ["sample & final", "bang! 100% (ok)", "caret ^ value"]
            invocation, environment = build_windows_batch_invocation(
                [str(script), *expected]
            )

            completed = subprocess.run(
                invocation,
                env=environment,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout.strip()), expected)

    def test_output_loader_preserves_64_bit_addresses_for_function_joining(self):
        document = {
            "functions": [
                {
                    "address": "0x180065290",
                    "end": "0x1800652a0",
                    "name": "entry",
                    "status": "success",
                    "code": "void entry(void) {}",
                }
            ]
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            loaded = load_ghidra_output(path)
        self.assertEqual(loaded["functions"][0]["address"], "0x180065290")

    def test_output_loader_rejects_missing_or_inconsistent_function_evidence(self):
        cases = (
            ("functions", {}),
            ("functions", {"functions": [None]}),
            ("function_count", {"functions": [], "function_count": False}),
            ("function_count", {"functions": [], "function_count": 1}),
            ("C code", {"functions": [{"status": "success", "code": " "}]}),
            ("truncated flag", {"functions": [], "truncated": "false"}),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "result.json"
            for error, document in cases:
                with self.subTest(document=document):
                    path.write_text(json.dumps(document), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, error):
                        load_ghidra_output(path)

    def test_invalid_export_retains_quick_triage_and_the_failed_run_log(self):
        def headless_stub(_command, *, cwd, **_options):
            (cwd / "decompilation.json").write_text(
                '{"functions":[],"function_count":null}', encoding="utf-8"
            )
            return SimpleNamespace(poll=lambda: 0)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.exe"
            target.write_bytes(b"MZ")
            request = AnalysisRequest(
                str(target), workspace=root, decompile_with_ghidra=True
            )
            with (
                patch("twilight.decompilation.discover_ghidra_headless", return_value=str(root / "headless.exe")),
                patch("twilight.decompilation.subprocess.Popen", side_effect=headless_stub),
            ):
                result = execute_analysis(request)

            self.assertEqual(result.target_name, target.name)
            self.assertTrue(any(item.id == "file.sha256" for item in result.evidence))
            decompilation = result.decompilation
            self.assertEqual(decompilation["status"], "failed")
            self.assertIn("function_count", decompilation["message"])
            self.assertEqual(decompilation["function_count"], 0)
            self.assertEqual(decompilation["functions"], ())
            run = Path(decompilation["run_directory"])
            metadata = json.loads((run / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(metadata["status"], "failed")
            self.assertEqual(metadata["exit_code"], 0)
            self.assertTrue(Path(decompilation["stderr_path"]).is_file())

    def test_discovery_checks_ghidra_home_and_reads_exact_local_version(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "ghidra_11_PUBLIC"
            executable = root / "support" / "analyzeHeadless.bat"
            properties = root / "Ghidra" / "application.properties"
            executable.parent.mkdir(parents=True)
            properties.parent.mkdir(parents=True)
            executable.write_text("@echo off", encoding="utf-8")
            properties.write_text(
                "application.version=11.4.2\napplication.release.name=PUBLIC\n",
                encoding="utf-8",
            )
            resolved = discover_ghidra_headless(
                environment={"GHIDRA_HOME": str(root)}, which=lambda _command: None
            )
            version = read_ghidra_version(executable)
        self.assertEqual(resolved, str(executable.resolve()))
        self.assertEqual(version, "Ghidra 11.4.2 PUBLIC")

    def test_schema_two_normalizes_nested_rich_addresses(self):
        normalized = _normalize_function(
            {
                "address": "0x180001000",
                "end": "0x180001020",
                "instructions": [
                    {
                        "address": "0x180001000",
                        "fallthrough": "0x180001005",
                        "target_address": "0x180002000",
                        "flows": ["0x180002000"],
                    }
                ],
                "references": [
                    {"source": "0x180001000", "target": "0x180002000"}
                ],
                "decompiler_lines": [
                    {"min_address": "0x180001000", "max_address": "0x180001004"}
                ],
            }
        )

        self.assertEqual(normalized["instructions"][0]["address"], 0x180001000)
        self.assertEqual(normalized["instructions"][0]["fallthrough"], 0x180001005)
        self.assertEqual(normalized["instructions"][0]["target_address"], 0x180002000)
        self.assertEqual(normalized["instructions"][0]["flows"], [0x180002000])
        self.assertEqual(normalized["references"][0]["target"], 0x180002000)
        self.assertEqual(
            normalized["decompiler_lines"][0]["max_address"], 0x180001004
        )

    def test_export_script_enables_syntax_tree_and_rich_evidence(self):
        self.assertIn('toggleSyntaxTree(true)', _GHIDRA_EXPORT_SCRIPT)
        for field in (
            'parameters',
            'locals',
            'stack_frame',
            'instructions',
            'references',
            'pcode',
            'decompiler_lines',
            'jump_tables',
            'executable_format',
            'language_id',
            'compiler_spec_id',
            'image_base',
            'minimum_address',
            'maximum_address',
        ):
            self.assertIn(f'\\"{field}\\"', _GHIDRA_EXPORT_SCRIPT)
        for bound in (
            "MAX_VARIABLES_PER_FUNCTION",
            "MAX_LINES_PER_FUNCTION",
            "MAX_JUMP_TABLES_PER_FUNCTION",
            "MAX_JUMP_CASES_PER_FUNCTION",
            "MAX_TOTAL_VARIABLES",
            "MAX_TOTAL_JUMP_CASES",
        ):
            self.assertIn(bound, _GHIDRA_EXPORT_SCRIPT)
        self.assertIn("private String instructions(", _GHIDRA_EXPORT_SCRIPT)
        self.assertIn("private String references(", _GHIDRA_EXPORT_SCRIPT)
        self.assertNotIn("private static String instructions(", _GHIDRA_EXPORT_SCRIPT)
        self.assertNotIn("private static String references(", _GHIDRA_EXPORT_SCRIPT)

    def test_export_script_bounds_program_to_image_address_space(self):
        self.assertIn("private Address[] loadedImageBounds()", _GHIDRA_EXPORT_SCRIPT)
        self.assertIn("currentProgram.getMemory().getBlocks()", _GHIDRA_EXPORT_SCRIPT)
        self.assertIn("!block.isLoaded()", _GHIDRA_EXPORT_SCRIPT)
        self.assertIn("block.isExternalBlock()", _GHIDRA_EXPORT_SCRIPT)
        self.assertIn(
            "start.getAddressSpace().equals(imageBase.getAddressSpace())",
            _GHIDRA_EXPORT_SCRIPT,
        )
        self.assertIn("address(programBounds[0])", _GHIDRA_EXPORT_SCRIPT)
        self.assertIn("address(programBounds[1])", _GHIDRA_EXPORT_SCRIPT)
        self.assertNotIn("address(currentProgram.getMaxAddress())", _GHIDRA_EXPORT_SCRIPT)

    def test_unavailable_result_uses_schema_two_rich_evidence_shape(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "challenge.bin"
            target.write_bytes(b"MZ")
            with patch(
                "twilight.decompilation.discover_ghidra_headless",
                return_value=None,
            ):
                result = run_ghidra_decompilation(target, root / "workspace")

        self.assertEqual(result.schema_version, "2.0")
        self.assertEqual(result.status, "unavailable")
        self.assertEqual(result.rich_truncated_count, 0)
        self.assertEqual(result.executable_format, "")
        self.assertEqual(result.image_base, 0)


if __name__ == "__main__":
    unittest.main()
