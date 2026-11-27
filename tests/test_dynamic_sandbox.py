import base64
import json
import platform
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

from twilight.dynamic_sandbox import (
    SandboxAvailability,
    build_wsb_config,
    detect_windows_sandbox,
    run_windows_sandbox_analysis,
    _bootstrap_script,
    _ps_quote,
    _safe_sample_extension,
)
from twilight.sysmon import SysmonAvailability


class DynamicSandboxTests(unittest.TestCase):
    def test_non_windows_host_is_explicitly_unsupported(self):
        status = detect_windows_sandbox(platform_name="Linux", environment={})
        self.assertFalse(status.ready)
        self.assertEqual(status.status, "unsupported_host")

    def test_windows_executable_is_found_without_enabling_a_feature(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "System32" / "WindowsSandbox.exe"
            executable.parent.mkdir()
            executable.write_bytes(b"not executed")
            status = detect_windows_sandbox(
                platform_name="Windows",
                environment={"WINDIR": directory},
                which=lambda _name: None,
            )
        self.assertTrue(status.ready)
        self.assertEqual(status.executable, str(executable.resolve()))

    def test_wsb_config_uses_minimal_host_exposure_by_default(self):
        with tempfile.TemporaryDirectory() as directory:
            input_root = Path(directory) / "input & samples"
            output_root = Path(directory) / "output"
            input_root.mkdir()
            output_root.mkdir()
            document = build_wsb_config(input_root, output_root)
        self.assertIn("<Networking>Disable</Networking>", document)
        self.assertIn("<ClipboardRedirection>Disable</ClipboardRedirection>", document)
        self.assertIn("<ProtectedClient>Enable</ProtectedClient>", document)
        self.assertIn("<ReadOnly>true</ReadOnly>", document)
        self.assertIn("<ReadOnly>false</ReadOnly>", document)
        self.assertIn("&amp;", document)
        root = ET.fromstring(document)
        self.assertEqual(root.tag, "Configuration")

    def test_execution_requires_separate_explicit_approval(self):
        result = run_windows_sandbox_analysis(
            "sample.exe", "workspace", approve_execution=False
        )
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["events"], [])

    def test_sysmon_requires_separate_eula_acceptance(self):
        result = run_windows_sandbox_analysis(
            "sample.exe",
            "workspace",
            approve_execution=True,
            use_sysmon=True,
            accept_sysmon_eula=False,
        )
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["sysmon"]["status"], "eula_not_accepted")

    def test_sample_extension_is_restricted_to_ascii_alnum(self):
        self.assertEqual(_safe_sample_extension(".exe"), ".exe")
        self.assertEqual(_safe_sample_extension(".DLL"), ".dll")
        # A suffix carrying PowerShell string delimiters (incl. Unicode quotes)
        # must not survive into the bootstrap script.
        self.assertEqual(_safe_sample_extension(".‘; calc; ‘"), "")
        self.assertEqual(_safe_sample_extension(".ex e"), "")
        self.assertEqual(_safe_sample_extension("." + "a" * 40), "")

    def test_ps_quote_doubles_unicode_single_quotes(self):
        quoted = _ps_quote("x‘y’z")
        self.assertEqual(quoted, "'x‘‘y’’z'")

    @unittest.skipUnless(platform.system() == "Windows", "requires Windows PowerShell")
    def test_ps_quote_round_trips_through_real_powershell(self):
        for value in ("x‘y’z", "one'two", "name & (value) ! % ^ $literal; text"):
            with self.subTest(value=value):
                command = (
                    "[Console]::Out.Write([Convert]::ToBase64String("
                    "[Text.Encoding]::UTF8.GetBytes(" + _ps_quote(value) + ")))"
                )
                result = subprocess.run(
                    ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    timeout=15, check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
                self.assertEqual(base64.b64decode(result.stdout).decode("utf-8"), value)

    def test_completed_result_is_validated_and_attached_to_session(self):
        ready = SandboxAvailability(
            "windows-sandbox", True, "ready", "WindowsSandbox.exe", None, "ready"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.exe"
            target.write_bytes(b"MZ")

            def launcher(config_path):
                session_root = config_path.parent
                manifest = json.loads((session_root / "session.json").read_text(encoding="utf-8"))
                result = {
                    "schema_version": "1.0",
                    "backend": "windows-sandbox",
                    "session_id": manifest["session_id"],
                    "status": "completed",
                    "message": "done",
                    "events": [{"category": "process"}],
                    "processes": [],
                    "connections": [],
                    "file_changes": [],
                    "registry_changes": [],
                    "limitations": [],
                }
                (session_root / "output" / "result.json").write_text(
                    json.dumps(result), encoding="utf-8"
                )

            result = run_windows_sandbox_analysis(
                target,
                root / "workspace",
                approve_execution=True,
                duration_seconds=5,
                startup_timeout_seconds=30,
                availability=ready,
                launcher=launcher,
            )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["events"][0]["category"], "process")
        self.assertFalse(result["trusted"])
        self.assertIn("run_directory", result)
        self.assertEqual(len(result["manifest"]["target_sha256"]), 64)

    def test_mismatched_result_id_is_rejected(self):
        ready = SandboxAvailability(
            "windows-sandbox", True, "ready", "WindowsSandbox.exe", None, "ready"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.dll"
            target.write_bytes(b"MZ")

            def launcher(config_path):
                result = {"session_id": "wrong", "status": "completed"}
                (config_path.parent / "output" / "result.json").write_text(
                    json.dumps(result), encoding="utf-8"
                )

            result = run_windows_sandbox_analysis(
                target,
                root / "workspace",
                approve_execution=True,
                duration_seconds=5,
                startup_timeout_seconds=30,
                availability=ready,
                launcher=launcher,
            )
        self.assertEqual(result["status"], "invalid_result")

    def test_prepared_sysmon_is_copied_and_merged_into_result(self):
        ready = SandboxAvailability(
            "windows-sandbox", True, "ready", "WindowsSandbox.exe", None, "ready"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.exe"
            target.write_bytes(b"MZ")
            sysmon = root / "Sysmon64.exe"
            sysmon.write_bytes(b"standalone sysmon")
            collector = SysmonAvailability(
                "sysmon", True, "ready", str(sysmon), "explicit", "ready"
            )

            def launcher(config_path):
                session_root = config_path.parent
                manifest = json.loads((session_root / "session.json").read_text(encoding="utf-8"))
                self.assertTrue((session_root / "input" / "twilight_sysmon.exe").is_file())
                self.assertTrue((session_root / "input" / "twilight_sysmon.xml").is_file())
                self.assertEqual(manifest["collectors"]["sysmon"]["status"], "prepared")
                result = {
                    "schema_version": "1.0",
                    "backend": "windows-sandbox",
                    "session_id": manifest["session_id"],
                    "status": "completed",
                    "message": "done",
                    "events": [],
                    "processes": [],
                    "connections": [],
                    "file_changes": [],
                    "registry_changes": [],
                    "sysmon": {"requested": True, "enabled": True, "status": "completed"},
                    "sysmon_events": [
                        {
                            "event_id": 1,
                            "record_id": 1,
                            "timestamp": "2026-07-22T01:02:03Z",
                            "fields": {
                                "ProcessGuid": "{p}",
                                "ProcessId": "42",
                                "Image": r"C:\Twilight\Local\sample.exe",
                            },
                        }
                    ],
                    "limitations": [],
                }
                (session_root / "output" / "result.json").write_text(
                    json.dumps(result), encoding="utf-8"
                )

            result = run_windows_sandbox_analysis(
                target,
                root / "workspace",
                approve_execution=True,
                duration_seconds=5,
                startup_timeout_seconds=30,
                use_sysmon=True,
                accept_sysmon_eula=True,
                availability=ready,
                sysmon_availability=collector,
                launcher=launcher,
            )
        self.assertEqual(result["sysmon"]["normalized_event_count"], 1)
        self.assertEqual(result["processes"][0]["process_guid"], "{p}")

    @unittest.skipUnless(platform.system() == "Windows", "PowerShell parser is Windows-only")
    def test_generated_bootstrap_has_valid_windows_powershell_syntax(self):
        script = _bootstrap_script(
            session_id="test-session",
            sample_name="sample.dll",
            execution_mode="dll-loadlibrary",
            duration_seconds=5,
            allow_network=False,
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bootstrap.ps1"
            path.write_text(script, encoding="utf-8-sig")
            quoted = str(path).replace("'", "''")
            command = (
                "$tokens=$null; $errors=$null; "
                f"[System.Management.Automation.Language.Parser]::ParseFile('{quoted}', "
                "[ref]$tokens, [ref]$errors) | Out-Null; "
                "if ($errors.Count) { $errors | ForEach-Object { Write-Error $_.Message }; exit 1 }"
            )
            completed = subprocess.run(
                ["powershell.exe", "-NoLogo", "-NoProfile", "-Command", command],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
                shell=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)


if __name__ == "__main__":
    unittest.main()
