import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from twilight.cli import _configure_text_streams, main
from twilight.diagnostics import (
    _probe_version,
    diagnose_external_tools,
    diagnose_plugin_executors,
    diagnostic_report,
)


class ExternalToolDiagnosticsTests(unittest.TestCase):
    def test_cli_reconfigures_redirected_windows_streams_to_utf8(self):
        class Stream:
            def __init__(self):
                self.calls = []

            def reconfigure(self, **options):
                self.calls.append(options)

        stdout = Stream()
        stderr = Stream()
        with patch("twilight.cli.sys.stdout", stdout), patch("twilight.cli.sys.stderr", stderr):
            _configure_text_streams()
        self.assertEqual(stdout.calls, [{"encoding": "utf-8", "errors": "replace"}])
        self.assertEqual(stderr.calls, [{"encoding": "utf-8", "errors": "replace"}])

    def test_missing_optional_tools_are_reported_without_failure(self):
        results = diagnose_external_tools(
            environment={},
            which=lambda _command: None,
            version_probe=lambda _command: self.fail("missing tool must not be executed"),
        )
        self.assertEqual([item.id for item in results], [
            "mandiant.capa", "mandiant.floss", "horsicq.die", "projectdiscovery.nuclei",
            "wireshark.tshark", "zeek.zeek", "oisf.suricata", "nsa.ghidra"
        ])
        self.assertTrue(all(item.status == "not_found" for item in results))
        self.assertTrue(all(not item.ready for item in results))

    def test_path_tool_is_probed_with_argument_array(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "tshark.exe"
            executable.write_bytes(b"not executed")
            commands = []

            def which(command):
                return str(executable) if command == "tshark.exe" else None

            def probe(command):
                commands.append(tuple(command))
                return 0, "TShark (Wireshark) 4.4.7\n"

            results = diagnose_external_tools(
                environment={}, which=which, version_probe=probe
            )
        tshark = next(item for item in results if item.id == "wireshark.tshark")
        self.assertTrue(tshark.ready)
        self.assertEqual(tshark.version, "TShark (Wireshark) 4.4.7")
        self.assertEqual(commands, [(str(executable.resolve()), "--version")])

    def test_common_windows_location_is_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "Suricata" / "suricata.exe"
            executable.parent.mkdir()
            executable.write_bytes(b"not executed")
            results = diagnose_external_tools(
                environment={"ProgramFiles": directory},
                which=lambda _command: None,
                version_probe=lambda command: (0, "Suricata 7.0.8"),
            )
        suricata = next(item for item in results if item.id == "oisf.suricata")
        self.assertTrue(suricata.ready)
        self.assertEqual(suricata.executable, str(executable.resolve()))

    def test_probe_error_is_contained(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "zeek.exe"
            executable.write_bytes(b"not executed")
            results = diagnose_external_tools(
                environment={},
                which=lambda command: str(executable) if command == "zeek.exe" else None,
                version_probe=lambda _command: (_ for _ in ()).throw(OSError("denied")),
            )
        zeek = next(item for item in results if item.id == "zeek.zeek")
        self.assertEqual(zeek.status, "probe_failed")
        self.assertIn("denied", zeek.message)

    def test_ghidra_usage_probe_proves_headless_launcher_and_java_are_callable(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "analyzeHeadless.bat"
            executable.write_bytes(b"not executed")
            results = diagnose_external_tools(
                environment={},
                which=lambda command: str(executable)
                if command == "analyzeHeadless.bat"
                else None,
                version_probe=lambda command: (1, "Headless Analyzer Usage: analyzeHeadless"),
            )
        ghidra = next(item for item in results if item.id == "nsa.ghidra")
        self.assertTrue(ghidra.ready)
        self.assertEqual(ghidra.executable, str(executable.resolve()))
        self.assertIn("디컴파일 백엔드", ghidra.message)

    def test_version_probe_never_uses_a_shell(self):
        with patch("twilight.diagnostics.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = "tool 1.0"
            result = _probe_version(("tool.exe", "--version"))
        self.assertEqual(result, (0, "tool 1.0"))
        positional, keyword = run.call_args
        self.assertEqual(positional[0], ["tool.exe", "--version"])
        self.assertIs(keyword["shell"], False)
        self.assertEqual(keyword["timeout"], 8)

    def test_doctor_json_is_machine_readable_and_non_failing(self):
        report = diagnostic_report(
            environment={}, which=lambda _command: None,
        )
        output = io.StringIO()
        with patch("twilight.cli.diagnostic_report", return_value=report):
            with redirect_stdout(output):
                exit_code = main(["doctor", "--json"])
        payload = json.loads(output.getvalue())
        self.assertEqual(exit_code, 0)
        self.assertEqual(payload["total"], len(payload["tools"]))
        self.assertIn("horsicq.die", {item["id"] for item in payload["tools"]})
        self.assertEqual(payload["ready"], 0)
        self.assertEqual(len(payload["isolation_backends"]), 1)
        self.assertFalse(payload["isolation_backends"][0]["ready"])
        self.assertEqual(len(payload["plugin_executors"]), 3)
        self.assertTrue(all(not item["ready"] for item in payload["plugin_executors"]))
        self.assertEqual(len(payload["telemetry_collectors"]), 1)
        self.assertFalse(payload["telemetry_collectors"][0]["ready"])

    def test_wsl_and_docker_executor_probes_are_bounded_argument_arrays(self):
        commands = []

        def which(command):
            return {
                "wsl.exe": "C:/Windows/System32/wsl.exe",
                "docker": "C:/Program Files/Docker/docker.exe",
            }.get(command)

        def probe(command):
            commands.append(tuple(command))
            if "--list" in command:
                return 0, "Ubuntu-24.04\n"
            if "unshare" in command:
                return 0, ""
            return 0, "27.5.1\n"

        results = diagnose_plugin_executors(which=which, version_probe=probe)
        self.assertTrue(results[0].ready)
        self.assertEqual(results[0].version, "Ubuntu-24.04")
        self.assertTrue(results[1].ready)
        self.assertEqual(results[1].version, "27.5.1")
        self.assertEqual(results[2].status, "manifest_configuration_required")
        self.assertTrue(all(isinstance(command, tuple) for command in commands))
        self.assertIn("unshare", commands[1])
        self.assertEqual(commands[2][1:3], ("version", "--format"))


if __name__ == "__main__":
    unittest.main()
