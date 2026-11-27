import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from twilight.plugins.manifest import PluginManifest
from twilight.plugins.executors import (
    ExecutionPlan,
    RuntimeAvailability,
)
from twilight.plugins.manifest import PluginRuntime
from twilight.plugins.runner import PluginRunner, RunStatus, _load_suricata_eve, _load_zeek_logs
from twilight.tool_connections import ToolConnectionStore
from twilight.web.target import WebScopeError


def plugin_manifest(**overrides):
    data = {
        "schema_version": "1.0",
        "id": "test.runner",
        "name": "Runner Test",
        "version": "1.0.0",
        "description": "Test-only plugin",
        "category": "utility",
        "accepts": ["file"],
        "runtime": "host",
        "executable": "{python}",
        "arguments": ["-c", "print('ok')", "{target}"],
        "timeout_seconds": 10,
        "output_format": "text",
        "risk": "read_only",
        "permissions": {},
    }
    data.update(overrides)
    return PluginManifest.from_dict(data)


class PluginRunnerTests(unittest.TestCase):
    def test_manual_connection_is_used_before_managed_or_path_discovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / "external-tool.exe"
            executable.write_bytes(b"MZ")
            connections = ToolConnectionStore(root / "tool-connections.json")
            connections.connect("external-tool", executable)
            plugin = plugin_manifest(executable="external-tool")

            available, resolved = PluginRunner(
                connection_store=connections
            ).availability(plugin)

        self.assertTrue(available)
        self.assertEqual(resolved, str(executable.resolve()))

    def test_arguments_are_not_interpreted_by_a_shell(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "payload;create-marker.txt"
            target.write_text("sample", encoding="utf-8")
            marker = root / "create-marker.txt"
            plugin = plugin_manifest(
                arguments=["-c", "import sys; print(sys.argv[1])", "{target}"]
            )
            result = PluginRunner().run(plugin, target, root / "workspace")

            self.assertEqual(result.status, RunStatus.SUCCESS)
            self.assertEqual(result.stdout_preview.strip(), str(target.resolve()))
            self.assertFalse(marker.exists())
            self.assertTrue(Path(result.command[0]).samefile(sys.executable))
            self.assertTrue(Path(result.stdout_path).is_file())
            self.assertTrue((Path(result.run_directory) / "run.json").is_file())

    def test_windows_batch_executable_is_invoked_through_hardened_cmd(self):
        # On Windows a .bat/.cmd host plugin must not be handed a raw target
        # path that cmd.exe could reinterpret; it goes through the same env-var
        # invocation the Ghidra runner uses.
        from twilight.plugins import runner as runner_module

        captured: dict[str, object] = {}

        class _FakeProcess:
            pid = 4321

            def poll(self):
                return 0

            def wait(self, timeout=None):
                return 0

        def _fake_popen(command, *args, **kwargs):
            captured["command"] = command
            captured["env"] = kwargs.get("env")
            return _FakeProcess()

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tool = root / "scanner.bat"
            tool.write_text("@echo off\n", encoding="utf-8")
            target = root / "a & b (x).bin"
            target.write_bytes(b"sample")
            connections = ToolConnectionStore(root / "connections.json")
            connections.connect("scanner.bat", tool)
            plugin = plugin_manifest(
                executable="scanner.bat",
                arguments=["-r", "{target}"],
            )

            with patch.object(
                runner_module, "_needs_windows_batch", return_value=True
            ), patch.object(runner_module.subprocess, "Popen", _fake_popen):
                result = PluginRunner(connection_store=connections).run(
                    plugin, target, root / "workspace"
                )

        self.assertEqual(result.status, RunStatus.SUCCESS)
        # cmd.exe receives a single command string, and the target path travels
        # in an environment variable rather than inside that command text.
        self.assertIsInstance(captured["command"], str)
        self.assertNotIn("a & b", str(captured["command"]))
        env = captured["env"] or {}
        self.assertTrue(
            any(str(target.resolve()) == value for value in env.values()),
            "resolved target path must be transported via an environment variable",
        )

    def test_unrequested_environment_variable_is_not_inherited(self):
        variable = "TWILIGHT_TEST_SECRET"
        previous = os.environ.get(variable)
        os.environ[variable] = "must-not-leak"
        try:
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                target = root / "sample.bin"
                target.write_bytes(b"sample")
                plugin = plugin_manifest(
                    arguments=[
                        "-c",
                        f"import os; print(os.getenv('{variable}', 'missing'))",
                    ]
                )
                result = PluginRunner().run(plugin, target, root / "workspace")
            self.assertEqual(result.status, RunStatus.SUCCESS)
            self.assertEqual(result.stdout_preview.strip(), "missing")
        finally:
            if previous is None:
                os.environ.pop(variable, None)
            else:
                os.environ[variable] = previous

    def test_active_plugin_is_blocked_without_explicit_approval(self):
        plugin = plugin_manifest(
            accepts=["url"],
            risk="active",
            permissions={"network": True},
        )
        with tempfile.TemporaryDirectory() as directory:
            result = PluginRunner().run(
                plugin,
                "https://example.test/path",
                Path(directory) / "workspace",
            )
        self.assertEqual(result.status, RunStatus.BLOCKED)
        self.assertEqual(result.command, [])
        self.assertIsNone(result.run_directory)

    def test_timeout_terminates_plugin(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.bin"
            target.write_bytes(b"sample")
            plugin = plugin_manifest(
                arguments=["-c", "import time; time.sleep(5)"],
                timeout_seconds=1,
            )
            result = PluginRunner().run(plugin, target, root / "workspace")
        self.assertEqual(result.status, RunStatus.TIMED_OUT)

    def test_json_output_is_parsed_but_original_is_preserved(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.bin"
            target.write_bytes(b"sample")
            plugin = plugin_manifest(
                arguments=["-c", "import json; print(json.dumps(dict(answer=42)))"],
                output_format="json",
            )
            result = PluginRunner().run(plugin, target, root / "workspace")
            stdout = Path(result.stdout_path).read_text(encoding="utf-8")
        self.assertEqual(result.status, RunStatus.SUCCESS)
        self.assertEqual(result.parsed_output, {"answer": 42})
        self.assertIn("42", stdout)

    def test_json_parser_is_independent_from_small_display_preview(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.bin"
            target.write_bytes(b"sample")
            plugin = plugin_manifest(
                arguments=["-c", "import json; print(json.dumps(list(range(100))))"],
                output_format="json",
            )
            result = PluginRunner(preview_bytes=16).run(
                plugin, target, root / "workspace"
            )
        self.assertTrue(result.stdout_truncated)
        self.assertEqual(result.parsed_output, list(range(100)))
        self.assertIsNone(result.parse_error)

    def test_jsonl_output_is_parsed_line_by_line(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.bin"
            target.write_bytes(b"sample")
            code = (
                "import json; "
                "print(json.dumps(dict(value=1))); "
                "print(json.dumps(dict(value=2)))"
            )
            plugin = plugin_manifest(arguments=["-c", code], output_format="jsonl")
            result = PluginRunner().run(plugin, target, root / "workspace")
        self.assertEqual(result.parsed_output, [{"value": 1}, {"value": 2}])
        self.assertIsNone(result.parse_error)

    def test_private_url_requires_a_separate_scope_override_after_risk_approval(self):
        plugin = plugin_manifest(
            accepts=["url"],
            risk="active",
            permissions={"network": True},
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(WebScopeError):
                PluginRunner().run(
                    plugin,
                    "http://127.0.0.1/",
                    root / "blocked",
                    approve_risk=True,
                )
            result = PluginRunner().run(
                plugin,
                "http://127.0.0.1/",
                root / "allowed",
                approve_risk=True,
                allow_private_target=True,
            )
        self.assertEqual(result.status, RunStatus.SUCCESS)

    @patch("twilight.web.target.socket.getaddrinfo")
    def test_public_network_plugin_receives_local_network_guard(self, getaddrinfo):
        getaddrinfo.return_value = [
            (2, 1, 6, "", ("93.184.216.34", 443))
        ]
        plugin = plugin_manifest(
            accepts=["url"],
            risk="active",
            permissions={"network": True},
            arguments=["-c", "import sys; print(sys.argv[1])", "{network_scope_guard}"],
        )
        with tempfile.TemporaryDirectory() as directory:
            result = PluginRunner().run(
                plugin,
                "https://example.com/",
                Path(directory) / "workspace",
                approve_risk=True,
            )
        self.assertEqual(result.status, RunStatus.SUCCESS)
        self.assertEqual(result.stdout_preview.strip(), "-lna")

    def test_registered_result_parser_produces_explanation_without_duplicating_raw_json(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.bin"
            target.write_bytes(b"sample")
            code = (
                "import json; "
                "print(json.dumps(dict(strings=dict("
                "static_strings=[dict(string='hello')], "
                "language_strings=[], stack_strings=[], tight_strings=[], "
                "decoded_strings=[]))))"
            )
            plugin = plugin_manifest(
                arguments=["-c", code],
                output_format="json",
                result_parser="floss",
            )
            result = PluginRunner().run(plugin, target, root / "workspace")
            metadata = json.loads(
                (Path(result.run_directory) / "run.json").read_text(encoding="utf-8")
            )
        self.assertIn("1개의 문자열", result.interpretation["summary"])
        self.assertNotIn("parsed_output", metadata)
        self.assertIsNotNone(metadata["interpretation"])

    def test_large_output_is_capped_only_in_preview(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.bin"
            target.write_bytes(b"sample")
            plugin = plugin_manifest(arguments=["-c", "print('x' * 128)"])
            result = PluginRunner(preview_bytes=16).run(
                plugin, target, root / "workspace"
            )
            original = Path(result.stdout_path).read_text(encoding="utf-8")
        self.assertEqual(result.status, RunStatus.SUCCESS)
        self.assertEqual(len(result.stdout_preview), 16)
        self.assertTrue(result.stdout_truncated)
        self.assertGreater(len(original), len(result.stdout_preview))

    def test_non_host_runtime_requires_fresh_execution_approval_then_checks_backend(self):
        class MissingExecutorManager:
            def availability(self, plugin):
                return RuntimeAvailability(
                    plugin.runtime.value,
                    False,
                    "not_found",
                    None,
                    None,
                    "wsl.exe was not found",
                    "test boundary",
                )

        plugin = plugin_manifest(
            runtime="wsl",
            executor={"distribution": "Ubuntu-24.04"},
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.bin"
            target.write_bytes(b"sample")
            result = PluginRunner().run(plugin, target, root / "workspace")
            unavailable = PluginRunner(
                executor_manager=MissingExecutorManager()
            ).run(
                plugin,
                target,
                root / "workspace-approved",
                approve_isolated_execution=True,
            )
        self.assertEqual(result.status, RunStatus.BLOCKED)
        self.assertIn("fresh explicit approval", result.message)
        self.assertEqual(unavailable.status, RunStatus.UNAVAILABLE)
        self.assertIn("wsl.exe", unavailable.message)

    def test_isolated_execution_records_guest_command_and_executor_provenance(self):
        class FakeExecutorManager:
            def availability(self, plugin):
                return RuntimeAvailability(
                    plugin.runtime.value,
                    True,
                    "ready",
                    "fake-docker",
                    "1.0",
                    "ready",
                    "test boundary",
                )

            def prepare(
                self,
                plugin,
                target,
                run_directory,
                *,
                run_id,
                allow_private_target,
            ):
                artifacts = run_directory / "artifacts"
                artifacts.mkdir()
                return ExecutionPlan(
                    runtime=PluginRuntime.DOCKER,
                    command=[sys.executable, "-c", "print('isolated-ok')"],
                    guest_command=["scanner", "/twilight/input/target"],
                    cwd=run_directory,
                    environment={},
                    artifact_directory=artifacts,
                    executor={
                        "runtime": "docker",
                        "isolation_boundary": "test boundary",
                        "network_mode": "disabled",
                    },
                )

            def finalize(self, plan):
                pass

        plugin = plugin_manifest(
            runtime="docker",
            executor={"image": f"scanner@sha256:{'a' * 64}"},
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.bin"
            target.write_bytes(b"sample")
            result = PluginRunner(
                executor_manager=FakeExecutorManager()
            ).run(
                plugin,
                target,
                root / "workspace",
                approve_isolated_execution=True,
            )
            metadata = json.loads(
                (Path(result.run_directory) / "run.json").read_text(encoding="utf-8")
            )
        self.assertEqual(result.status, RunStatus.SUCCESS)
        self.assertEqual(result.runtime, "docker")
        self.assertTrue(result.approved_isolated_execution)
        self.assertEqual(
            result.guest_command,
            ["scanner", "/twilight/input/target"],
        )
        self.assertEqual(result.stdout_preview.strip(), "isolated-ok")
        self.assertEqual(metadata["executor"]["network_mode"], "disabled")

    def test_isolated_runner_rejects_a_symbolic_link_before_backend_probe(self):
        plugin = plugin_manifest(
            runtime="docker",
            executor={"image": f"scanner@sha256:{'b' * 64}"},
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.bin"
            target.write_bytes(b"sample")
            link = root / "link.bin"
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest("symbolic links are unavailable")
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                PluginRunner().run(
                    plugin,
                    link,
                    root / "workspace",
                    approve_isolated_execution=True,
                )

    def test_zeek_json_logs_are_loaded_with_a_total_size_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "conn.log").write_text(
                '{"uid":"C1","service":"ssl"}\n', encoding="utf-8"
            )
            (root / "dns.log").write_text(
                '{"uid":"C1","query":"example.test"}\n', encoding="utf-8"
            )
            (root / "stdout.log").write_text("ignored", encoding="utf-8")
            logs = _load_zeek_logs(root, 1024)
            self.assertEqual(set(logs), {"conn", "dns"})
            self.assertEqual(logs["dns"][0]["query"], "example.test")
            with self.assertRaisesRegex(ValueError, "parser limit"):
                _load_zeek_logs(root, 1)

    def test_zeek_parser_collects_generated_log_files_after_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "capture.pcap"
            target.write_bytes(b"pcap")
            # Use valid JSONL while keeping the fake tool independent of Zeek installation.
            code = (
                "import json; from pathlib import Path; "
                "Path('conn.log').write_text(json.dumps(dict(uid='C1', service='dns')) + '\\n', encoding='utf-8')"
            )
            plugin = plugin_manifest(
                arguments=["-c", code],
                output_format="jsonl",
                result_parser="zeek",
            )
            result = PluginRunner().run(plugin, target, root / "workspace")
        self.assertEqual(result.status, RunStatus.SUCCESS)
        self.assertEqual(result.parsed_output["conn"][0]["uid"], "C1")
        self.assertIn("구조화 Log", result.interpretation["summary"])

    def test_suricata_eve_is_loaded_with_a_size_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "eve.json").write_text(
                '{"event_type":"alert","alert":{"signature":"test"}}\n', encoding="utf-8"
            )
            events = _load_suricata_eve(root, 1024)
            self.assertEqual(events[0]["event_type"], "alert")
            with self.assertRaisesRegex(ValueError, "parser limit"):
                _load_suricata_eve(root, 1)

    def test_suricata_parser_collects_generated_eve_after_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "capture.pcap"
            target.write_bytes(b"pcap")
            code = (
                "import json; from pathlib import Path; "
                "Path('eve.json').write_text(json.dumps(dict(event_type='flow', src_ip='192.0.2.1')) + '\\n', encoding='utf-8')"
            )
            plugin = plugin_manifest(
                arguments=["-c", code], output_format="jsonl", result_parser="suricata"
            )
            result = PluginRunner().run(plugin, target, root / "workspace")
        self.assertEqual(result.status, RunStatus.SUCCESS)
        self.assertEqual(result.parsed_output[0]["event_type"], "flow")
        self.assertIn("EVE Event", result.interpretation["summary"])


if __name__ == "__main__":
    unittest.main()
