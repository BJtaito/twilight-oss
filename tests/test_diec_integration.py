import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from twilight.diagnostics import diagnose_external_tools
from twilight.plugins.manifest import PluginManifest
from twilight.plugins.runner import PluginRunner, RunStatus
from twilight.tool_connections import ToolConnectionStore

_MANIFEST = Path(__file__).resolve().parents[1] / "plugins" / "horsicq" / "die" / "plugin.json"


class DiecIntegrationTests(unittest.TestCase):
    def test_manual_connection_is_reported_by_doctor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tool = root / "diec.exe"
            tool.write_text("test fixture, never executed", encoding="utf-8")
            config = root / "connections.json"
            ToolConnectionStore(config).connect("diec", tool)
            probe = Mock(return_value=(0, "Detect It Easy 4.0.0"))
            rows = diagnose_external_tools(
                environment={"TWILIGHT_TOOL_CONNECTIONS": str(config)}, which=lambda name: None,
                version_probe=probe,
            )
            row = next(item for item in rows if item.id == "horsicq.die")
            self.assertTrue(row.ready)
            self.assertEqual(row.version, "Detect It Easy 4.0.0")
            probe.assert_any_call((str(tool.resolve()), "--version"))

    def test_manual_tool_reads_static_identification_json(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tool = root / "diec.exe"
            tool.write_bytes(b"tool fixture")
            target = root / "example with spaces.bin"
            target.write_bytes(b"ordinary file")
            plugin = PluginManifest.load(_MANIFEST)
            store = ToolConnectionStore(root / "connections.json")
            store.connect("diec", tool)
            runner = PluginRunner(connection_store=store, tool_root=root / "tools")
            process = Mock()
            process.poll.return_value = 0
            process.wait.return_value = 0
            data = {"detects": [{"filetype": "ELF64", "values": [
                {"type": "Compiler", "name": "Example compiler", "version": "1.2"},
            ]}]}

            def tool_run(command, **kwargs):
                self.assertEqual(command, [str(tool.resolve()), "--json", "--", str(target.resolve())])
                self.assertFalse(kwargs["shell"])
                kwargs["stdout"].write(json.dumps(data).encode("utf-8"))
                return process

            with patch("twilight.plugins.runner.subprocess.Popen", side_effect=tool_run) as popen:
                result = runner.run(plugin, target, root / "workspace")
            popen.assert_called_once()
            self.assertEqual(result.status, RunStatus.SUCCESS)
            self.assertEqual(result.parsed_output, data)
            self.assertIn("파일 형식: ELF64", result.interpretation["facts"])
            self.assertIn("Compiler · Example compiler · 1.2", result.interpretation["facts"])

    def test_nonlocal_folder_and_oversized_inputs_are_blocked_before_launch(self):
        plugin = PluginManifest.load(_MANIFEST)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            oversized = root / "large.bin"
            with oversized.open("wb") as output:
                output.truncate(64 * 1024 * 1024 + 1)
            with patch("twilight.plugins.runner.subprocess.Popen") as popen:
                for target in ("https://example.invalid/demo", root, oversized):
                    with self.subTest(target=target):
                        result = PluginRunner().run(plugin, target, root / "workspace")
                        self.assertEqual(result.status, RunStatus.BLOCKED)
                popen.assert_not_called()
