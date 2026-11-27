import json
import tempfile
import unittest
from pathlib import Path

from twilight.tool_connections import (
    ToolConnectionError,
    ToolConnectionStore,
    resolve_tool_selection,
)
from twilight.tool_discovery import discover_executable, discover_ghidra_headless


class ToolConnectionTests(unittest.TestCase):
    def test_wireshark_gui_selection_resolves_sibling_tshark(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "Wireshark"
            root.mkdir()
            wireshark = root / "Wireshark.exe"
            tshark = root / "tshark.exe"
            wireshark.write_bytes(b"MZ")
            tshark.write_bytes(b"MZ")

            resolved = resolve_tool_selection("tshark", wireshark)

        self.assertEqual(resolved, str(tshark.resolve()))

    def test_ghidra_folder_and_launcher_resolve_headless_entrypoint(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "ghidra_12.1.2_PUBLIC"
            headless = root / "support" / "analyzeHeadless.bat"
            headless.parent.mkdir(parents=True)
            headless.write_text("@echo off", encoding="utf-8")
            launcher = root / "ghidraRun.bat"
            launcher.write_text("@echo off", encoding="utf-8")

            from_folder = resolve_tool_selection("analyzeHeadless", root)
            from_launcher = resolve_tool_selection("analyzeHeadless", launcher)

        self.assertEqual(from_folder, str(headless.resolve()))
        self.assertEqual(from_launcher, str(headless.resolve()))

    def test_connection_is_persisted_and_used_before_path_discovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / "nuclei.exe"
            executable.write_bytes(b"MZ")
            settings = root / "tool-connections.json"
            store = ToolConnectionStore(settings)

            connected = store.connect("nuclei", executable)
            resolved = discover_executable(
                "nuclei",
                environment={"TWILIGHT_TOOL_CONNECTIONS": str(settings)},
                which=lambda _name: None,
            )

            self.assertEqual(connected, str(executable.resolve()))
            self.assertEqual(resolved, connected)
            self.assertTrue(store.disconnect("nuclei"))
            self.assertIsNone(store.resolve("nuclei"))

    def test_saved_ghidra_connection_is_used_by_headless_discovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            headless = root / "support" / "analyzeHeadless.bat"
            headless.parent.mkdir()
            headless.write_text("@echo off", encoding="utf-8")
            settings = root / "tool-connections.json"
            ToolConnectionStore(settings).connect("analyzeHeadless", root)

            resolved = discover_ghidra_headless(
                environment={"TWILIGHT_TOOL_CONNECTIONS": str(settings)},
                which=lambda _name: None,
            )

        self.assertEqual(resolved, str(headless.resolve()))

    def test_invalid_document_is_not_silently_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = Path(directory) / "tool-connections.json"
            settings.write_text(json.dumps({"schema_version": "9"}), encoding="utf-8")
            executable = Path(directory) / "capa.exe"
            executable.write_bytes(b"MZ")

            with self.assertRaises(ToolConnectionError):
                ToolConnectionStore(settings).connect("capa", executable)


if __name__ == "__main__":
    unittest.main()
