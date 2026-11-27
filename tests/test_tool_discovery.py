import tempfile
import unittest
from pathlib import Path

from twilight.tool_discovery import discover_executable, discover_ghidra_headless


class ToolDiscoveryTests(unittest.TestCase):
    def test_tshark_is_discovered_from_32_bit_wireshark_location(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / "Wireshark" / "tshark.exe"
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"MZ")

            resolved = discover_executable(
                "tshark",
                environment={"ProgramFiles(x86)": str(root)},
                which=lambda _name: None,
            )

        self.assertEqual(resolved, str(executable.resolve()))

    def test_ghidra_headless_is_discovered_from_explicit_tool_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            executable = (
                root
                / "nsa.ghidra-headless"
                / "12.1.2"
                / "windows-amd64"
                / "ghidra_12.1.2_PUBLIC"
                / "support"
                / "analyzeHeadless.bat"
            )
            executable.parent.mkdir(parents=True)
            executable.write_text("@echo off\n", encoding="utf-8")

            resolved = discover_ghidra_headless(
                environment={"TWILIGHT_TOOL_ROOT": str(root)},
                which=lambda _name: None,
            )

        self.assertEqual(resolved, str(executable.resolve()))


if __name__ == "__main__":
    unittest.main()
