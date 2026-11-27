import os
import tempfile
import unittest
from pathlib import Path

from twilight.plugin_paths import default_plugin_roots


class PluginPathTests(unittest.TestCase):
    def test_packaged_gui_finds_sibling_package_plugin_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "Twilight-install"
            executable = package / "Twilight" / "Twilight.exe"
            executable.parent.mkdir(parents=True)
            plugin_root = package / "plugins"
            plugin_root.mkdir()

            roots = default_plugin_roots(
                executable=str(executable),
                bundle_root="",
                working_directory=package / "Twilight",
                home=Path(directory) / "home",
                environment={},
            )

        self.assertIn(plugin_root.resolve(), roots)

    def test_extra_plugin_roots_are_deduplicated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "plugins"
            roots = default_plugin_roots(
                executable="",
                bundle_root="",
                working_directory=directory,
                home=Path(directory) / "home",
                environment={
                    "TWILIGHT_PLUGIN_PATH": os.pathsep.join((str(root), str(root)))
                },
            )

        self.assertEqual(roots.count(root.resolve()), 1)


if __name__ == "__main__":
    unittest.main()
