import json
import tempfile
import unittest
from pathlib import Path

from twilight.plugins.manifest import PluginManifest, PluginManifestError
from twilight.plugins.registry import PluginRegistry


def manifest_data(**overrides):
    data = {
        "schema_version": "1.0",
        "id": "test.echo",
        "name": "Test Echo",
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
    return data


class PluginManifestTests(unittest.TestCase):
    def test_valid_manifest_is_normalized(self):
        plugin = PluginManifest.from_dict(manifest_data(accepts=["FILE", "file"]))
        self.assertEqual(plugin.id, "test.echo")
        self.assertEqual(plugin.accepts, ("file",))
        self.assertFalse(plugin.requires_approval)

    def test_unknown_placeholder_is_rejected(self):
        with self.assertRaisesRegex(PluginManifestError, "unsupported placeholder"):
            PluginManifest.from_dict(manifest_data(arguments=["{target}", "{secret}"]))

    def test_read_only_plugin_cannot_request_active_permissions(self):
        with self.assertRaisesRegex(PluginManifestError, "read_only"):
            PluginManifest.from_dict(
                manifest_data(permissions={"network": True})
            )

    def test_result_parser_requires_structured_output(self):
        with self.assertRaisesRegex(PluginManifestError, "json or jsonl"):
            PluginManifest.from_dict(manifest_data(result_parser="capa"))

    def test_jsonl_result_parser_is_supported(self):
        plugin = PluginManifest.from_dict(
            manifest_data(output_format="jsonl", result_parser="nuclei")
        )
        self.assertEqual(plugin.output_format.value, "jsonl")

    def test_unknown_result_parser_is_rejected(self):
        with self.assertRaisesRegex(PluginManifestError, "unknown result_parser"):
            PluginManifest.from_dict(
                manifest_data(output_format="json", result_parser="arbitrary.module")
            )

    def test_wsl_runtime_requires_a_distribution_and_no_host_environment(self):
        plugin = PluginManifest.from_dict(
            manifest_data(
                runtime="wsl",
                executor={"distribution": "Ubuntu-24.04"},
            )
        )
        self.assertEqual(plugin.executor.distribution, "Ubuntu-24.04")
        with self.assertRaisesRegex(PluginManifestError, "environment"):
            PluginManifest.from_dict(
                manifest_data(
                    runtime="wsl",
                    environment=["TOKEN"],
                    executor={"distribution": "Ubuntu-24.04"},
                )
            )

    def test_docker_runtime_requires_an_immutable_image_digest(self):
        with self.assertRaisesRegex(PluginManifestError, "immutable"):
            PluginManifest.from_dict(
                manifest_data(runtime="docker", executor={"image": "tool:latest"})
            )
        plugin = PluginManifest.from_dict(
            manifest_data(
                runtime="docker",
                executor={
                    "image": f"registry.example/tool@sha256:{'a' * 64}",
                    "memory_mb": 2048,
                    "cpu_count": 2,
                    "pids_limit": 128,
                    "user": "1000:1000",
                },
            )
        )
        self.assertEqual(plugin.executor.memory_mb, 2048)
        self.assertEqual(plugin.executor.user, "1000:1000")
        round_tripped = PluginManifest.from_dict(plugin.to_dict())
        self.assertEqual(round_tripped, plugin)
        with self.assertRaisesRegex(PluginManifestError, "non-zero"):
            PluginManifest.from_dict(
                manifest_data(
                    runtime="docker",
                    executor={
                        "image": f"registry.example/tool@sha256:{'a' * 64}",
                        "user": "0:0",
                    },
                )
            )

    def test_vm_runtime_requires_adapter_profile_and_clean_snapshot(self):
        with self.assertRaisesRegex(PluginManifestError, "executor.snapshot"):
            PluginManifest.from_dict(
                manifest_data(
                    runtime="vm",
                    executor={"adapter": "twilight-vm", "profile": "malware-lab"},
                )
            )
        plugin = PluginManifest.from_dict(
            manifest_data(
                runtime="vm",
                executor={
                    "adapter": "twilight-vm",
                    "profile": "malware-lab",
                    "snapshot": "clean-v1",
                },
            )
        )
        self.assertEqual(plugin.executor.snapshot, "clean-v1")
        self.assertEqual(
            set(plugin.to_dict()["executor"]),
            {"adapter", "profile", "snapshot"},
        )

    def test_executor_fields_are_runtime_specific(self):
        with self.assertRaisesRegex(PluginManifestError, "not valid"):
            PluginManifest.from_dict(
                manifest_data(
                    runtime="wsl",
                    executor={
                        "distribution": "Ubuntu",
                        "image": f"tool@sha256:{'b' * 64}",
                    },
                )
            )
        with self.assertRaisesRegex(PluginManifestError, "not valid"):
            PluginManifest.from_dict(
                manifest_data(executor={"distribution": "Ubuntu"})
            )

    def test_duplicate_ids_are_rejected_across_roots(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("one", "two"):
                plugin_dir = root / name
                plugin_dir.mkdir()
                (plugin_dir / "plugin.json").write_text(
                    json.dumps(manifest_data()), encoding="utf-8"
                )
            with self.assertRaisesRegex(PluginManifestError, "duplicate plugin id"):
                PluginRegistry.discover([root])


if __name__ == "__main__":
    unittest.main()
