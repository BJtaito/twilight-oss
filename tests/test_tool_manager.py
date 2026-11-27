import hashlib
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from twilight.plugins.manifest import PluginManifest
from twilight.plugins.runner import PluginRunner
from twilight.tooling import (
    InstallStatus,
    ReleaseAsset,
    ToolInstaller,
    ToolManagerError,
    ToolStore,
    current_platform_key,
)
from twilight.tooling.spec import ToolInstallationSpec, ToolSpecError


def managed_plugin(*, executable_glob="**/managed-tool", asset_name="tool.zip"):
    return PluginManifest.from_dict(
        {
            "schema_version": "1.0",
            "id": "test.managed",
            "name": "Managed Tool",
            "version": "1.0.0",
            "category": "utility",
            "accepts": ["file"],
            "runtime": "host",
            "executable": "managed-tool",
            "arguments": ["{target}"],
            "timeout_seconds": 10,
            "output_format": "text",
            "risk": "read_only",
            "permissions": {},
            "installation": {
                "kind": "github-release",
                "source_repository": "https://github.com/example/managed-tool",
                "source_tag": "v1.2.3",
                "tested_tool_version": "1.2.3",
                "license": "Apache-2.0",
                "assets": {
                    current_platform_key(): {
                        "asset_name": asset_name,
                        "executable_glob": executable_glob,
                    }
                },
            },
        }
    )


def zip_bytes(entries):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "asset.zip"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, content in entries.items():
                archive.writestr(name, content)
        return path.read_bytes()


class FakeReleaseClient:
    def __init__(self, payload, *, upstream_digest=True):
        self.payload = payload
        digest = hashlib.sha256(payload).hexdigest() if upstream_digest else None
        self.asset = ReleaseAsset("tool.zip", "https://github.com/example/tool.zip", len(payload), digest)
        self.resolve_calls = 0
        self.download_calls = 0

    def resolve(self, spec, asset_spec):
        self.resolve_calls += 1
        if asset_spec.asset_name != self.asset.name:
            raise AssertionError("unexpected asset name")
        return self.asset

    def download(self, asset, destination):
        self.download_calls += 1
        destination.write_bytes(self.payload)
        return hashlib.sha256(self.payload).hexdigest(), len(self.payload)


class ToolManagerTests(unittest.TestCase):
    def test_host_tool_manager_does_not_install_into_isolated_runtimes(self):
        data = managed_plugin().to_dict()
        data["runtime"] = "docker"
        data["executor"] = {
            "image": f"scanner@sha256:{'f' * 64}",
        }
        plugin = PluginManifest.from_dict(data)
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ToolManagerError, "inside the declared"):
                ToolInstaller(directory).install(
                    plugin,
                    approve_download=True,
                )

    def test_tool_version_cannot_escape_the_install_root(self):
        plugin = managed_plugin()
        data = plugin.to_dict()
        data["accepts"] = list(data["accepts"])
        data["arguments"] = list(data["arguments"])
        data["environment"] = list(data["environment"])
        data["installation"]["tested_tool_version"] = "../../outside"
        with self.assertRaisesRegex(ToolSpecError, "tested_tool_version"):
            ToolInstallationSpec.from_manifest(PluginManifest.from_dict(data))

    def test_download_is_blocked_before_release_metadata_lookup(self):
        client = FakeReleaseClient(zip_bytes({"managed-tool": b"tool"}))
        with tempfile.TemporaryDirectory() as directory:
            result = ToolInstaller(directory, release_client=client).install(managed_plugin())
        self.assertEqual(result.status, InstallStatus.BLOCKED)
        self.assertEqual(client.resolve_calls, 0)
        self.assertEqual(client.download_calls, 0)

    def test_verified_release_is_installed_and_every_file_is_recorded(self):
        payload = zip_bytes(
            {"bundle/managed-tool": b"#!/bin/sh\nprintf managed", "bundle/LICENSE": b"license"}
        )
        client = FakeReleaseClient(payload)
        with tempfile.TemporaryDirectory() as directory:
            plugin = managed_plugin()
            installer = ToolInstaller(directory, release_client=client)
            result = installer.install(plugin, approve_download=True)
            verification = installer.store.verify(plugin)
            record = json.loads(
                (Path(result.install_directory) / "install.json").read_text(encoding="utf-8")
            )
            resolved = installer.store.resolve(plugin)
        self.assertEqual(result.status, InstallStatus.INSTALLED)
        self.assertTrue(result.verified)
        self.assertTrue(verification.valid)
        self.assertEqual(len(record["files"]), 2)
        self.assertEqual(resolved, result.executable)

    def test_asset_without_upstream_digest_is_blocked_by_default(self):
        payload = zip_bytes({"managed-tool": b"tool"})
        client = FakeReleaseClient(payload, upstream_digest=False)
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ToolManagerError, "no SHA-256 digest"):
                ToolInstaller(directory, release_client=client).install(
                    managed_plugin(), approve_download=True
                )
        self.assertEqual(client.download_calls, 0)

    def test_digest_mismatch_does_not_leave_an_installation(self):
        payload = zip_bytes({"managed-tool": b"tool"})
        client = FakeReleaseClient(payload)
        client.asset = ReleaseAsset(
            client.asset.name,
            client.asset.url,
            client.asset.size,
            "0" * 64,
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ToolManagerError, "SHA-256 mismatch"):
                ToolInstaller(root, release_client=client).install(
                    managed_plugin(), approve_download=True
                )
            installed_files = [path for path in root.rglob("*") if path.name == "install.json"]
        self.assertEqual(installed_files, [])

    def test_zip_path_traversal_is_rejected(self):
        payload = zip_bytes({"../escape.exe": b"bad", "managed-tool": b"tool"})
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ToolManagerError, "unsafe ZIP member"):
                ToolInstaller(
                    directory,
                    release_client=FakeReleaseClient(payload),
                ).install(managed_plugin(), approve_download=True)

    def test_windows_device_and_alternate_stream_paths_are_rejected(self):
        for unsafe_name in ("CON.exe", "bundle/tool.exe:payload"):
            with self.subTest(unsafe_name=unsafe_name):
                payload = zip_bytes({unsafe_name: b"bad", "managed-tool": b"tool"})
                with tempfile.TemporaryDirectory() as directory:
                    with self.assertRaisesRegex(ToolManagerError, "unsafe ZIP member"):
                        ToolInstaller(
                            directory,
                            release_client=FakeReleaseClient(payload),
                        ).install(managed_plugin(), approve_download=True)

    def test_tampering_is_reported_and_runner_will_not_use_the_tool(self):
        payload = zip_bytes({"managed-tool": b"original"})
        with tempfile.TemporaryDirectory() as directory:
            plugin = managed_plugin()
            installer = ToolInstaller(directory, release_client=FakeReleaseClient(payload))
            result = installer.install(plugin, approve_download=True)
            Path(result.executable).write_bytes(b"tampered")
            verification = ToolStore(directory).verify(plugin)
            available, reason = PluginRunner(tool_root=directory).availability(plugin)
        self.assertFalse(verification.valid)
        self.assertIn("hash mismatch", verification.message)
        self.assertFalse(available)
        self.assertIn("executable not found", reason)

    def test_runner_discovers_a_valid_managed_executable(self):
        payload = zip_bytes({"managed-tool": b"managed executable"})
        with tempfile.TemporaryDirectory() as directory:
            plugin = managed_plugin()
            result = ToolInstaller(
                directory, release_client=FakeReleaseClient(payload)
            ).install(plugin, approve_download=True)
            available, reason = PluginRunner(tool_root=directory).availability(plugin)
        self.assertTrue(available)
        self.assertEqual(reason, result.executable)


if __name__ == "__main__":
    unittest.main()
