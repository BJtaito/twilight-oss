import json
import tempfile
import unittest
from pathlib import Path

from twilight.plugins.executors import ExecutorError, RuntimeExecutorManager
from twilight.plugins.manifest import PluginManifest


def plugin_manifest(runtime, executor, **overrides):
    data = {
        "schema_version": "1.0",
        "id": f"test.{runtime}",
        "name": f"Test {runtime}",
        "version": "1.0.0",
        "category": "utility",
        "accepts": ["file"],
        "runtime": runtime,
        "executable": "scanner",
        "arguments": ["--output", "{output_json}", "{target}"],
        "timeout_seconds": 30,
        "output_format": "text",
        "risk": "read_only",
        "permissions": {},
        "executor": executor,
    }
    data.update(overrides)
    return PluginManifest.from_dict(data)


class PluginExecutorTests(unittest.TestCase):
    def test_wsl_plan_uses_staged_target_and_offline_network_namespace(self):
        plugin = plugin_manifest("wsl", {"distribution": "Ubuntu-24.04"})

        def probe(command, _timeout):
            if "wslpath" in command:
                source = Path(command[-1])
                suffix = (
                    "/executor-input/target"
                    if source.name == "target"
                    and source.parent.name == "executor-input"
                    else "/artifacts"
                )
                return 0, f"/mnt/twilight{suffix}\n"
            return 0, ""

        manager = RuntimeExecutorManager(
            which=lambda command: "C:/Windows/System32/wsl.exe"
            if command == "wsl.exe"
            else None,
            probe=probe,
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "original.bin"
            target.write_bytes(b"payload")
            run_directory = root / "run"
            run_directory.mkdir()
            plan = manager.prepare(
                plugin,
                str(target),
                run_directory,
                run_id="12345678-1234-1234-1234-123456789abc",
                allow_private_target=False,
            )

        self.assertIn("unshare", plan.command)
        self.assertIn("--net", plan.command)
        self.assertIn("env", plan.command)
        self.assertIn("/mnt/twilight/executor-input/target", plan.guest_command)
        self.assertNotIn(str(target), plan.guest_command)
        self.assertEqual(plan.executor["network_mode"], "disabled_network_namespace")
        self.assertEqual(plan.executor["target_mode"], "read_only_staged_copy")

    def test_wsl_plan_does_not_claim_network_isolation_when_manifest_enables_it(self):
        plugin = plugin_manifest(
            "wsl",
            {"distribution": "Ubuntu-24.04"},
            accepts=["url"],
            risk="active",
            permissions={"network": True},
        )

        def probe(command, _timeout):
            if "wslpath" in command:
                return 0, "/mnt/twilight/artifacts\n"
            return 0, ""

        manager = RuntimeExecutorManager(
            which=lambda _command: "wsl.exe",
            probe=probe,
        )
        with tempfile.TemporaryDirectory() as directory:
            run_directory = Path(directory) / "run"
            run_directory.mkdir()
            plan = manager.prepare(
                plugin,
                "https://example.test/",
                run_directory,
                run_id="run-id",
                allow_private_target=False,
            )
        exec_index = plan.command.index("--exec")
        self.assertEqual(plan.command[exec_index + 1], "unshare")
        self.assertNotIn("--net", plan.command[exec_index:])
        self.assertEqual(plan.executor["network_mode"], "enabled_by_manifest")

    def test_docker_plan_enforces_digest_resources_and_read_only_input(self):
        image = f"registry.example/scanner@sha256:{'a' * 64}"
        plugin = plugin_manifest(
            "docker",
            {
                "image": image,
                "memory_mb": 2048,
                "cpu_count": 2,
                "pids_limit": 96,
            },
        )
        manager = RuntimeExecutorManager(
            which=lambda command: "/usr/bin/docker" if command == "docker" else None,
            probe=lambda _command, _timeout: (0, "27.5.1\n"),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "original.bin"
            target.write_bytes(b"payload")
            run_directory = root / "run"
            run_directory.mkdir()
            plan = manager.prepare(
                plugin,
                str(target),
                run_directory,
                run_id="12345678-1234-1234-1234-123456789abc",
                allow_private_target=False,
            )
            staged = run_directory / "executor-input" / "target"
            self.assertEqual(staged.read_bytes(), b"payload")

        self.assertEqual(plan.command[0:3], ["/usr/bin/docker", "run", "--rm"])
        self.assertIn("never", plan.command)
        self.assertIn("--read-only", plan.command)
        self.assertIn("ALL", plan.command)
        self.assertIn("no-new-privileges:true", plan.command)
        self.assertIn("none", plan.command)
        self.assertIn("2048m", plan.command)
        self.assertIn("2", plan.command)
        self.assertIn(image, plan.command)
        input_mount = next(
            item for item in plan.command
            if "target=/twilight/input" in item
        )
        self.assertTrue(input_mount.endswith(",readonly"))
        self.assertIn("/twilight/input/target", plan.guest_command)
        self.assertNotIn(str(target), plan.guest_command)
        self.assertEqual(
            plan.cancel_command,
            ["/usr/bin/docker", "rm", "--force", "twilight-123456781234"],
        )

    def test_docker_backend_failure_is_explicit_and_does_not_pull(self):
        plugin = plugin_manifest(
            "docker",
            {"image": f"scanner@sha256:{'b' * 64}"},
        )
        manager = RuntimeExecutorManager(
            which=lambda _command: "docker",
            probe=lambda _command, _timeout: (1, "daemon denied"),
        )
        availability = manager.availability(plugin)
        self.assertFalse(availability.ready)
        self.assertEqual(availability.status, "daemon_unavailable")
        self.assertIn("daemon denied", availability.message)

    def test_missing_docker_image_is_unavailable_without_a_pull(self):
        plugin = plugin_manifest(
            "docker",
            {"image": f"scanner@sha256:{'d' * 64}"},
        )
        commands = []

        def probe(command, _timeout):
            commands.append(tuple(command))
            if command[1:3] == ["image", "inspect"]:
                return 1, "No such image"
            return 0, "27.5.1"

        manager = RuntimeExecutorManager(
            which=lambda _command: "docker",
            probe=probe,
        )
        availability = manager.availability(plugin)
        self.assertFalse(availability.ready)
        self.assertEqual(availability.status, "image_unavailable")
        self.assertNotIn("pull", [part for command in commands for part in command])

    def test_vm_request_and_matching_attestation_are_verified(self):
        plugin = plugin_manifest(
            "vm",
            {
                "adapter": "twilight-vm-adapter",
                "profile": "malware-lab",
                "snapshot": "clean-v1",
            },
            risk="executes_target",
            permissions={"target_execution": True},
        )
        manager = RuntimeExecutorManager(
            which=lambda _command: "/opt/twilight-vm-adapter",
            probe=lambda _command, _timeout: (0, '{"version":"2.0"}'),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "sample.exe"
            target.write_bytes(b"MZ")
            run_directory = root / "run"
            run_directory.mkdir()
            plan = manager.prepare(
                plugin,
                str(target),
                run_directory,
                run_id="vm-run",
                allow_private_target=False,
            )
            request = json.loads(
                (run_directory / "executor-request.json").read_text(encoding="utf-8")
            )
            self.assertEqual(request["snapshot"], "clean-v1")
            self.assertFalse(
                request["required_attestation"]["original_target_mounted"]
            )
            plan.vm_attestation_path.write_text(
                json.dumps(
                    {
                        "document_type": "twilight-vm-executor-attestation",
                        "schema_version": "1.0",
                        "request_digest": plan.vm_request_digest,
                        "status": "completed",
                        "tool_exit_code": 0,
                        "snapshot_restored": True,
                        "network_mode": "disabled",
                        "original_target_mounted": False,
                        "target_mode": "read_only_staged_copy",
                        "target_execution": True,
                        "message": "clean snapshot restored",
                    }
                ),
                encoding="utf-8",
            )
            exit_code, attestation = manager.validate_vm_attestation(plan)
            self.assertEqual(exit_code, 0)
            self.assertTrue(attestation["snapshot_restored"])
            plan.vm_attestation_path.write_text(
                plan.vm_attestation_path.read_text(encoding="utf-8").replace(
                    '"snapshot_restored": true',
                    '"snapshot_restored": false',
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ExecutorError, "snapshot_restored"):
                manager.validate_vm_attestation(plan)
            request["timeout_seconds"] = 31
            (run_directory / "executor-request.json").write_text(
                json.dumps(request),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ExecutorError, "request digest changed"):
                manager.validate_vm_attestation(plan)

    def test_isolated_executor_rejects_symlink_target(self):
        plugin = plugin_manifest(
            "docker",
            {"image": f"scanner@sha256:{'c' * 64}"},
        )
        manager = RuntimeExecutorManager(
            which=lambda _command: "docker",
            probe=lambda _command, _timeout: (0, "27"),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.bin"
            target.write_bytes(b"payload")
            link = root / "link.bin"
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest("symbolic links are unavailable")
            run_directory = root / "run"
            run_directory.mkdir()
            with self.assertRaisesRegex(ExecutorError, "regular file"):
                manager.prepare(
                    plugin,
                    str(link),
                    run_directory,
                    run_id="run",
                    allow_private_target=False,
                )


if __name__ == "__main__":
    unittest.main()
