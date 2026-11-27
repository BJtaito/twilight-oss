from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from twilight.plugins.manifest import PluginManifest, PluginRuntime
from twilight.tool_discovery import discover_executable


class ExecutorError(RuntimeError):
    """Raised when a runtime cannot create or verify a bounded execution."""


@dataclass(frozen=True, slots=True)
class RuntimeAvailability:
    runtime: str
    ready: bool
    status: str
    executable: str | None
    version: str | None
    message: str
    isolation_boundary: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(slots=True)
class ExecutionPlan:
    runtime: PluginRuntime
    command: list[str]
    guest_command: list[str]
    cwd: Path
    environment: dict[str, str]
    artifact_directory: Path
    executor: dict[str, Any]
    cancel_command: list[str] | None = None
    vm_attestation_path: Path | None = None
    vm_request_path: Path | None = None
    vm_request_digest: str | None = None
    expected_network_mode: str | None = None


Probe = Callable[[Sequence[str], int], tuple[int, str]]
Which = Callable[[str], str | None]

_ISOLATED_RUNTIMES = frozenset(
    {PluginRuntime.WSL, PluginRuntime.DOCKER, PluginRuntime.VM}
)
_GUEST_PATH = (
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)
_VM_ATTESTATION_FIELDS = frozenset(
    {
        "document_type",
        "schema_version",
        "request_digest",
        "status",
        "tool_exit_code",
        "snapshot_restored",
        "network_mode",
        "original_target_mounted",
        "target_mode",
        "target_execution",
        "message",
    }
)


class RuntimeExecutorManager:
    """Build runtime commands without invoking a shell or exposing the original file."""

    def __init__(
        self,
        *,
        which: Which = discover_executable,
        probe: Probe | None = None,
    ) -> None:
        self.which = which
        self.probe = _probe_command if probe is None else probe

    def availability(self, plugin: PluginManifest) -> RuntimeAvailability:
        if plugin.runtime is PluginRuntime.WSL:
            return self._wsl_availability(plugin)
        if plugin.runtime is PluginRuntime.DOCKER:
            return self._docker_availability(plugin)
        if plugin.runtime is PluginRuntime.VM:
            return self._vm_availability(plugin)
        return RuntimeAvailability(
            runtime=plugin.runtime.value,
            ready=False,
            status="unsupported_runtime",
            executable=None,
            version=None,
            message=f"{plugin.runtime.value} does not use an isolated executor",
            isolation_boundary="No isolated runtime boundary was selected.",
        )

    def prepare(
        self,
        plugin: PluginManifest,
        target: str,
        run_directory: Path,
        *,
        run_id: str,
        allow_private_target: bool,
    ) -> ExecutionPlan:
        if plugin.runtime not in _ISOLATED_RUNTIMES:
            raise ExecutorError(f"runtime={plugin.runtime.value} is not an isolated executor")

        availability = self.availability(plugin)
        if not availability.ready or availability.executable is None:
            raise ExecutorError(availability.message)

        input_directory = run_directory / "executor-input"
        artifact_directory = run_directory / "artifacts"
        input_directory.mkdir()
        artifact_directory.mkdir()
        staged_target = _stage_target(plugin, target, input_directory)

        if plugin.runtime is PluginRuntime.WSL:
            return self._prepare_wsl(
                plugin,
                target,
                staged_target,
                run_directory,
                artifact_directory,
                availability,
                allow_private_target=allow_private_target,
            )
        if plugin.runtime is PluginRuntime.DOCKER:
            return self._prepare_docker(
                plugin,
                target,
                staged_target,
                run_directory,
                artifact_directory,
                availability,
                run_id=run_id,
                allow_private_target=allow_private_target,
            )
        return self._prepare_vm(
            plugin,
            target,
            staged_target,
            run_directory,
            artifact_directory,
            availability,
            run_id=run_id,
            allow_private_target=allow_private_target,
        )

    def finalize(self, plan: ExecutionPlan) -> None:
        if plan.runtime is PluginRuntime.DOCKER and os.name != "nt":
            try:
                plan.artifact_directory.chmod(0o700)
            except OSError:
                pass

    def validate_vm_attestation(
        self,
        plan: ExecutionPlan,
    ) -> tuple[int, dict[str, Any]]:
        path = plan.vm_attestation_path
        if path is None or plan.vm_request_digest is None:
            raise ExecutorError("VM execution plan is missing its attestation contract")
        request_path = plan.vm_request_path
        if request_path is None:
            raise ExecutorError("VM execution plan is missing its immutable request")
        try:
            request_size = request_path.stat().st_size
        except OSError as exc:
            raise ExecutorError(f"VM executor request changed after launch: {exc}") from exc
        if (
            request_size <= 0
            or request_size > 1024 * 1024
            or request_path.is_symlink()
            or not request_path.is_file()
        ):
            raise ExecutorError("VM executor request changed after launch")
        try:
            request_document = json.loads(
                request_path.read_text(encoding="utf-8-sig")
            )
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ExecutorError(f"VM executor request changed after launch: {exc}") from exc
        if not isinstance(request_document, Mapping):
            raise ExecutorError("VM executor request changed after launch")
        request_copy = dict(request_document)
        recorded_request_digest = request_copy.pop("request_digest", None)
        if (
            recorded_request_digest != plan.vm_request_digest
            or _canonical_digest(request_copy) != plan.vm_request_digest
        ):
            raise ExecutorError("VM executor request digest changed after launch")
        try:
            size = path.stat().st_size
        except OSError as exc:
            raise ExecutorError("VM adapter did not produce executor-attestation.json") from exc
        if size <= 0 or size > 1024 * 1024 or path.is_symlink() or not path.is_file():
            raise ExecutorError("VM executor attestation must be a regular JSON file up to 1 MiB")
        try:
            document = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ExecutorError(f"VM executor attestation is invalid JSON: {exc}") from exc
        if not isinstance(document, Mapping):
            raise ExecutorError("VM executor attestation root must be an object")
        unknown = set(document) - _VM_ATTESTATION_FIELDS
        if unknown:
            raise ExecutorError(
                f"VM executor attestation has unknown fields: {', '.join(sorted(unknown))}"
            )
        expected = {
            "document_type": "twilight-vm-executor-attestation",
            "schema_version": "1.0",
            "request_digest": plan.vm_request_digest,
            "status": "completed",
            "snapshot_restored": True,
            "network_mode": plan.expected_network_mode,
            "original_target_mounted": False,
        }
        request_target_mode = request_document.get("target_mode")
        request_target_execution = request_document.get("target_execution")
        expected["target_mode"] = request_target_mode
        expected["target_execution"] = request_target_execution
        for key, value in expected.items():
            if document.get(key) != value:
                raise ExecutorError(
                    f"VM executor attestation field {key} does not match the request"
                )
        exit_code = document.get("tool_exit_code")
        if isinstance(exit_code, bool) or not isinstance(exit_code, int):
            raise ExecutorError("VM executor attestation tool_exit_code must be an integer")
        return exit_code, dict(document)

    def _wsl_availability(self, plugin: PluginManifest) -> RuntimeAvailability:
        assert plugin.executor is not None
        assert plugin.executor.distribution is not None
        executable = self.which("wsl.exe")
        boundary = (
            "A fresh user/network namespace disables networking for offline runs, and "
            "only a staged target path is passed to the tool. WSL host-drive mounts and "
            "the selected distribution remain outside TWILIGHT's filesystem control."
        )
        if executable is None:
            return RuntimeAvailability(
                "wsl",
                False,
                "not_found",
                None,
                None,
                "wsl.exe was not found",
                boundary,
            )
        distribution = plugin.executor.distribution
        command = [
            executable,
            "--distribution",
            distribution,
            "--exec",
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
            "timeout",
            "2s",
            "true",
        ]
        try:
            exit_code, output = self.probe(command, 8)
        except (OSError, subprocess.SubprocessError) as exc:
            return RuntimeAvailability(
                "wsl",
                False,
                "probe_failed",
                executable,
                None,
                f"WSL2 distribution or isolation probe failed: {exc}",
                boundary,
            )
        if exit_code != 0:
            detail = _first_line(output) or f"exit code {exit_code}"
            return RuntimeAvailability(
                "wsl",
                False,
                "isolation_unavailable",
                executable,
                None,
                f"WSL2 distribution cannot create the required network namespace: {detail}",
                boundary,
            )
        return RuntimeAvailability(
            "wsl",
            True,
            "ready",
            executable,
            distribution,
            f"WSL2 distribution {distribution} passed the offline namespace probe",
            boundary,
        )

    def _docker_availability(self, plugin: PluginManifest) -> RuntimeAvailability:
        assert plugin.executor is not None
        executable = self.which("docker")
        boundary = (
            "The container uses an immutable image reference, read-only root filesystem, "
            "dropped capabilities, bounded resources, a staged input mount and an isolated "
            "output mount. The Docker daemon, image contents and host kernel are trusted."
        )
        if executable is None:
            return RuntimeAvailability(
                "docker",
                False,
                "not_found",
                None,
                None,
                "docker CLI was not found",
                boundary,
            )
        try:
            exit_code, output = self.probe(
                [executable, "version", "--format", "{{.Server.Version}}"],
                8,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return RuntimeAvailability(
                "docker",
                False,
                "probe_failed",
                executable,
                None,
                f"Docker daemon probe failed: {exc}",
                boundary,
            )
        if exit_code != 0:
            detail = _first_line(output) or f"exit code {exit_code}"
            return RuntimeAvailability(
                "docker",
                False,
                "daemon_unavailable",
                executable,
                None,
                f"Docker daemon is unavailable: {detail}",
                boundary,
            )
        assert plugin.executor.image is not None
        try:
            image_code, image_output = self.probe(
                [
                    executable,
                    "image",
                    "inspect",
                    "--format",
                    "{{.Id}}",
                    plugin.executor.image,
                ],
                8,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return RuntimeAvailability(
                "docker",
                False,
                "image_probe_failed",
                executable,
                _first_line(output),
                f"Immutable Docker image probe failed: {exc}",
                boundary,
            )
        if image_code != 0:
            detail = _first_line(image_output) or f"exit code {image_code}"
            return RuntimeAvailability(
                "docker",
                False,
                "image_unavailable",
                executable,
                _first_line(output),
                (
                    "Immutable Docker image is not present locally and TWILIGHT will not "
                    f"pull it automatically: {detail}"
                ),
                boundary,
            )
        return RuntimeAvailability(
            "docker",
            True,
            "ready",
            executable,
            _first_line(output),
            "Docker daemon is available; the immutable image is never pulled automatically",
            boundary,
        )

    def _vm_availability(self, plugin: PluginManifest) -> RuntimeAvailability:
        assert plugin.executor is not None
        assert plugin.executor.adapter is not None
        assert plugin.executor.profile is not None
        assert plugin.executor.snapshot is not None
        executable = self.which(plugin.executor.adapter)
        boundary = (
            "A configured VM adapter must restore the declared clean snapshot, copy the "
            "staged target instead of mounting the original, enforce the requested network "
            "mode and return a matching attestation. The adapter, hypervisor and base image "
            "remain trusted external components."
        )
        if executable is None:
            return RuntimeAvailability(
                "vm",
                False,
                "not_found",
                None,
                None,
                f"VM adapter was not found: {plugin.executor.adapter}",
                boundary,
            )
        command = [
            executable,
            "probe",
            "--profile",
            plugin.executor.profile,
            "--snapshot",
            plugin.executor.snapshot,
            "--json",
        ]
        try:
            exit_code, output = self.probe(command, 15)
        except (OSError, subprocess.SubprocessError) as exc:
            return RuntimeAvailability(
                "vm",
                False,
                "probe_failed",
                executable,
                None,
                f"VM adapter probe failed: {exc}",
                boundary,
            )
        if exit_code != 0:
            detail = _first_line(output) or f"exit code {exit_code}"
            return RuntimeAvailability(
                "vm",
                False,
                "profile_unavailable",
                executable,
                None,
                f"VM profile or clean snapshot is unavailable: {detail}",
                boundary,
            )
        return RuntimeAvailability(
            "vm",
            True,
            "ready",
            executable,
            _probe_version_value(output),
            "VM adapter confirmed the configured profile and clean snapshot",
            boundary,
        )

    def _prepare_wsl(
        self,
        plugin: PluginManifest,
        original_target: str,
        staged_target: Path | None,
        run_directory: Path,
        artifact_directory: Path,
        availability: RuntimeAvailability,
        *,
        allow_private_target: bool,
    ) -> ExecutionPlan:
        assert plugin.executor is not None
        assert plugin.executor.distribution is not None
        assert availability.executable is not None
        distribution = plugin.executor.distribution
        guest_run = self._wsl_path(
            availability.executable, distribution, artifact_directory
        )
        guest_target = (
            original_target
            if staged_target is None
            else self._wsl_path(availability.executable, distribution, staged_target)
        )
        placeholders = _guest_placeholders(
            guest_target,
            guest_run,
            allow_private_target=allow_private_target,
        )
        guest_command = _guest_command(plugin, placeholders)
        command = [
            availability.executable,
            "--distribution",
            distribution,
            "--cd",
            guest_run,
            "--exec",
        ]
        isolation_controls = [
            "fresh user namespace",
            "staged target copy",
            "bounded host timeout",
            "minimal guest environment",
        ]
        if not plugin.permissions.network:
            command.extend(["unshare", "--user", "--map-root-user", "--net"])
            isolation_controls.append("fresh network namespace")
        else:
            command.extend(["unshare", "--user", "--map-root-user"])
        command.extend(
            [
                "timeout",
                "--signal=TERM",
                "--kill-after=2s",
                f"{plugin.timeout_seconds}s",
                "env",
                "-i",
                f"PATH={_GUEST_PATH}",
                "HOME=/tmp",
                "LANG=C.UTF-8",
                f"TWILIGHT_PLUGIN_ID={plugin.id}",
                f"TWILIGHT_PLUGIN_VERSION={plugin.version}",
                *guest_command,
            ]
        )
        return ExecutionPlan(
            runtime=PluginRuntime.WSL,
            command=command,
            guest_command=guest_command,
            cwd=run_directory,
            environment=_host_executor_environment(),
            artifact_directory=artifact_directory,
            executor={
                **availability.to_dict(),
                "network_mode": (
                    "enabled_by_manifest"
                    if plugin.permissions.network
                    else "disabled_network_namespace"
                ),
                "target_mode": _target_mode(plugin, staged_target),
                "isolation_controls": isolation_controls,
                "limitations": [
                    "WSL distribution contents are not measured by TWILIGHT.",
                    "WSL host-drive mounts remain reachable if the guest process discovers them.",
                    "DrvFS permissions do not prove staged-target non-execution or read-only enforcement.",
                    "Early cancellation is best effort; the guest timeout remains the final process bound.",
                    *(
                        [
                            "Enabled networking is not restricted to the original URL destination."
                        ]
                        if plugin.permissions.network
                        else []
                    ),
                ],
            },
        )

    def _prepare_docker(
        self,
        plugin: PluginManifest,
        original_target: str,
        staged_target: Path | None,
        run_directory: Path,
        artifact_directory: Path,
        availability: RuntimeAvailability,
        *,
        run_id: str,
        allow_private_target: bool,
    ) -> ExecutionPlan:
        assert plugin.executor is not None
        assert plugin.executor.image is not None
        assert availability.executable is not None
        for path in (artifact_directory, staged_target.parent if staged_target else None):
            if path is not None and "," in str(path):
                raise ExecutorError("Docker bind-mount paths cannot contain commas")
        if os.name != "nt":
            artifact_directory.chmod(0o777)
        guest_run = "/twilight/run"
        guest_target = (
            original_target if staged_target is None else "/twilight/input/target"
        )
        placeholders = _guest_placeholders(
            guest_target,
            guest_run,
            allow_private_target=allow_private_target,
        )
        guest_command = _guest_command(plugin, placeholders)
        container_name = f"twilight-{run_id.replace('-', '')[:12]}"
        network_mode = "bridge" if plugin.permissions.network else "none"
        command = [
            availability.executable,
            "run",
            "--rm",
            "--pull",
            "never",
            "--name",
            container_name,
            "--init",
            "--read-only",
            "--network",
            network_mode,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            str(plugin.executor.pids_limit),
            "--memory",
            f"{plugin.executor.memory_mb}m",
            "--cpus",
            str(plugin.executor.cpu_count),
            "--user",
            plugin.executor.user,
            "--workdir",
            guest_run,
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=64m",
            "--mount",
            f"type=bind,source={artifact_directory},target={guest_run}",
        ]
        if staged_target is not None:
            mount = (
                f"type=bind,source={staged_target.parent},target=/twilight/input"
            )
            if not plugin.permissions.target_write:
                mount += ",readonly"
            command.extend(["--mount", mount])
        command.extend([plugin.executor.image, *guest_command])
        return ExecutionPlan(
            runtime=PluginRuntime.DOCKER,
            command=command,
            guest_command=guest_command,
            cwd=run_directory,
            environment=_host_executor_environment(),
            artifact_directory=artifact_directory,
            cancel_command=[
                availability.executable,
                "rm",
                "--force",
                container_name,
            ],
            executor={
                **availability.to_dict(),
                "image": plugin.executor.image,
                "network_mode": (
                    "enabled_by_manifest" if plugin.permissions.network else "disabled"
                ),
                "target_mode": _target_mode(plugin, staged_target),
                "resource_limits": {
                    "memory_mb": plugin.executor.memory_mb,
                    "cpu_count": plugin.executor.cpu_count,
                    "pids_limit": plugin.executor.pids_limit,
                },
                "isolation_controls": [
                    "immutable image digest",
                    "read-only root filesystem",
                    "all Linux capabilities dropped",
                    "no-new-privileges",
                    "non-root uid:gid",
                    "bounded memory, CPU and process count",
                    "staged target bind mount",
                    "isolated output bind mount",
                ],
                "limitations": [
                    "Image artifact signatures and contents are not verified by TWILIGHT.",
                    "Docker daemon and host kernel isolation are trusted.",
                    *(
                        [
                            "Enabled container networking is not restricted to the original URL destination."
                        ]
                        if plugin.permissions.network
                        else []
                    ),
                ],
            },
        )

    def _prepare_vm(
        self,
        plugin: PluginManifest,
        original_target: str,
        staged_target: Path | None,
        run_directory: Path,
        artifact_directory: Path,
        availability: RuntimeAvailability,
        *,
        run_id: str,
        allow_private_target: bool,
    ) -> ExecutionPlan:
        assert plugin.executor is not None
        assert plugin.executor.profile is not None
        assert plugin.executor.snapshot is not None
        assert availability.executable is not None
        guest_run = "/twilight/run"
        guest_target = (
            original_target if staged_target is None else "/twilight/input/target"
        )
        placeholders = _guest_placeholders(
            guest_target,
            guest_run,
            allow_private_target=allow_private_target,
        )
        guest_command = _guest_command(plugin, placeholders)
        network_mode = "enabled_by_manifest" if plugin.permissions.network else "disabled"
        request_document = {
            "document_type": "twilight-vm-executor-request",
            "schema_version": "1.0",
            "run_id": run_id,
            "profile": plugin.executor.profile,
            "snapshot": plugin.executor.snapshot,
            "guest_command": guest_command,
            "timeout_seconds": plugin.timeout_seconds,
            "network_mode": network_mode,
            "target_mode": _target_mode(plugin, staged_target),
            "target_execution": plugin.permissions.target_execution,
            "host_exchange": {
                "input_directory": str(staged_target.parent) if staged_target else None,
                "artifact_directory": str(artifact_directory),
            },
            "guest_exchange": {
                "target": guest_target,
                "artifact_directory": guest_run,
            },
            "required_attestation": {
                "snapshot_restored": True,
                "original_target_mounted": False,
                "network_mode": network_mode,
                "target_mode": _target_mode(plugin, staged_target),
                "target_execution": plugin.permissions.target_execution,
            },
        }
        request_digest = _canonical_digest(request_document)
        request_document["request_digest"] = request_digest
        request_path = run_directory / "executor-request.json"
        request_path.write_text(
            json.dumps(request_document, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        attestation_path = run_directory / "executor-attestation.json"
        command = [
            availability.executable,
            "run",
            "--profile",
            plugin.executor.profile,
            "--snapshot",
            plugin.executor.snapshot,
            "--request",
            str(request_path),
            "--attestation",
            str(attestation_path),
        ]
        return ExecutionPlan(
            runtime=PluginRuntime.VM,
            command=command,
            guest_command=guest_command,
            cwd=run_directory,
            environment=_host_executor_environment(),
            artifact_directory=artifact_directory,
            cancel_command=[
                availability.executable,
                "cancel",
                "--request",
                str(request_path),
            ],
            vm_attestation_path=attestation_path,
            vm_request_path=request_path,
            vm_request_digest=request_digest,
            expected_network_mode=network_mode,
            executor={
                **availability.to_dict(),
                "profile": plugin.executor.profile,
                "snapshot": plugin.executor.snapshot,
                "request_digest": request_digest,
                "network_mode": network_mode,
                "target_mode": _target_mode(plugin, staged_target),
                "isolation_controls": [
                    "declared clean snapshot",
                    "copy-only staged target exchange",
                    "original target mount forbidden",
                    "post-run adapter attestation",
                    "bounded execution request",
                ],
                "limitations": [
                    "VM adapter, hypervisor and base image are not measured by TWILIGHT.",
                    "The adapter attestation is a contractual claim, not remote hardware attestation.",
                    *(
                        [
                            "Enabled VM networking is not restricted to the original URL destination by TWILIGHT."
                        ]
                        if plugin.permissions.network
                        else []
                    ),
                ],
            },
        )

    def _wsl_path(self, executable: str, distribution: str, path: Path) -> str:
        command = [
            executable,
            "--distribution",
            distribution,
            "--exec",
            "wslpath",
            "-a",
            "-u",
            str(path),
        ]
        try:
            exit_code, output = self.probe(command, 8)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ExecutorError(f"could not translate a host path for WSL2: {exc}") from exc
        translated = _first_line(output)
        if exit_code != 0 or translated is None or not translated.startswith("/"):
            raise ExecutorError("WSL2 wslpath did not return an absolute guest path")
        return translated


def _stage_target(
    plugin: PluginManifest,
    target: str,
    input_directory: Path,
) -> Path | None:
    parsed = urlsplit(target)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return None
    source = Path(target)
    if source.is_symlink() or not source.is_file():
        raise ExecutorError(
            "isolated executors accept a regular file or HTTP(S) URL target"
        )
    staged = input_directory / "target"
    shutil.copyfile(source, staged)
    mode = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH
    if plugin.permissions.target_write:
        mode |= stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH
    if plugin.permissions.target_execution:
        mode |= stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
    try:
        staged.chmod(mode)
    except OSError as exc:
        raise ExecutorError(f"could not apply staged target permissions: {exc}") from exc
    return staged


def _guest_placeholders(
    target: str,
    run_directory: str,
    *,
    allow_private_target: bool,
) -> dict[str, str]:
    return {
        "target": target,
        "workspace": run_directory,
        "run_dir": run_directory,
        "output_json": f"{run_directory}/output.json",
        "python": "python3",
        "network_scope_guard": "" if allow_private_target else "-lna",
    }


def _guest_command(
    plugin: PluginManifest,
    placeholders: Mapping[str, str],
) -> list[str]:
    command = [plugin.executable.format_map(placeholders)]
    for raw_argument in plugin.arguments:
        argument = raw_argument.format_map(placeholders)
        if raw_argument == "{network_scope_guard}" and not argument:
            continue
        command.append(argument)
    return command


def _target_mode(plugin: PluginManifest, staged_target: Path | None) -> str:
    if staged_target is None:
        return "url"
    if plugin.permissions.target_write:
        return "writable_staged_copy"
    return "read_only_staged_copy"


def _host_executor_environment() -> dict[str, str]:
    names = (
        "PATH",
        "PATHEXT",
        "SystemRoot",
        "SYSTEMROOT",
        "WINDIR",
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
        "LANG",
        "LC_ALL",
    )
    return {name: os.environ[name] for name in names if name in os.environ}


def _probe_command(command: Sequence[str], timeout: int) -> tuple[int, str]:
    completed = subprocess.run(
        list(command),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
        shell=False,
    )
    return completed.returncode, completed.stdout[:16_384]


def _first_line(value: str) -> str | None:
    return next((line.strip() for line in value.splitlines() if line.strip()), None)


def _probe_version_value(value: str) -> str | None:
    try:
        document = json.loads(value)
    except json.JSONDecodeError:
        return _first_line(value)
    if isinstance(document, Mapping):
        version = document.get("version")
        if isinstance(version, str) and version.strip():
            return version.strip()
    return _first_line(value)


def _canonical_digest(value: Mapping[str, Any]) -> str:
    payload = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()
