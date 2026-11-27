from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any
from collections.abc import Callable
from urllib.parse import urlsplit

from twilight.plugins.manifest import OutputFormat, PluginManifest, PluginRuntime
from twilight.plugins.executors import (
    ExecutionPlan,
    ExecutorError,
    RuntimeExecutorManager,
)
from twilight.plugins.interpreters import interpret_plugin_output
from twilight.decompilation import build_windows_batch_invocation
from twilight.local_file import LocalFileError, LocalFileTooLarge, resolve_local_path
from twilight.web.target import is_http_url, resolve_web_target
from twilight.tooling.manager import ToolStore
from twilight.tool_connections import ToolConnectionStore
from twilight.tool_discovery import discover_executable

_DIEC_INPUT_LIMIT = 64 * 1024 * 1024


class RunStatus(str, Enum):
    SUCCESS = "success"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    BLOCKED = "blocked"
    UNAVAILABLE = "unavailable"
    CANCELLED = "cancelled"


@dataclass(slots=True)
class PluginRunResult:
    schema_version: str
    run_id: str
    plugin_id: str
    plugin_version: str
    status: RunStatus
    target: str
    started_at: str
    finished_at: str
    duration_seconds: float
    approved_risk: bool
    command: list[str]
    runtime: str
    approved_isolated_execution: bool
    guest_command: list[str]
    executor: dict[str, Any] | None = None
    exit_code: int | None = None
    run_directory: str | None = None
    stdout_path: str | None = None
    stderr_path: str | None = None
    stdout_preview: str = ""
    stderr_preview: str = ""
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    parsed_output: Any = None
    parse_error: str | None = None
    interpretation: dict[str, Any] | None = None
    interpretation_error: str | None = None
    message: str = ""

    def to_dict(self, *, include_parsed_output: bool = True) -> dict[str, Any]:
        data = asdict(self)
        if not include_parsed_output:
            data.pop("parsed_output", None)
        return data


class PluginRunner:
    _BASE_ENVIRONMENT = (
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

    def __init__(
        self,
        *,
        preview_bytes: int = 65536,
        json_parse_bytes: int = 64 * 1024 * 1024,
        tool_root: str | os.PathLike[str] | None = None,
        executor_manager: RuntimeExecutorManager | None = None,
        connection_store: ToolConnectionStore | None = None,
    ) -> None:
        if preview_bytes < 0:
            raise ValueError("preview_bytes cannot be negative")
        if json_parse_bytes < 0:
            raise ValueError("json_parse_bytes cannot be negative")
        self.preview_bytes = preview_bytes
        self.json_parse_bytes = json_parse_bytes
        self.tool_store = ToolStore(tool_root)
        self.connection_store = connection_store or ToolConnectionStore()
        self.executor_manager = executor_manager or RuntimeExecutorManager()

    def availability(self, plugin: PluginManifest) -> tuple[bool, str]:
        if plugin.runtime in {
            PluginRuntime.WSL,
            PluginRuntime.DOCKER,
            PluginRuntime.VM,
        }:
            availability = self.executor_manager.availability(plugin)
            return availability.ready, availability.message
        if plugin.runtime is not PluginRuntime.HOST:
            return False, f"{plugin.runtime.value} runtime is not supported by the Safe Runner"
        executable = self._expand_executable(plugin.executable)
        resolved = self._resolve_plugin_executable(executable, plugin)
        if resolved is None:
            return False, f"executable not found: {executable}"
        return True, resolved

    def run(
        self,
        plugin: PluginManifest,
        target: str | os.PathLike[str],
        workspace: str | os.PathLike[str],
        *,
        approve_risk: bool = False,
        approve_isolated_execution: bool = False,
        allow_private_target: bool = False,
        cancelled: Callable[[], bool] | None = None,
    ) -> PluginRunResult:
        run_id = str(uuid.uuid4())
        started_at = _utc_now()
        start_clock = time.monotonic()
        if plugin.id == "horsicq.die":
            value = os.fspath(target)
            try:
                if is_http_url(value):
                    raise LocalFileError("Detect It Easy requires a regular local file.")
                local_path = resolve_local_path(Path(value), "Detect It Easy input")
                size = local_path.stat().st_size
                if size > _DIEC_INPUT_LIMIT:
                    raise LocalFileTooLarge("Detect It Easy input", _DIEC_INPUT_LIMIT, size)
                target_value = str(local_path)
            except (LocalFileError, OSError) as exc:
                return self._early_result(
                    plugin, run_id, value, started_at, start_clock, RunStatus.BLOCKED,
                    approve_risk, str(exc),
                )
        else:
            target_value = _normalize_target(
                target,
                reject_symlink=plugin.runtime
                in {PluginRuntime.WSL, PluginRuntime.DOCKER, PluginRuntime.VM},
            )

        if plugin.requires_approval and not approve_risk:
            return self._early_result(
                plugin,
                run_id,
                target_value,
                started_at,
                start_clock,
                RunStatus.BLOCKED,
                False,
                "plugin risk or requested permissions require explicit approval",
            )

        if (
            plugin.runtime
            in {PluginRuntime.WSL, PluginRuntime.DOCKER, PluginRuntime.VM}
            and not approve_isolated_execution
        ):
            return self._early_result(
                plugin,
                run_id,
                target_value,
                started_at,
                start_clock,
                RunStatus.BLOCKED,
                approve_risk,
                "isolated runtime execution requires fresh explicit approval",
                approved_isolated_execution=False,
            )

        if is_http_url(target_value):
            resolved_target = resolve_web_target(
                target_value,
                allow_private=allow_private_target,
            )
            target_value = resolved_target.normalized_url

        available, availability_message = self.availability(plugin)
        if not available:
            return self._early_result(
                plugin,
                run_id,
                target_value,
                started_at,
                start_clock,
                RunStatus.UNAVAILABLE,
                approve_risk,
                availability_message,
                approved_isolated_execution=approve_isolated_execution,
            )

        workspace_path = Path(workspace).expanduser().resolve()
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_plugin_id = plugin.id.replace(".", "-").replace("_", "-")
        run_directory = workspace_path / "runs" / f"{timestamp}-{safe_plugin_id}-{run_id[:8]}"
        run_directory.mkdir(parents=True, exist_ok=False)
        if os.name != "nt":
            run_directory.chmod(0o700)
        stdout_path = run_directory / "stdout.log"
        stderr_path = run_directory / "stderr.log"
        artifact_directory = run_directory
        execution_plan: ExecutionPlan | None = None
        guest_command: list[str] = []
        executor_details: dict[str, Any] | None = None
        if plugin.runtime is PluginRuntime.HOST:
            output_json = run_directory / "output.json"
            placeholders = {
                "target": target_value,
                "workspace": str(workspace_path),
                "run_dir": str(run_directory),
                "output_json": str(output_json),
                "python": sys.executable,
                "network_scope_guard": "" if allow_private_target else "-lna",
            }
            executable = plugin.executable.format_map(placeholders)
            resolved_executable = self._resolve_plugin_executable(executable, plugin)
            if resolved_executable is None:
                return self._early_result(
                    plugin,
                    run_id,
                    target_value,
                    started_at,
                    start_clock,
                    RunStatus.UNAVAILABLE,
                    approve_risk,
                    f"executable not found: {executable}",
                    run_directory=run_directory,
                    approved_isolated_execution=approve_isolated_execution,
                )
            command = [resolved_executable]
            for raw_argument in plugin.arguments:
                argument = raw_argument.format_map(placeholders)
                if raw_argument == "{network_scope_guard}" and not argument:
                    continue
                command.append(argument)
            guest_command = list(command)
            environment = self._build_environment(plugin)
            command_cwd = run_directory
            executor_details = {
                "runtime": "host",
                "ready": True,
                "status": "ready",
                "executable": resolved_executable,
                "network_mode": (
                    "enabled_by_manifest" if plugin.permissions.network else "host_inherited"
                ),
                "target_mode": "original_host_target",
                "isolation_controls": [
                    "shell disabled",
                    "minimal inherited environment",
                    "independent run directory",
                    "bounded execution time",
                ],
                "limitations": [
                    "The host runner is a process boundary, not an operating-system sandbox."
                ],
            }
        else:
            try:
                execution_plan = self.executor_manager.prepare(
                    plugin,
                    target_value,
                    run_directory,
                    run_id=run_id,
                    allow_private_target=allow_private_target,
                )
            except ExecutorError as exc:
                return self._early_result(
                    plugin,
                    run_id,
                    target_value,
                    started_at,
                    start_clock,
                    RunStatus.UNAVAILABLE,
                    approve_risk,
                    str(exc),
                    run_directory=run_directory,
                    approved_isolated_execution=approve_isolated_execution,
                )
            command = execution_plan.command
            guest_command = execution_plan.guest_command
            environment = execution_plan.environment
            command_cwd = execution_plan.cwd
            artifact_directory = execution_plan.artifact_directory
            executor_details = execution_plan.executor

        status = RunStatus.FAILED
        exit_code: int | None = None
        message = ""
        creationflags = 0
        popen_kwargs: dict[str, Any] = {}
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        else:
            popen_kwargs["start_new_session"] = True

        # Windows runs ``.bat``/``.cmd`` through cmd.exe even with shell=False,
        # so a target path containing ``&``, ``%``, ``^`` or parentheses would be
        # reinterpreted as command syntax. Route host batch executables through
        # the same hardened invocation the Ghidra runner uses: every logical
        # argument travels in a dedicated environment variable and is expanded
        # once inside quotes with delayed expansion disabled.
        popen_command: list[str] | str = command
        popen_environment = environment
        if plugin.runtime is PluginRuntime.HOST and _needs_windows_batch(command):
            try:
                popen_command, popen_environment = build_windows_batch_invocation(
                    command, environment=environment
                )
            except ValueError as exc:
                return self._early_result(
                    plugin,
                    run_id,
                    target_value,
                    started_at,
                    start_clock,
                    RunStatus.BLOCKED,
                    approve_risk,
                    f"unsafe batch plugin argument: {exc}",
                    run_directory=run_directory,
                    approved_isolated_execution=approve_isolated_execution,
                )

        with stdout_path.open("wb") as stdout_file, stderr_path.open("wb") as stderr_file:
            try:
                process = subprocess.Popen(
                    popen_command,
                    cwd=command_cwd,
                    env=popen_environment,
                    stdin=subprocess.DEVNULL,
                    stdout=stdout_file,
                    stderr=stderr_file,
                    shell=False,
                    creationflags=creationflags,
                    **popen_kwargs,
                )
                try:
                    deadline = time.monotonic() + plugin.timeout_seconds
                    while process.poll() is None:
                        if cancelled is not None and cancelled():
                            self._terminate_process_tree(process)
                            self._cancel_executor(execution_plan)
                            exit_code = process.poll()
                            status = RunStatus.CANCELLED
                            message = "plugin cancelled by user request"
                            break
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise subprocess.TimeoutExpired(command, plugin.timeout_seconds)
                        try:
                            process.wait(timeout=min(0.2, remaining))
                        except subprocess.TimeoutExpired:
                            continue
                    if status is RunStatus.CANCELLED:
                        pass
                    else:
                        exit_code = process.poll()
                        if exit_code == 0:
                            status = RunStatus.SUCCESS
                            message = "plugin completed successfully"
                        else:
                            status = RunStatus.FAILED
                            message = f"plugin exited with code {exit_code}"
                except subprocess.TimeoutExpired:
                    self._terminate_process_tree(process)
                    self._cancel_executor(execution_plan)
                    exit_code = process.poll()
                    status = RunStatus.TIMED_OUT
                    message = f"plugin exceeded timeout of {plugin.timeout_seconds} seconds"
            except OSError as exc:
                status = RunStatus.FAILED
                message = f"could not start plugin: {exc}"
            finally:
                if execution_plan is not None:
                    self.executor_manager.finalize(execution_plan)

        if (
            execution_plan is not None
            and execution_plan.runtime is PluginRuntime.VM
            and status not in {RunStatus.CANCELLED, RunStatus.TIMED_OUT}
            and exit_code == 0
        ):
            try:
                exit_code, attestation = self.executor_manager.validate_vm_attestation(
                    execution_plan
                )
                assert executor_details is not None
                executor_details["attestation"] = attestation
                if exit_code == 0:
                    status = RunStatus.SUCCESS
                    message = "VM plugin completed with a matching executor attestation"
                else:
                    status = RunStatus.FAILED
                    message = f"VM plugin exited with code {exit_code}"
            except ExecutorError as exc:
                status = RunStatus.FAILED
                exit_code = None
                message = f"VM execution attestation failed: {exc}"

        stdout_preview, stdout_truncated = _read_preview(stdout_path, self.preview_bytes)
        stderr_preview, stderr_truncated = _read_preview(stderr_path, self.preview_bytes)
        parsed_output = None
        parse_error = None
        interpretation = None
        interpretation_error = None
        if plugin.result_parser == "zeek" and status is RunStatus.SUCCESS:
            try:
                parsed_output = _load_zeek_logs(artifact_directory, self.json_parse_bytes)
            except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
                parse_error = f"invalid Zeek JSON log output: {exc}"
        elif plugin.result_parser == "suricata" and status is RunStatus.SUCCESS:
            try:
                parsed_output = _load_suricata_eve(artifact_directory, self.json_parse_bytes)
            except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
                parse_error = f"invalid Suricata EVE JSON output: {exc}"
        elif plugin.output_format in {OutputFormat.JSON, OutputFormat.JSONL} and stdout_path.stat().st_size > 0:
            if stdout_path.stat().st_size > self.json_parse_bytes:
                parse_error = (
                    f"JSON output exceeds parser limit of {self.json_parse_bytes} bytes; "
                    "use the original stdout artifact"
                )
            else:
                try:
                    with stdout_path.open("r", encoding="utf-8-sig") as stream:
                        if plugin.output_format is OutputFormat.JSON:
                            parsed_output = json.load(stream)
                        else:
                            parsed_output = _load_jsonl(stream)
                except (UnicodeError, json.JSONDecodeError) as exc:
                    parse_error = f"invalid JSON output: {exc}"
        if parsed_output is not None and plugin.result_parser:
            try:
                interpretation = interpret_plugin_output(
                    plugin.result_parser, parsed_output
                ).to_dict()
            except (TypeError, ValueError) as exc:
                interpretation_error = str(exc)

        result = PluginRunResult(
            schema_version="1.1",
            run_id=run_id,
            plugin_id=plugin.id,
            plugin_version=plugin.version,
            status=status,
            target=target_value,
            started_at=started_at,
            finished_at=_utc_now(),
            duration_seconds=round(time.monotonic() - start_clock, 6),
            approved_risk=approve_risk,
            command=command,
            runtime=plugin.runtime.value,
            approved_isolated_execution=approve_isolated_execution,
            guest_command=guest_command,
            executor=executor_details,
            exit_code=exit_code,
            run_directory=str(run_directory),
            stdout_path=str(stdout_path),
            stderr_path=str(stderr_path),
            stdout_preview=stdout_preview,
            stderr_preview=stderr_preview,
            stdout_truncated=stdout_truncated,
            stderr_truncated=stderr_truncated,
            parsed_output=parsed_output,
            parse_error=parse_error,
            interpretation=interpretation,
            interpretation_error=interpretation_error,
            message=message,
        )
        (run_directory / "run.json").write_text(
            json.dumps(
                result.to_dict(include_parsed_output=False), ensure_ascii=False, indent=2
            ),
            encoding="utf-8",
        )
        return result

    def _early_result(
        self,
        plugin: PluginManifest,
        run_id: str,
        target: str,
        started_at: str,
        start_clock: float,
        status: RunStatus,
        approved_risk: bool,
        message: str,
        *,
        run_directory: Path | None = None,
        approved_isolated_execution: bool = False,
    ) -> PluginRunResult:
        result = PluginRunResult(
            schema_version="1.1",
            run_id=run_id,
            plugin_id=plugin.id,
            plugin_version=plugin.version,
            status=status,
            target=target,
            started_at=started_at,
            finished_at=_utc_now(),
            duration_seconds=round(time.monotonic() - start_clock, 6),
            approved_risk=approved_risk,
            command=[],
            runtime=plugin.runtime.value,
            approved_isolated_execution=approved_isolated_execution,
            guest_command=[],
            run_directory=str(run_directory) if run_directory else None,
            message=message,
        )
        if run_directory is not None:
            (run_directory / "run.json").write_text(
                json.dumps(
                    result.to_dict(include_parsed_output=False), ensure_ascii=False, indent=2
                ),
                encoding="utf-8",
            )
        return result

    @staticmethod
    def _cancel_executor(plan: ExecutionPlan | None) -> None:
        if plan is None or plan.cancel_command is None:
            return
        try:
            subprocess.run(
                plan.cancel_command,
                cwd=plan.cwd,
                env=plan.environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
                shell=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass

    def _expand_executable(self, executable: str) -> str:
        return executable.format_map({"python": sys.executable})

    @staticmethod
    def _resolve_executable(executable: str) -> str | None:
        return discover_executable(executable)

    def _resolve_plugin_executable(
        self,
        executable: str,
        plugin: PluginManifest,
    ) -> str | None:
        manual = self.connection_store.resolve(executable)
        managed = self.tool_store.resolve(plugin)
        return manual or managed or self._resolve_executable(executable)

    def _build_environment(self, plugin: PluginManifest) -> dict[str, str]:
        names = dict.fromkeys((*self._BASE_ENVIRONMENT, *plugin.environment))
        environment = {name: os.environ[name] for name in names if name in os.environ}
        environment["TWILIGHT_PLUGIN_ID"] = plugin.id
        environment["TWILIGHT_PLUGIN_VERSION"] = plugin.version
        return environment

    @staticmethod
    def _terminate_process_tree(process: subprocess.Popen[Any]) -> None:
        if process.poll() is not None:
            return
        if os.name != "nt":
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                return
        else:
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                    timeout=2,
                )
            except (OSError, subprocess.TimeoutExpired):
                process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            if os.name != "nt":
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    return
            else:
                process.kill()
            process.wait(timeout=2)


def _needs_windows_batch(command: list[str]) -> bool:
    """Whether this host command must go through cmd.exe on Windows.

    Windows launches ``.bat``/``.cmd`` via cmd.exe even with ``shell=False``,
    so such commands need the hardened env-var invocation. Factored out so the
    decision can be exercised in tests without faking ``os.name`` globally
    (which would also switch ``pathlib`` to Windows path semantics).
    """

    return (
        os.name == "nt"
        and bool(command)
        and Path(command[0]).suffix.casefold() in {".bat", ".cmd"}
    )


def _normalize_target(
    target: str | os.PathLike[str],
    *,
    reject_symlink: bool = False,
) -> str:
    value = os.fspath(target)
    parsed = urlsplit(value)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return value
    source_path = Path(value).expanduser()
    if reject_symlink and source_path.is_symlink():
        raise ValueError("isolated executor target cannot be a symbolic link")
    path = source_path.resolve()
    if not path.exists():
        raise FileNotFoundError(f"plugin target does not exist: {path}")
    return str(path)


def _read_preview(path: Path, limit: int) -> tuple[str, bool]:
    size = path.stat().st_size
    with path.open("rb") as stream:
        data = stream.read(limit)
    return data.decode("utf-8", errors="replace"), size > len(data)


def _load_jsonl(stream) -> list[Any]:
    records: list[Any] = []
    for line_number, line in enumerate(stream, start=1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise json.JSONDecodeError(
                f"JSONL line {line_number}: {exc.msg}",
                exc.doc,
                exc.pos,
            ) from exc
    return records


def _load_zeek_logs(run_directory: Path, byte_limit: int) -> dict[str, list[Any]]:
    logs: dict[str, list[Any]] = {}
    consumed = 0
    ignored = {"stdout.log", "stderr.log", "run.json"}
    for path in sorted(run_directory.glob("*.log")):
        if path.name in ignored or not path.is_file():
            continue
        size = path.stat().st_size
        if consumed + size > byte_limit:
            raise ValueError(f"Zeek logs exceed parser limit of {byte_limit} bytes")
        consumed += size
        with path.open("r", encoding="utf-8-sig") as stream:
            records = _load_jsonl(stream)
        logs[path.stem] = records
    if not logs:
        raise ValueError("Zeek produced no JSON log files")
    return logs


def _load_suricata_eve(run_directory: Path, byte_limit: int) -> list[Any]:
    path = run_directory / "eve.json"
    if not path.is_file():
        raise ValueError("Suricata produced no eve.json file")
    size = path.stat().st_size
    if size > byte_limit:
        raise ValueError(f"Suricata eve.json exceeds parser limit of {byte_limit} bytes")
    with path.open("r", encoding="utf-8-sig") as stream:
        return _load_jsonl(stream)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
