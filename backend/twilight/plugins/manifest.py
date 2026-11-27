from __future__ import annotations

import json
import re
import string
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class PluginManifestError(ValueError):
    """Raised when a plugin manifest violates the TWILIGHT contract."""


class PluginCategory(str, Enum):
    REVERSING = "reversing"
    WEB = "web"
    PWN = "pwn"
    FUZZING = "fuzzing"
    FORENSICS = "forensics"
    UTILITY = "utility"


class PluginRuntime(str, Enum):
    HOST = "host"
    WSL = "wsl"
    DOCKER = "docker"
    VM = "vm"
    EXTERNAL_GUI = "external_gui"


class PluginRisk(str, Enum):
    READ_ONLY = "read_only"
    ACTIVE = "active"
    EXECUTES_TARGET = "executes_target"
    DESTRUCTIVE = "destructive"


class OutputFormat(str, Enum):
    TEXT = "text"
    JSON = "json"
    JSONL = "jsonl"


_ID_PATTERN = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$")
_ENV_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PARSER_PATTERN = re.compile(r"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$")
_RUNTIME_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ /:-]{0,127}$")
_DOCKER_IMAGE_PATTERN = re.compile(r"^[^\s@]+@sha256:[a-f0-9]{64}$")
_DOCKER_USER_PATTERN = re.compile(r"^[1-9][0-9]{0,9}:[1-9][0-9]{0,9}$")
KNOWN_RESULT_PARSERS = frozenset({"capa", "diec", "floss", "nuclei", "tshark", "zeek", "suricata"})
_ALLOWED_ARGUMENT_PLACEHOLDERS = frozenset(
    {"target", "workspace", "run_dir", "output_json", "python", "network_scope_guard"}
)
_ALLOWED_EXECUTABLE_PLACEHOLDERS = frozenset({"python"})
_ROOT_FIELDS = frozenset(
    {
        "$schema",
        "schema_version",
        "id",
        "name",
        "version",
        "description",
        "category",
        "accepts",
        "runtime",
        "executable",
        "arguments",
        "timeout_seconds",
        "output_format",
        "result_parser",
        "risk",
        "permissions",
        "environment",
        "executor",
        "installation",
    }
)
_PERMISSION_FIELDS = frozenset({"network", "target_write", "target_execution"})
_EXECUTOR_FIELDS = frozenset(
    {
        "distribution",
        "image",
        "adapter",
        "profile",
        "snapshot",
        "memory_mb",
        "cpu_count",
        "pids_limit",
        "user",
    }
)


@dataclass(frozen=True, slots=True)
class PluginPermissions:
    network: bool = False
    target_write: bool = False
    target_execution: bool = False

    @property
    def requires_approval(self) -> bool:
        return self.network or self.target_write or self.target_execution


@dataclass(frozen=True, slots=True)
class ExecutorConfiguration:
    distribution: str | None = None
    image: str | None = None
    adapter: str | None = None
    profile: str | None = None
    snapshot: str | None = None
    memory_mb: int = 1024
    cpu_count: int = 1
    pids_limit: int = 256
    user: str = "65534:65534"


@dataclass(frozen=True, slots=True)
class PluginManifest:
    schema_version: str
    id: str
    name: str
    version: str
    description: str
    category: PluginCategory
    accepts: tuple[str, ...]
    runtime: PluginRuntime
    executable: str
    arguments: tuple[str, ...]
    timeout_seconds: int
    output_format: OutputFormat
    result_parser: str | None
    risk: PluginRisk
    permissions: PluginPermissions
    environment: tuple[str, ...] = ()
    executor: ExecutorConfiguration | None = None
    installation: dict[str, Any] = field(default_factory=dict)
    source_path: Path | None = field(default=None, compare=False, repr=False)

    @property
    def requires_approval(self) -> bool:
        return self.risk is not PluginRisk.READ_ONLY or self.permissions.requires_approval

    @classmethod
    def load(cls, path: str | Path) -> "PluginManifest":
        source = Path(path).expanduser().resolve()
        try:
            data = json.loads(source.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise PluginManifestError(f"cannot read plugin manifest {source}: {exc}") from exc
        return cls.from_dict(data, source_path=source)

    @classmethod
    def from_dict(
        cls,
        data: object,
        *,
        source_path: Path | None = None,
    ) -> "PluginManifest":
        if not isinstance(data, dict):
            raise PluginManifestError("plugin manifest root must be a JSON object")

        unknown = set(data) - _ROOT_FIELDS
        if unknown:
            raise PluginManifestError(f"unknown manifest fields: {', '.join(sorted(unknown))}")

        _optional_string(data, "$schema", "")

        schema_version = _required_string(data, "schema_version")
        if schema_version != "1.0":
            raise PluginManifestError(f"unsupported schema_version: {schema_version}")

        plugin_id = _required_string(data, "id")
        if not _ID_PATTERN.fullmatch(plugin_id):
            raise PluginManifestError(
                "id must start with a lowercase letter and contain lowercase letters, "
                "digits, dots, underscores, or hyphens"
            )

        name = _required_string(data, "name")
        version = _required_string(data, "version")
        description = _optional_string(data, "description", "")
        category = _enum_value(PluginCategory, data.get("category"), "category")
        runtime = _enum_value(PluginRuntime, data.get("runtime"), "runtime")
        output_format = _enum_value(
            OutputFormat, data.get("output_format", OutputFormat.TEXT.value), "output_format"
        )
        result_parser_raw = data.get("result_parser")
        if result_parser_raw is None:
            result_parser = None
        elif not isinstance(result_parser_raw, str) or not _PARSER_PATTERN.fullmatch(
            result_parser_raw
        ):
            raise PluginManifestError("result_parser must be a lowercase parser identifier")
        else:
            result_parser = result_parser_raw
        if result_parser is not None and result_parser not in KNOWN_RESULT_PARSERS:
            raise PluginManifestError(f"unknown result_parser: {result_parser}")
        if result_parser is not None and output_format not in {
            OutputFormat.JSON,
            OutputFormat.JSONL,
        }:
            raise PluginManifestError("result_parser requires output_format=json or jsonl")
        risk = _enum_value(PluginRisk, data.get("risk"), "risk")

        accepts_raw = data.get("accepts")
        if not isinstance(accepts_raw, list) or not accepts_raw:
            raise PluginManifestError("accepts must be a non-empty array of strings")
        if any(not isinstance(item, str) or not item.strip() for item in accepts_raw):
            raise PluginManifestError("accepts must contain only non-empty strings")
        accepts = tuple(dict.fromkeys(item.strip().lower() for item in accepts_raw))

        executable = _required_string(data, "executable")
        _validate_placeholders(
            executable,
            field_name="executable",
            allowed=_ALLOWED_EXECUTABLE_PLACEHOLDERS,
        )

        arguments_raw = data.get("arguments", [])
        if not isinstance(arguments_raw, list) or any(
            not isinstance(item, str) for item in arguments_raw
        ):
            raise PluginManifestError("arguments must be an array of strings")
        arguments = tuple(arguments_raw)
        for index, argument in enumerate(arguments):
            _validate_placeholders(
                argument,
                field_name=f"arguments[{index}]",
                allowed=_ALLOWED_ARGUMENT_PLACEHOLDERS,
            )

        timeout = data.get("timeout_seconds", 60)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 86400:
            raise PluginManifestError("timeout_seconds must be an integer from 1 to 86400")

        permissions_raw = data.get("permissions", {})
        if not isinstance(permissions_raw, dict):
            raise PluginManifestError("permissions must be an object")
        unknown_permissions = set(permissions_raw) - _PERMISSION_FIELDS
        if unknown_permissions:
            raise PluginManifestError(
                f"unknown permission fields: {', '.join(sorted(unknown_permissions))}"
            )
        for key, value in permissions_raw.items():
            if not isinstance(value, bool):
                raise PluginManifestError(f"permissions.{key} must be a boolean")
        permissions = PluginPermissions(
            network=permissions_raw.get("network", False),
            target_write=permissions_raw.get("target_write", False),
            target_execution=permissions_raw.get("target_execution", False),
        )
        if risk is PluginRisk.READ_ONLY and permissions.requires_approval:
            raise PluginManifestError(
                "read_only plugins cannot request network, target_write, or target_execution"
            )
        if risk is PluginRisk.EXECUTES_TARGET and not permissions.target_execution:
            raise PluginManifestError(
                "executes_target plugins must set permissions.target_execution to true"
            )

        environment_raw = data.get("environment", [])
        if not isinstance(environment_raw, list) or any(
            not isinstance(item, str) or not _ENV_PATTERN.fullmatch(item)
            for item in environment_raw
        ):
            raise PluginManifestError("environment must be an array of environment variable names")
        environment = tuple(dict.fromkeys(environment_raw))
        if runtime in {PluginRuntime.WSL, PluginRuntime.DOCKER, PluginRuntime.VM}:
            if environment:
                raise PluginManifestError(
                    "isolated runtimes do not import host environment variables"
                )
            executor = _executor_configuration(data.get("executor"), runtime)
        else:
            if data.get("executor") not in (None, {}):
                raise PluginManifestError(
                    f"executor configuration is not valid for runtime={runtime.value}"
                )
            executor = None

        installation = data.get("installation", {})
        if not isinstance(installation, dict):
            raise PluginManifestError("installation must be an object")

        return cls(
            schema_version=schema_version,
            id=plugin_id,
            name=name,
            version=version,
            description=description,
            category=category,
            accepts=accepts,
            runtime=runtime,
            executable=executable,
            arguments=arguments,
            timeout_seconds=timeout,
            output_format=output_format,
            result_parser=result_parser,
            risk=risk,
            permissions=permissions,
            environment=environment,
            executor=executor,
            installation=dict(installation),
            source_path=source_path,
        )

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("source_path", None)
        data["accepts"] = list(self.accepts)
        data["arguments"] = list(self.arguments)
        data["environment"] = list(self.environment)
        if self.executor is not None:
            if self.runtime is PluginRuntime.WSL:
                data["executor"] = {
                    "distribution": self.executor.distribution,
                }
            elif self.runtime is PluginRuntime.DOCKER:
                data["executor"] = {
                    "image": self.executor.image,
                    "memory_mb": self.executor.memory_mb,
                    "cpu_count": self.executor.cpu_count,
                    "pids_limit": self.executor.pids_limit,
                    "user": self.executor.user,
                }
            elif self.runtime is PluginRuntime.VM:
                data["executor"] = {
                    "adapter": self.executor.adapter,
                    "profile": self.executor.profile,
                    "snapshot": self.executor.snapshot,
                }
        else:
            data.pop("executor", None)
        return data


def _required_string(data: dict[str, Any], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise PluginManifestError(f"{key} must be a non-empty string")
    return value.strip()


def _optional_string(data: dict[str, Any], key: str, default: str) -> str:
    value = data.get(key, default)
    if not isinstance(value, str):
        raise PluginManifestError(f"{key} must be a string")
    return value.strip()


def _enum_value(enum_type: type[Enum], value: object, field_name: str):
    try:
        return enum_type(value)
    except (TypeError, ValueError) as exc:
        choices = ", ".join(item.value for item in enum_type)
        raise PluginManifestError(f"{field_name} must be one of: {choices}") from exc


def _validate_placeholders(value: str, *, field_name: str, allowed: frozenset[str]) -> None:
    try:
        parsed = string.Formatter().parse(value)
        for _, placeholder, format_spec, conversion in parsed:
            if placeholder is None:
                continue
            if placeholder not in allowed:
                raise PluginManifestError(
                    f"{field_name} uses unsupported placeholder: {placeholder}"
                )
            if format_spec or conversion:
                raise PluginManifestError(
                    f"{field_name} placeholders cannot use conversions or format specs"
                )
    except PluginManifestError:
        raise
    except ValueError as exc:
        raise PluginManifestError(f"{field_name} has invalid placeholder syntax: {exc}") from exc


def _executor_configuration(
    value: object,
    runtime: PluginRuntime,
) -> ExecutorConfiguration:
    if not isinstance(value, dict):
        raise PluginManifestError(
            f"runtime={runtime.value} requires an executor configuration object"
        )
    unknown = set(value) - _EXECUTOR_FIELDS
    if unknown:
        raise PluginManifestError(
            f"unknown executor fields: {', '.join(sorted(unknown))}"
        )

    allowed = {
        PluginRuntime.WSL: {"distribution"},
        PluginRuntime.DOCKER: {
            "image",
            "memory_mb",
            "cpu_count",
            "pids_limit",
            "user",
        },
        PluginRuntime.VM: {"adapter", "profile", "snapshot"},
    }[runtime]
    invalid = set(value) - allowed
    if invalid:
        raise PluginManifestError(
            f"executor fields not valid for runtime={runtime.value}: "
            f"{', '.join(sorted(invalid))}"
        )

    if runtime is PluginRuntime.WSL:
        distribution = _executor_name(value, "distribution")
        return ExecutorConfiguration(distribution=distribution)

    if runtime is PluginRuntime.DOCKER:
        image_value = value.get("image")
        image = image_value.strip() if isinstance(image_value, str) else ""
        if not _DOCKER_IMAGE_PATTERN.fullmatch(image):
            raise PluginManifestError(
                "executor.image must use an immutable name@sha256:<64 lowercase hex> reference"
            )
        memory_mb = _bounded_executor_integer(value, "memory_mb", 1024, 128, 32768)
        cpu_count = _bounded_executor_integer(value, "cpu_count", 1, 1, 16)
        pids_limit = _bounded_executor_integer(value, "pids_limit", 256, 32, 4096)
        user = value.get("user", "65534:65534")
        if not isinstance(user, str) or not _DOCKER_USER_PATTERN.fullmatch(user):
            raise PluginManifestError(
                "executor.user must be a non-zero numeric uid:gid pair"
            )
        if any(int(part) > 4_294_967_294 for part in user.split(":")):
            raise PluginManifestError("executor.user uid and gid are out of range")
        return ExecutorConfiguration(
            image=image,
            memory_mb=memory_mb,
            cpu_count=cpu_count,
            pids_limit=pids_limit,
            user=user,
        )

    adapter = _executor_name(value, "adapter")
    _validate_placeholders(
        adapter,
        field_name="executor.adapter",
        allowed=frozenset(),
    )
    profile = _executor_name(value, "profile")
    snapshot = _executor_name(value, "snapshot")
    return ExecutorConfiguration(
        adapter=adapter,
        profile=profile,
        snapshot=snapshot,
    )


def _executor_name(value: dict[str, Any], key: str) -> str:
    item = value.get(key)
    if (
        not isinstance(item, str)
        or not item.strip()
        or not _RUNTIME_NAME_PATTERN.fullmatch(item.strip())
    ):
        raise PluginManifestError(
            f"executor.{key} must be a bounded runtime identifier"
        )
    return item.strip()


def _bounded_executor_integer(
    value: dict[str, Any],
    key: str,
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    item = value.get(key, default)
    if isinstance(item, bool) or not isinstance(item, int) or not minimum <= item <= maximum:
        raise PluginManifestError(
            f"executor.{key} must be an integer from {minimum} to {maximum}"
        )
    return item
