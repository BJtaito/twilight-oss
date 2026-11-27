from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping


POLICY_DOCUMENT_TYPE = "twilight-analysis-policy"
POLICY_SCHEMA_VERSION = "1.0"
MAX_POLICY_BYTES = 1024 * 1024
MAX_POLICY_PLUGINS = 32
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$")
_PLUGIN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")

MANAGED_DEFAULTS: dict[str, object] = {
    "require_native": False,
    "max_redirects": 3,
    "map_site": False,
    "crawl_max_pages": 25,
    "crawl_max_depth": 2,
    "with_recommended": False,
    "plugin_ids": [],
    "verify_authenticode_offline": False,
    "check_authenticode_revocation_online": False,
    "decompile_with_ghidra": False,
    "ghidra_max_functions": 2500,
    "dynamic_sandbox": False,
    "dynamic_vm_agent": False,
    "dynamic_anti_debug_observation": False,
    "dynamic_allow_network": False,
    "dynamic_duration_seconds": 30,
    "dynamic_use_sysmon": False,
}
APPROVAL_FIELDS = frozenset(
    {
        "approve_network",
        "allow_private_target",
        "approve_risk",
        "approve_isolated_execution",
        "approve_authenticode_trust",
        "approve_authenticode_network",
        "approve_dynamic_execution",
        "approve_dynamic_anti_debug_observation",
        "accept_sysmon_eula",
    }
)
_BOOLEAN_OPTIONS = frozenset(
    {
        "require_native",
        "map_site",
        "with_recommended",
        "verify_authenticode_offline",
        "check_authenticode_revocation_online",
        "decompile_with_ghidra",
        "dynamic_sandbox",
        "dynamic_vm_agent",
        "dynamic_anti_debug_observation",
        "dynamic_allow_network",
        "dynamic_use_sysmon",
    }
)
_INTEGER_BOUNDS = {
    "max_redirects": (0, 10),
    "crawl_max_pages": (1, 100),
    "crawl_max_depth": (0, 5),
    "ghidra_max_functions": (1, 10_000),
    "dynamic_duration_seconds": (5, 300),
}
_TARGETS = frozenset({"any", "file", "url"})
_BOUNDARY = (
    "This policy configures requested analysis capabilities and bounded limits. "
    "It never stores or restores network, private-scope, active-plugin, dynamic "
    "execution, dynamic anti-debug observation, isolated-executor, Authenticode "
    "trust, Authenticode revocation network, or Sysmon EULA approval."
)


class AnalysisPolicyError(ValueError):
    """Raised when an analysis policy cannot be loaded or applied safely."""


@dataclass(frozen=True, slots=True)
class AnalysisPolicy:
    name: str
    description: str
    applicable_targets: tuple[str, ...]
    options: dict[str, object]
    source: str

    @property
    def digest(self) -> str:
        return _digest(
            {
                "schema_version": POLICY_SCHEMA_VERSION,
                "name": self.name,
                "description": self.description,
                "applicable_targets": list(self.applicable_targets),
                "options": self.options,
            }
        )

    def to_document(self) -> dict[str, object]:
        return {
            "document_type": POLICY_DOCUMENT_TYPE,
            "schema_version": POLICY_SCHEMA_VERSION,
            "name": self.name,
            "description": self.description,
            "applicable_targets": list(self.applicable_targets),
            "options": _copy_json(self.options),
            "approval_policy": {
                "stored_approvals": False,
                "fresh_per_run_confirmation": True,
                "excluded_fields": sorted(APPROVAL_FIELDS),
            },
            "policy_digest": self.digest,
            "boundary": _BOUNDARY,
        }


def builtin_policies() -> tuple[AnalysisPolicy, ...]:
    return tuple(_policy_from_builtin(name, value) for name, value in _BUILTINS.items())


def load_policy(selector: str | os.PathLike[str]) -> AnalysisPolicy:
    text = os.fspath(selector)
    builtin = _BUILTINS.get(text.casefold())
    if builtin is not None:
        return _policy_from_builtin(text.casefold(), builtin)
    path = Path(text).expanduser()
    if path.is_symlink():
        raise AnalysisPolicyError("symbolic-link policy files are not opened automatically")
    try:
        stat_result = path.stat()
    except OSError as exc:
        raise AnalysisPolicyError(f"analysis policy was not found: {path}") from exc
    if not path.is_file():
        raise AnalysisPolicyError("analysis policy source must be a regular JSON file")
    if stat_result.st_size <= 0 or stat_result.st_size > MAX_POLICY_BYTES:
        raise AnalysisPolicyError("analysis policy must be between 1 byte and 1 MiB")
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_POLICY_BYTES + 1)
    except OSError as exc:
        raise AnalysisPolicyError(f"analysis policy could not be read: {exc}") from exc
    return parse_policy_json(data, source=f"file:{path.name}")


def parse_policy_json(data: bytes, *, source: str = "memory") -> AnalysisPolicy:
    """Decode a policy without loading files or applying its options."""
    if not 0 < len(data) <= MAX_POLICY_BYTES:
        raise AnalysisPolicyError("analysis policy must be between 1 byte and 1 MiB")
    try:
        document = json.loads(data.decode("utf-8-sig"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise AnalysisPolicyError(f"analysis policy is not valid UTF-8 JSON: {exc}") from exc
    return policy_from_document(document, source=source)


def policy_from_document(
    document: object,
    *,
    source: str = "memory",
) -> AnalysisPolicy:
    if not isinstance(document, Mapping):
        raise AnalysisPolicyError("analysis policy root must be an object")
    if document.get("document_type") != POLICY_DOCUMENT_TYPE:
        raise AnalysisPolicyError("analysis policy document_type is not recognized")
    if document.get("schema_version") != POLICY_SCHEMA_VERSION:
        raise AnalysisPolicyError(
            f"unsupported analysis policy schema: {document.get('schema_version')!r}"
        )
    name = document.get("name")
    if not isinstance(name, str) or _NAME_RE.fullmatch(name) is None:
        raise AnalysisPolicyError(
            "analysis policy name must be 1-64 safe letters, numbers, spaces, dots, dashes, or underscores"
        )
    description = document.get("description")
    if not isinstance(description, str) or len(description) > 1000:
        raise AnalysisPolicyError("analysis policy description must be a string up to 1000 characters")
    raw_targets = document.get("applicable_targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        raise AnalysisPolicyError("analysis policy requires applicable_targets")
    targets: list[str] = []
    for value in raw_targets:
        if not isinstance(value, str) or value not in _TARGETS:
            raise AnalysisPolicyError(f"unsupported policy target: {value!r}")
        if value not in targets:
            targets.append(value)
    if "any" in targets and len(targets) != 1:
        raise AnalysisPolicyError("'any' cannot be combined with another applicable target")

    raw_options = document.get("options")
    options = validate_policy_options(raw_options)
    for field in APPROVAL_FIELDS:
        if field in document or (
            isinstance(raw_options, Mapping) and field in raw_options
        ):
            raise AnalysisPolicyError(
                f"analysis policies must not persist approval field: {field}"
            )
    approval_policy = document.get("approval_policy")
    expected_approval_policy = {
        "stored_approvals": False,
        "fresh_per_run_confirmation": True,
        "excluded_fields": sorted(APPROVAL_FIELDS),
    }
    if approval_policy != expected_approval_policy:
        raise AnalysisPolicyError(
            "analysis policy approval boundary is missing or invalid"
        )
    boundary = document.get("boundary")
    if not isinstance(boundary, str) or not boundary.strip():
        raise AnalysisPolicyError("analysis policy boundary must be a non-empty string")
    policy = AnalysisPolicy(
        name=name,
        description=description,
        applicable_targets=tuple(targets),
        options=options,
        source=source,
    )
    recorded_digest = document.get("policy_digest")
    if recorded_digest not in (None, "") and recorded_digest != policy.digest:
        raise AnalysisPolicyError("analysis policy digest does not match its canonical content")
    return policy


def validate_policy_options(value: object) -> dict[str, object]:
    if not isinstance(value, Mapping):
        raise AnalysisPolicyError("analysis policy options must be an object")
    unknown = sorted(set(value) - set(MANAGED_DEFAULTS))
    if unknown:
        raise AnalysisPolicyError(f"unknown analysis policy option: {', '.join(unknown)}")
    options = _copy_json(MANAGED_DEFAULTS)
    for key, raw in value.items():
        if key in _BOOLEAN_OPTIONS:
            if not isinstance(raw, bool):
                raise AnalysisPolicyError(f"policy option {key} must be boolean")
            options[key] = raw
        elif key in _INTEGER_BOUNDS:
            if isinstance(raw, bool) or not isinstance(raw, int):
                raise AnalysisPolicyError(f"policy option {key} must be an integer")
            minimum, maximum = _INTEGER_BOUNDS[key]
            if not minimum <= raw <= maximum:
                raise AnalysisPolicyError(
                    f"policy option {key} must be from {minimum} to {maximum}"
                )
            options[key] = raw
        elif key == "plugin_ids":
            if not isinstance(raw, list) or len(raw) > MAX_POLICY_PLUGINS:
                raise AnalysisPolicyError(
                    f"policy plugin_ids must be a list of at most {MAX_POLICY_PLUGINS}"
                )
            plugins: list[str] = []
            for plugin_id in raw:
                if not isinstance(plugin_id, str) or _PLUGIN_RE.fullmatch(plugin_id) is None:
                    raise AnalysisPolicyError(f"invalid policy plugin id: {plugin_id!r}")
                if plugin_id not in plugins:
                    plugins.append(plugin_id)
            options[key] = plugins
    if options["dynamic_sandbox"] and options["dynamic_vm_agent"]:
        raise AnalysisPolicyError(
            "dynamic_sandbox and dynamic_vm_agent cannot be enabled together"
        )
    if (
        options["check_authenticode_revocation_online"]
        and not options["verify_authenticode_offline"]
    ):
        raise AnalysisPolicyError(
            "check_authenticode_revocation_online requires verify_authenticode_offline"
        )
    if (
        options["dynamic_anti_debug_observation"]
        and not options["dynamic_vm_agent"]
    ):
        raise AnalysisPolicyError(
            "dynamic_anti_debug_observation requires dynamic_vm_agent"
        )
    if options["dynamic_allow_network"] and not (
        options["dynamic_sandbox"] or options["dynamic_vm_agent"]
    ):
        raise AnalysisPolicyError(
            "dynamic_allow_network requires a dynamic backend in the same policy"
        )
    if options["dynamic_use_sysmon"] and not options["dynamic_sandbox"]:
        raise AnalysisPolicyError(
            "dynamic_use_sysmon requires dynamic_sandbox in the same policy"
        )
    return options


def write_policy(policy: AnalysisPolicy, destination: str | Path) -> Path:
    path = Path(destination)
    if path.suffix.casefold() != ".json":
        path = path.with_suffix(".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(
            json.dumps(policy.to_document(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        temporary.replace(path)
    finally:
        if temporary.exists():
            temporary.unlink()
    return path.resolve()


def policy_from_options(
    name: str,
    description: str,
    options: Mapping[str, object],
    *,
    applicable_targets: tuple[str, ...] = ("any",),
    source: str = "ad-hoc",
) -> AnalysisPolicy:
    document = {
        "document_type": POLICY_DOCUMENT_TYPE,
        "schema_version": POLICY_SCHEMA_VERSION,
        "name": name,
        "description": description,
        "applicable_targets": list(applicable_targets),
        "options": dict(options),
        "approval_policy": {
            "stored_approvals": False,
            "fresh_per_run_confirmation": True,
            "excluded_fields": sorted(APPROVAL_FIELDS),
        },
        "boundary": _BOUNDARY,
    }
    return policy_from_document(document, source=source)


def request_options(request: object) -> dict[str, object]:
    return validate_policy_options(
        {
            key: (
                list(getattr(request, key))
                if key == "plugin_ids"
                else getattr(request, key)
            )
            for key in MANAGED_DEFAULTS
        }
    )


def request_authorizations(request: object) -> dict[str, bool]:
    return {
        key: bool(getattr(request, key))
        for key in sorted(APPROVAL_FIELDS)
    }


def build_run_policy_snapshot(
    policy: AnalysisPolicy,
    *,
    options: Mapping[str, object],
    authorizations: Mapping[str, bool],
) -> dict[str, object]:
    validated_options = validate_policy_options(options)
    validated_authorizations: dict[str, bool] = {}
    if set(authorizations) != set(APPROVAL_FIELDS):
        raise AnalysisPolicyError("run authorization snapshot has missing or unknown fields")
    for key in sorted(APPROVAL_FIELDS):
        value = authorizations[key]
        if not isinstance(value, bool):
            raise AnalysisPolicyError(f"run authorization {key} must be boolean")
        validated_authorizations[key] = value
    policy_options = validate_policy_options(policy.options)
    policy_digest = policy.digest
    run_digest = _digest(
        {
            "policy_digest": policy_digest,
            "options": validated_options,
            "authorizations": validated_authorizations,
        }
    )
    return {
        "schema_version": "1.0",
        "name": policy.name,
        "description": policy.description,
        "source": policy.source,
        "applicable_targets": list(policy.applicable_targets),
        "policy_options": policy_options,
        "options": validated_options,
        "policy_digest": policy_digest,
        "run_authorizations": validated_authorizations,
        "run_configuration_digest": run_digest,
        "replay_requires_fresh_approval": True,
        "boundary": (
            "The snapshot records requested options and the authorization state observed for "
            "this run. Replaying it must clear every authorization and ask again."
        ),
    }


def snapshot_for_request(
    request: object,
    policy: AnalysisPolicy | None = None,
) -> dict[str, object]:
    options = request_options(request)
    selected = policy or policy_from_options(
        "Ad-hoc",
        "Options captured directly from this run.",
        options,
        source="ad-hoc",
    )
    return build_run_policy_snapshot(
        selected,
        options=options,
        authorizations=request_authorizations(request),
    )


def validate_request_snapshot(snapshot: object, request: object) -> None:
    if not isinstance(snapshot, Mapping):
        raise AnalysisPolicyError("analysis policy snapshot must be an object")
    if snapshot.get("schema_version") != POLICY_SCHEMA_VERSION:
        raise AnalysisPolicyError("analysis policy snapshot schema is unsupported")
    options = validate_policy_options(snapshot.get("options"))
    if options != request_options(request):
        raise AnalysisPolicyError("analysis policy snapshot options do not match the request")
    authorizations = snapshot.get("run_authorizations")
    if not isinstance(authorizations, Mapping) or dict(authorizations) != request_authorizations(request):
        raise AnalysisPolicyError(
            "analysis policy authorization snapshot does not match the request"
        )
    targets = snapshot.get("applicable_targets")
    if not isinstance(targets, list) or not targets:
        raise AnalysisPolicyError("analysis policy snapshot has no applicable target")
    is_url = str(getattr(request, "target")).casefold().startswith(("http://", "https://"))
    expected = "url" if is_url else "file"
    if "any" not in targets and expected not in targets:
        raise AnalysisPolicyError(
            f"analysis policy does not apply to the selected {expected} target"
        )
    name = snapshot.get("name")
    if not isinstance(name, str) or _NAME_RE.fullmatch(name) is None:
        raise AnalysisPolicyError("analysis policy snapshot name is invalid")
    description = snapshot.get("description")
    if not isinstance(description, str) or len(description) > 1000:
        raise AnalysisPolicyError("analysis policy snapshot description is invalid")
    policy_options = validate_policy_options(snapshot.get("policy_options"))
    expected_policy_digest = _digest(
        {
            "schema_version": POLICY_SCHEMA_VERSION,
            "name": name,
            "description": description,
            "applicable_targets": targets,
            "options": policy_options,
        }
    )
    if snapshot.get("policy_digest") != expected_policy_digest:
        raise AnalysisPolicyError("analysis policy snapshot digest is invalid")
    expected_run_digest = _digest(
        {
            "policy_digest": expected_policy_digest,
            "options": options,
            "authorizations": dict(authorizations),
        }
    )
    if snapshot.get("run_configuration_digest") != expected_run_digest:
        raise AnalysisPolicyError("analysis run configuration digest is invalid")
    if snapshot.get("replay_requires_fresh_approval") is not True:
        raise AnalysisPolicyError("analysis policy replay must require fresh approval")


def clear_approval_values() -> dict[str, bool]:
    return {key: False for key in sorted(APPROVAL_FIELDS)}


def _policy_from_builtin(name: str, value: Mapping[str, object]) -> AnalysisPolicy:
    return policy_from_options(
        str(value["name"]),
        str(value["description"]),
        value["options"],
        applicable_targets=tuple(value["applicable_targets"]),
        source=f"builtin:{name}",
    )


def _digest(value: Mapping[str, object]) -> str:
    payload = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _copy_json(value: object):
    return json.loads(json.dumps(value, ensure_ascii=False))


_BUILTINS: dict[str, dict[str, object]] = {
    "safe-static": {
        "name": "Safe Static",
        "description": "Built-in quick triage without active plugins, dynamic execution, or crawling.",
        "applicable_targets": ("any",),
        "options": {},
    },
    "deep-static": {
        "name": "Deep Static",
        "description": "Local file triage with Ghidra and recommended read-only plugins when available.",
        "applicable_targets": ("file",),
        "options": {
            "with_recommended": True,
            "decompile_with_ghidra": True,
            "ghidra_max_functions": 2500,
        },
    },
    "web-mapping": {
        "name": "Web Mapping",
        "description": "Bounded same-origin mapping; every network and active-plugin approval remains per run.",
        "applicable_targets": ("url",),
        "options": {
            "map_site": True,
            "crawl_max_pages": 25,
            "crawl_max_depth": 2,
            "max_redirects": 3,
        },
    },
    "offline-pcap": {
        "name": "Offline PCAP",
        "description": "Offline capture triage with recommended read-only packet-analysis plugins.",
        "applicable_targets": ("file",),
        "options": {
            "with_recommended": True,
        },
    },
    "sandbox-observe": {
        "name": "Sandbox Observe",
        "description": "Request a network-disabled Windows Sandbox observation; execution approval remains per run.",
        "applicable_targets": ("file",),
        "options": {
            "dynamic_sandbox": True,
            "dynamic_allow_network": False,
            "dynamic_duration_seconds": 30,
        },
    },
}
