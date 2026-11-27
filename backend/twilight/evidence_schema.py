from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, Mapping


COMPATIBILITY_REPORT_SCHEMA_VERSION = "1.0"
COMPATIBILITY_REPORT_DOCUMENT_TYPE = (
    "twilight-evidence-compatibility-report"
)
SCHEMA_MANIFEST_VERSION = "1.0"
SCHEMA_MANIFEST_DOCUMENT_TYPE = "twilight-evidence-schema-manifest"
MAX_EVIDENCE_DOCUMENT_BYTES = 64 * 1024 * 1024
MAX_CHECKS = 500
_VERSION_PATTERN = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)$")


@dataclass(frozen=True, slots=True)
class SchemaContract:
    family: str
    title: str
    document_type: str | None
    current_version: str
    supported_versions: tuple[str, ...]
    required_fields: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "family": self.family,
            "title": self.title,
            "document_type": self.document_type,
            "current_version": self.current_version,
            "supported_versions": list(self.supported_versions),
            "required_fields": list(self.required_fields),
        }


CONTRACTS = (
    SchemaContract(
        "primary-analysis",
        "Primary Analysis Evidence",
        None,
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "analysis_id",
            "target_path",
            "target_name",
            "summary",
            "classification",
            "scanner_backend",
            "evidence",
            "findings",
            "recommendations",
            "limitations",
        ),
    ),
    SchemaContract(
        "integrated-analysis",
        "Integrated Analysis Evidence",
        None,
        "1.9",
        tuple(f"1.{minor}" for minor in range(10)),
        (
            "schema_version",
            "summary",
            "primary",
            "plugin_results",
        ),
    ),
    SchemaContract(
        "history-entry",
        "Analysis History Entry",
        None,
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "id",
            "target",
            "status",
            "created_at",
            "summary",
        ),
    ),
    SchemaContract(
        "investigation-case",
        "Investigation Case",
        None,
        "1.0",
        ("1.0",),
        ("schema_version", "name", "analyses"),
    ),
    SchemaContract(
        "investigation-report",
        "Investigation Report",
        "twilight-investigation-report",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "analysis_id",
            "scope",
            "analysis",
        ),
    ),
    SchemaContract(
        "case-handoff-report",
        "Case Handoff Report",
        "twilight-case-handoff-report",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "source_case",
            "scope",
            "case_evidence",
        ),
    ),
    SchemaContract(
        "case-integrity-report",
        "Case Integrity Report",
        "twilight-case-integrity-report",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "counts",
            "artifacts",
        ),
    ),
    SchemaContract(
        "recovery-report",
        "Recovery Report",
        "twilight-recovery-report",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "counts",
            "entries",
        ),
    ),
    SchemaContract(
        "workspace-retention-plan",
        "Workspace Retention Plan",
        "twilight-workspace-retention-plan",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "generated_at",
            "workspace",
            "policy",
            "scan",
            "protected",
            "candidates",
            "approval",
            "boundary",
            "plan_digest",
        ),
    ),
    SchemaContract(
        "workspace-retention-result",
        "Workspace Retention Result",
        "twilight-workspace-retention-result",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "generated_at",
            "workspace",
            "source_plan_digest",
            "approval",
            "counts",
            "entries",
            "boundary",
        ),
    ),
    SchemaContract(
        "workspace-index-status",
        "Workspace SQLite Index Status",
        "twilight-workspace-index-status",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "database_path",
            "exists",
            "healthy",
            "fresh",
            "database_schema_version",
            "record_count",
            "counts",
            "indexed_at",
            "catalog_digest",
            "verified_count",
            "changed_count",
            "missing_count",
            "message",
        ),
    ),
    SchemaContract(
        "workspace-index-list",
        "Workspace SQLite Index List",
        "twilight-workspace-index-list",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "workspace",
            "catalog_digest",
            "record_count",
            "records",
            "boundary",
        ),
    ),
    SchemaContract(
        "authenticode-verification",
        "Windows Authenticode Verification",
        "twilight-authenticode-verification",
        "1.6",
        ("1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6"),
        (
            "schema_version",
            "document_type",
            "started_at",
            "verified_at",
            "target",
            "approval",
            "policy",
            "adapter",
            "verdict",
            "boundary",
            "limitations",
        ),
    ),
    SchemaContract(
        "fuzz-job",
        "Fuzzing Job",
        "twilight-fuzz-job",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "job_id",
            "name",
            "engine",
            "harness_profile",
            "status",
            "revision",
            "created_at",
            "updated_at",
            "target",
            "limits",
            "lifecycle",
            "boundary",
        ),
    ),
    SchemaContract(
        "vm-agent-profile",
        "VM Agent Profile",
        "twilight-vm-agent-profile",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "name",
            "adapter",
            "adapter_sha256",
            "profile",
            "snapshot",
            "agent_version",
            "agent_sha256",
        ),
    ),
    SchemaContract(
        "vm-agent-request",
        "VM Agent Collection Request",
        "twilight-vm-agent-request",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "session_id",
            "profile",
            "snapshot",
            "collector",
            "duration_seconds",
            "network_mode",
            "target_mode",
            "target_execution",
            "target_sha256",
            "host_exchange",
            "guest_exchange",
            "event_contract",
            "required_attestation",
            "request_digest",
        ),
    ),
    SchemaContract(
        "vm-agent-attestation",
        "VM Agent Adapter Attestation",
        "twilight-vm-agent-attestation",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "request_digest",
            "status",
            "target_exit_code",
            "snapshot_restored",
            "network_mode",
            "original_target_mounted",
            "target_sha256",
            "profile",
            "snapshot",
            "agent_version",
            "agent_sha256",
            "collector",
            "collector_started",
            "collector_stopped",
            "raw_events",
            "message",
        ),
    ),
    SchemaContract(
        "vm-agent-session",
        "VM Agent Session Manifest",
        "twilight-vm-agent-session",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "session_id",
            "backend",
            "target_source",
            "target_copy",
            "target_size",
            "target_sha256",
            "execution_mode",
            "duration_seconds",
            "network_enabled",
            "profile",
            "request_path",
            "request_digest",
            "output_directory",
            "created_at",
            "security",
        ),
    ),
    SchemaContract(
        "vm-agent-result",
        "VM Agent ETW Result",
        "twilight-vm-agent-result",
        "1.1",
        ("1.0", "1.1"),
        (
            "schema_version",
            "document_type",
            "backend",
            "status",
            "message",
            "network_enabled",
            "events",
            "processes",
            "file_changes",
            "file_io",
            "thread_events",
            "handle_events",
            "limitations",
        ),
    ),
    SchemaContract(
        "dynamic-anti-debug-request",
        "Dynamic Anti-Debug Observation Request",
        "twilight-dynamic-anti-debug-request",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "session_id",
            "profile",
            "snapshot",
            "target_sha256",
            "duration_seconds",
            "network_mode",
            "observer",
            "target_mode",
            "observation_contract",
            "required_attestation",
            "request_digest",
        ),
    ),
    SchemaContract(
        "dynamic-anti-debug-attestation",
        "Dynamic Anti-Debug Observer Attestation",
        "twilight-dynamic-anti-debug-attestation",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "request_digest",
            "status",
            "target_exit_code",
            "snapshot_restored",
            "network_mode",
            "original_target_mounted",
            "target_sha256",
            "profile",
            "snapshot",
            "agent_version",
            "agent_sha256",
            "observer",
            "observer_started",
            "observer_stopped",
            "raw_observations",
            "message",
        ),
    ),
    SchemaContract(
        "dynamic-anti-debug-result",
        "Dynamic Anti-Debug Observation Result",
        "twilight-dynamic-anti-debug-result",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "status",
            "message",
            "assessment",
            "observation_count",
            "rejected_observation_count",
            "observations",
            "findings",
            "limitations",
        ),
    ),
    SchemaContract(
        "fuzz-corpus-entry",
        "Fuzzing Corpus Entry",
        "twilight-fuzz-corpus-entry",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "job_id",
            "entry_id",
            "created_at",
            "origin",
            "source_name",
            "object",
            "boundary",
        ),
    ),
    SchemaContract(
        "fuzz-crash",
        "Fuzzing Crash",
        "twilight-fuzz-crash",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "job_id",
            "crash_id",
            "recorded_at",
            "engine",
            "bucket",
            "reported_facts",
            "input",
            "engine_report",
            "triage",
            "boundary",
        ),
    ),
    SchemaContract(
        "fuzz-verification",
        "Fuzzing Integrity Verification",
        "twilight-fuzz-verification",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "job_id",
            "verified_at",
            "healthy",
            "counts",
            "checks",
            "boundary",
        ),
    ),
    SchemaContract(
        "fuzz-list",
        "Fuzzing Record List",
        "twilight-fuzz-list",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "record_kind",
            "job_id",
            "record_count",
            "records",
            "boundary",
        ),
    ),
    SchemaContract(
        "compatibility-report",
        "Evidence Compatibility Report",
        COMPATIBILITY_REPORT_DOCUMENT_TYPE,
        COMPATIBILITY_REPORT_SCHEMA_VERSION,
        (COMPATIBILITY_REPORT_SCHEMA_VERSION,),
        (
            "schema_version",
            "document_type",
            "source",
            "detected",
            "compatibility",
            "counts",
            "checks",
        ),
    ),
    SchemaContract(
        "schema-manifest",
        "Evidence Schema Manifest",
        SCHEMA_MANIFEST_DOCUMENT_TYPE,
        SCHEMA_MANIFEST_VERSION,
        (SCHEMA_MANIFEST_VERSION,),
        (
            "schema_version",
            "document_type",
            "compatibility_policy",
            "contracts",
        ),
    ),
    SchemaContract(
        "alpha-contract-freeze",
        "Alpha Contract Freeze",
        "twilight-alpha-contract-freeze",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "twilight_version",
            "status",
            "completed_workflows",
            "contracts",
            "required_gates",
            "approval_boundary",
            "non_claims",
        ),
    ),
    SchemaContract(
        "package-manifest",
        "Windows Package Manifest",
        "twilight-package-manifest",
        "1.2",
        ("1.0", "1.1", "1.2"),
        (
            "schema_version",
            "document_type",
            "package_id",
            "twilight_version",
            "architecture",
            "files",
        ),
    ),
    SchemaContract(
        "package-health-report",
        "Windows Package Health Report",
        "twilight-package-health-report",
        "1.5",
        ("1.0", "1.1", "1.2", "1.3", "1.4", "1.5"),
        (
            "schema_version",
            "document_type",
            "package",
            "root",
            "healthy",
            "counts",
            "files",
            "boundary",
        ),
    ),
    SchemaContract(
        "package-trust-policy",
        "Windows Package Trust Policy",
        "twilight-package-trust-policy",
        "1.2",
        ("1.0", "1.1", "1.2"),
        (
            "schema_version",
            "document_type",
            "policy_id",
            "profile",
            "package_id",
            "publisher",
            "inventory",
            "required_signatures",
            "release_requirements",
            "boundary",
            "policy_digest",
        ),
    ),
    SchemaContract(
        "update-check",
        "Trusted Update Check",
        "twilight-update-check",
        "1.2",
        ("1.0", "1.1", "1.2"),
        (
            "schema_version",
            "document_type",
            "checked_at",
            "status",
            "message",
            "current_version",
            "channel",
            "feed",
            "release",
            "approval",
            "boundary",
        ),
    ),
    SchemaContract(
        "update-stage",
        "Trusted Update Staging",
        "twilight-update-stage",
        "1.2",
        ("1.0", "1.1", "1.2"),
        (
            "schema_version",
            "document_type",
            "started_at",
            "completed_at",
            "status",
            "message",
            "current_version",
            "channel",
            "feed",
            "release",
            "download",
            "trust_policy_digest",
            "expected_trust_policy_digest",
            "destination",
            "package",
            "approval",
            "boundary",
        ),
    ),
    SchemaContract(
        "analysis-policy",
        "Analysis Policy",
        "twilight-analysis-policy",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "name",
            "description",
            "applicable_targets",
            "options",
            "approval_policy",
            "policy_digest",
            "boundary",
        ),
    ),
    SchemaContract(
        "source-build-lock",
        "Source Build Lock",
        "twilight-source-build-lock",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "python_version",
            "archive",
            "requirements",
            "project_contract",
            "boundary",
            "lock_digest",
        ),
    ),
    SchemaContract(
        "source-archive-manifest",
        "Source Archive Manifest",
        "twilight-source-archive-manifest",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "archive_format",
            "fixed_timestamp",
            "source_lock_digest",
            "dependency_profiles",
            "dependency_lock_digest",
            "source_tree_sha256",
            "file_count",
            "source_bytes",
            "files",
            "boundary",
        ),
    ),
    SchemaContract(
        "source-build-report",
        "Source Build Report",
        "twilight-source-build-report",
        "1.0",
        ("1.0",),
        (
            "schema_version",
            "document_type",
            "generated_at",
            "operation",
            "healthy",
            "source",
            "profile",
            "lock_digest",
            "dependency_digest",
            "artifact",
            "counts",
            "checks",
            "boundary",
            "limitations",
        ),
    ),
)

_CONTRACT_BY_FAMILY = {item.family: item for item in CONTRACTS}
_CONTRACT_BY_DOCUMENT_TYPE = {
    item.document_type: item
    for item in CONTRACTS
    if item.document_type is not None
}


def schema_manifest() -> dict[str, object]:
    return {
        "schema_version": SCHEMA_MANIFEST_VERSION,
        "document_type": SCHEMA_MANIFEST_DOCUMENT_TYPE,
        "compatibility_policy": {
            "unknown_document_types": "reject",
            "unknown_future_versions": "reject",
            "automatic_migration": False,
            "unknown_fields": "preserve",
            "validation_scope": (
                "bounded structural and reference compatibility; not authenticity, "
                "safety, provenance, or chain of custody"
            ),
        },
        "contracts": [item.to_dict() for item in CONTRACTS],
    }


def inspect_evidence_file(
    source: str | os.PathLike[str],
    *,
    maximum_bytes: int = MAX_EVIDENCE_DOCUMENT_BYTES,
) -> dict[str, object]:
    path = Path(source).expanduser()
    source_info: dict[str, object] = {
        "name": path.name,
        "size_bytes": None,
        "sha256": "",
    }
    if maximum_bytes < 1:
        raise ValueError("maximum evidence document size must be positive")
    if path.is_symlink():
        return _invalid_report(
            source_info,
            "source_symlink_blocked",
            "$",
            "Symbolic-link Evidence JSON is not opened automatically.",
        )
    try:
        stat = path.stat()
    except OSError as exc:
        return _invalid_report(
            source_info,
            "source_unreadable",
            "$",
            f"Evidence JSON could not be read: {type(exc).__name__}.",
        )
    source_info["size_bytes"] = stat.st_size
    if not path.is_file():
        return _invalid_report(
            source_info,
            "source_not_file",
            "$",
            "Evidence source must be a regular JSON file.",
        )
    if stat.st_size > maximum_bytes:
        return _invalid_report(
            source_info,
            "source_too_large",
            "$",
            (
                f"Evidence JSON is larger than the {maximum_bytes}-byte "
                "compatibility-check limit."
            ),
        )
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return _invalid_report(
            source_info,
            "source_unreadable",
            "$",
            f"Evidence JSON could not be read: {type(exc).__name__}.",
        )
    source_info["size_bytes"] = len(raw)
    source_info["sha256"] = hashlib.sha256(raw).hexdigest()
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        return _invalid_report(
            source_info,
            "invalid_json",
            "$",
            f"Evidence source is not valid UTF-8 JSON: {type(exc).__name__}.",
        )
    return inspect_evidence_document(document, source=source_info)


def inspect_evidence_document(
    document: object,
    *,
    source: Mapping[str, object] | None = None,
    generated_at: str | None = None,
) -> dict[str, object]:
    source_info = {
        "name": str((source or {}).get("name") or ""),
        "size_bytes": _optional_nonnegative_int(
            (source or {}).get("size_bytes")
        ),
        "sha256": _digest((source or {}).get("sha256")),
    }
    checks: list[dict[str, str]] = []
    if not isinstance(document, Mapping):
        _add_check(
            checks,
            "error",
            "root_not_object",
            "$",
            "Evidence document root must be a JSON object.",
        )
        return _report(
            source_info,
            None,
            "",
            "invalid",
            checks,
            generated_at=generated_at,
        )

    contract = _detect_contract(document)
    if contract is None:
        _add_check(
            checks,
            "error",
            "document_type_unrecognized",
            "$",
            (
                "The JSON object does not match a supported TWILIGHT Evidence "
                "document family."
            ),
        )
        return _report(
            source_info,
            None,
            _text(document.get("schema_version")),
            "unrecognized",
            checks,
            generated_at=generated_at,
        )

    version = _text(document.get("schema_version"))
    version_status = _version_status(contract, version)
    if version_status == "invalid":
        _add_check(
            checks,
            "error",
            "schema_version_invalid",
            "$.schema_version",
            "schema_version must use a numeric major.minor form.",
        )
    elif version_status == "unsupported_newer":
        _add_check(
            checks,
            "error",
            "schema_version_newer",
            "$.schema_version",
            (
                f"{version} is newer than supported {contract.current_version}; "
                "TWILIGHT will not guess a conversion."
            ),
        )
    elif version_status == "unsupported_older":
        _add_check(
            checks,
            "error",
            "schema_version_older",
            "$.schema_version",
            (
                f"{version} is older than the supported range "
                f"{contract.supported_versions[0]}–{contract.current_version}."
            ),
        )
    elif version_status == "unsupported":
        _add_check(
            checks,
            "error",
            "schema_version_unsupported",
            "$.schema_version",
            f"{version} is not in the explicitly supported version set.",
        )
    elif version_status == "backward_compatible":
        _add_check(
            checks,
            "info",
            "schema_version_legacy",
            "$.schema_version",
            (
                f"{version} is an explicitly supported legacy version; "
                "the source is not rewritten."
            ),
        )

    for field in contract.required_fields:
        if field not in document:
            _add_check(
                checks,
                "error",
                "required_field_missing",
                f"$.{field}",
                f"Required field is missing for {contract.family}.",
            )

    _validate_family(contract.family, document, checks)
    version_error_codes = {
        "schema_version_invalid",
        "schema_version_newer",
        "schema_version_older",
        "schema_version_unsupported",
    }
    structural_errors = sum(
        item["severity"] == "error"
        and item["code"] not in version_error_codes
        for item in checks
    )
    status = "invalid" if structural_errors else version_status
    return _report(
        source_info,
        contract,
        version,
        status,
        checks,
        generated_at=generated_at,
    )


def require_compatible_document(
    document: object,
    *,
    expected_families: tuple[str, ...] = (),
) -> dict[str, object]:
    report = inspect_evidence_document(document)
    detected = report["detected"]
    compatibility = report["compatibility"]
    family = detected.get("family") if isinstance(detected, Mapping) else None
    if expected_families and family not in expected_families:
        raise ValueError(
            "unexpected Evidence document family: "
            f"{family or 'unrecognized'}"
        )
    if not bool(
        compatibility.get("compatible")
        if isinstance(compatibility, Mapping)
        else False
    ):
        status = (
            compatibility.get("status")
            if isinstance(compatibility, Mapping)
            else "invalid"
        )
        raise ValueError(f"unsupported or invalid Evidence schema: {status}")
    return report


def write_compatibility_json(
    report: Mapping[str, object],
    destination: str | os.PathLike[str],
) -> Path:
    path = Path(destination).expanduser()
    if path.suffix.casefold() != ".json":
        path = path.with_suffix(".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(dict(report), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    os.replace(temporary, path)
    return path.resolve()


def _detect_contract(document: Mapping[str, object]) -> SchemaContract | None:
    document_type = document.get("document_type")
    if isinstance(document_type, str):
        return _CONTRACT_BY_DOCUMENT_TYPE.get(document_type)
    if {
        "id",
        "target",
        "status",
        "created_at",
    }.issubset(document):
        return _CONTRACT_BY_FAMILY["history-entry"]
    if "analyses" in document and "name" in document:
        return _CONTRACT_BY_FAMILY["investigation-case"]
    if isinstance(document.get("primary"), Mapping):
        return _CONTRACT_BY_FAMILY["integrated-analysis"]
    if {
        "analysis_id",
        "target_path",
        "classification",
    }.issubset(document):
        return _CONTRACT_BY_FAMILY["primary-analysis"]
    return None


def _validate_family(
    family: str,
    document: Mapping[str, object],
    checks: list[dict[str, str]],
) -> None:
    if family == "primary-analysis":
        _validate_primary(document, checks, "$")
    elif family == "integrated-analysis":
        _validate_integrated(document, checks, "$")
    elif family == "history-entry":
        _validate_history(document, checks)
    elif family == "investigation-case":
        _validate_case(document, checks, "$", validate_version=False)
    elif family == "investigation-report":
        _validate_nested_analysis(document.get("analysis"), checks, "$.analysis")
    elif family == "case-handoff-report":
        _validate_case(document.get("case_evidence"), checks, "$.case_evidence")
    elif family == "case-integrity-report":
        _require_type(document, "counts", Mapping, checks)
        _require_type(document, "artifacts", list, checks)
    elif family == "recovery-report":
        _require_type(document, "counts", Mapping, checks)
        _require_type(document, "entries", list, checks)
    elif family == "workspace-retention-plan":
        for field in ("workspace", "policy", "scan", "protected", "approval"):
            _require_type(document, field, Mapping, checks)
        _require_type(document, "candidates", list, checks)
        try:
            from twilight.workspace_retention import validate_retention_plan

            validate_retention_plan(document)
        except ValueError as exc:
            _add_check(
                checks,
                "error",
                "workspace_retention_plan_invalid",
                "$",
                str(exc),
            )
    elif family == "workspace-retention-result":
        _require_type(document, "workspace", Mapping, checks)
        _require_type(document, "approval", Mapping, checks)
        _require_type(document, "counts", Mapping, checks)
        _require_type(document, "entries", list, checks)
    elif family == "workspace-index-status":
        _require_type(document, "counts", Mapping, checks)
        for field in ("exists", "healthy", "fresh"):
            _require_type(document, field, bool, checks)
        for field in (
            "record_count",
            "verified_count",
            "changed_count",
            "missing_count",
        ):
            _require_type(document, field, int, checks)
    elif family == "workspace-index-list":
        _require_type(document, "records", list, checks)
        _require_type(document, "boundary", Mapping, checks)
    elif family == "authenticode-verification":
        _validate_authenticode(document, checks)
    elif family == "package-trust-policy":
        try:
            from twilight.package_trust import validate_package_trust_policy

            validate_package_trust_policy(dict(document))
        except ValueError as exc:
            _add_check(
                checks,
                "error",
                "package_trust_policy_invalid",
                "$",
                str(exc),
            )
    elif family == "package-manifest":
        if document.get("schema_version") in {"1.1", "1.2"}:
            _require_type(document, "trust_policy", Mapping, checks)
            if document.get("schema_version") == "1.2":
                _require_type(
                    document,
                    "application_identity",
                    Mapping,
                    checks,
                )
            try:
                from twilight.package_lifecycle import _validate_manifest

                _validate_manifest(dict(document))
            except ValueError as exc:
                _add_check(
                    checks,
                    "error",
                    "package_manifest_invalid",
                    "$",
                    str(exc),
                )
    elif family == "package-health-report":
        if document.get("schema_version") in {"1.2", "1.3", "1.4", "1.5"}:
            _validate_package_health(document, checks)
    elif family == "alpha-contract-freeze":
        _validate_alpha_contract_freeze(document, checks)
    elif family in {"update-check", "update-stage"}:
        try:
            from twilight.updates import validate_update_document

            validate_update_document(document)
        except (OSError, ValueError) as exc:
            _add_check(
                checks,
                "error",
                "update_document_invalid",
                "$",
                str(exc),
            )
    elif family == "fuzz-job":
        for field in ("target", "limits", "boundary"):
            _require_type(document, field, Mapping, checks)
        _require_type(document, "lifecycle", list, checks)
        _require_type(document, "revision", int, checks)
    elif family.startswith("vm-agent-"):
        _validate_vm_agent(family, document, checks)
    elif family.startswith("dynamic-anti-debug-"):
        _validate_dynamic_anti_debug(family, document, checks)
    elif family == "fuzz-corpus-entry":
        _require_type(document, "object", Mapping, checks)
        _require_type(document, "boundary", Mapping, checks)
    elif family == "fuzz-crash":
        for field in (
            "bucket",
            "reported_facts",
            "input",
            "triage",
            "boundary",
        ):
            _require_type(document, field, Mapping, checks)
    elif family == "fuzz-verification":
        _require_type(document, "healthy", bool, checks)
        _require_type(document, "counts", Mapping, checks)
        _require_type(document, "checks", list, checks)
        _require_type(document, "boundary", Mapping, checks)
    elif family == "fuzz-list":
        _require_type(document, "record_count", int, checks)
        _require_type(document, "records", list, checks)
        _require_type(document, "boundary", Mapping, checks)
    elif family == "compatibility-report":
        _require_type(document, "source", Mapping, checks)
        _require_type(document, "detected", Mapping, checks)
        _require_type(document, "compatibility", Mapping, checks)
        _require_type(document, "checks", list, checks)
    elif family == "schema-manifest":
        _require_type(document, "compatibility_policy", Mapping, checks)
        _require_type(document, "contracts", list, checks)
    elif family == "analysis-policy":
        try:
            from twilight.analysis_policy import policy_from_document

            policy_from_document(document, source="schema-check")
        except ValueError as exc:
            _add_check(
                checks,
                "error",
                "analysis_policy_invalid",
                "$",
                str(exc),
            )
    elif family == "source-build-lock":
        try:
            from twilight.source_build import (
                validate_source_build_lock_document,
            )

            validate_source_build_lock_document(document)
        except ValueError as exc:
            _add_check(
                checks,
                "error",
                "source_build_lock_invalid",
                "$",
                str(exc),
            )
    elif family == "source-archive-manifest":
        _require_type(document, "dependency_profiles", Mapping, checks)
        _require_type(document, "files", list, checks)
        _require_type(document, "boundary", Mapping, checks)
    elif family == "source-build-report":
        for field in ("source", "artifact", "counts", "boundary"):
            _require_type(document, field, Mapping, checks)
        _require_type(document, "checks", list, checks)
        _require_type(document, "limitations", list, checks)


def _validate_vm_agent(
    family: str,
    document: Mapping[str, object],
    checks: list[dict[str, str]],
) -> None:
    def integer(field: str, minimum: int, maximum: int) -> None:
        value = document.get(field)
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not minimum <= value <= maximum
        ):
            _add_check(
                checks,
                "error",
                "vm_agent_integer_invalid",
                f"$.{field}",
                f"VM Agent {field} is outside its bounded integer range.",
            )

    def digest(field: str) -> None:
        value = document.get(field)
        if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
            _add_check(
                checks,
                "error",
                "vm_agent_digest_invalid",
                f"$.{field}",
                "VM Agent digest must be a lowercase SHA-256 value.",
            )

    if family == "vm-agent-profile":
        for field in (
            "name",
            "adapter",
            "profile",
            "snapshot",
            "agent_version",
        ):
            value = document.get(field)
            if not isinstance(value, str) or not value or len(value) > 4096:
                _add_check(
                    checks,
                    "error",
                    "vm_agent_profile_field_invalid",
                    f"$.{field}",
                    "VM Agent profile text must be bounded and non-empty.",
                )
        digest("adapter_sha256")
        digest("agent_sha256")
        return

    for field in ("request_digest", "target_sha256"):
        if field in document:
            digest(field)
    if family == "vm-agent-request":
        for field in (
            "host_exchange",
            "guest_exchange",
            "event_contract",
            "required_attestation",
        ):
            _require_type(document, field, Mapping, checks)
        integer("duration_seconds", 5, 300)
        if document.get("collector") != "etw":
            _add_check(
                checks,
                "error",
                "vm_agent_collector_invalid",
                "$.collector",
                "VM Agent request must select the ETW collector.",
            )
        if document.get("target_mode") != "staged_copy":
            _add_check(
                checks,
                "error",
                "vm_agent_target_boundary_invalid",
                "$.target_mode",
                "VM Agent request must use a staged target copy.",
            )
        recorded = document.get("request_digest")
        canonical = dict(document)
        canonical.pop("request_digest", None)
        payload = json.dumps(
            canonical,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if recorded != hashlib.sha256(payload).hexdigest():
            _add_check(
                checks,
                "error",
                "vm_agent_request_digest_mismatch",
                "$.request_digest",
                "VM Agent request digest does not match canonical content.",
            )
        required = document.get("required_attestation")
        if isinstance(required, Mapping):
            for field, expected in (
                ("snapshot_restored", True),
                ("original_target_mounted", False),
                ("collector", "etw"),
                ("collector_started", True),
                ("collector_stopped", True),
            ):
                if required.get(field) is not expected and required.get(field) != expected:
                    _add_check(
                        checks,
                        "error",
                        "vm_agent_request_boundary_invalid",
                        f"$.required_attestation.{field}",
                        f"VM Agent request requires {field}={expected!r}.",
                    )
        return

    if family == "vm-agent-attestation":
        integer("target_exit_code", -(2**31), 2**31 - 1)
        _require_type(document, "raw_events", Mapping, checks)
        for field, expected in (
            ("status", "completed"),
            ("snapshot_restored", True),
            ("original_target_mounted", False),
            ("collector", "etw"),
            ("collector_started", True),
            ("collector_stopped", True),
        ):
            if document.get(field) is not expected and document.get(field) != expected:
                _add_check(
                    checks,
                    "error",
                    "vm_agent_attestation_boundary_invalid",
                    f"$.{field}",
                    f"VM Agent attestation requires {field}={expected!r}.",
                )
        digest("agent_sha256")
        raw = document.get("raw_events")
        if isinstance(raw, Mapping):
            value = raw.get("sha256")
            if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
                _add_check(
                    checks,
                    "error",
                    "vm_agent_raw_digest_invalid",
                    "$.raw_events.sha256",
                    "Raw ETW digest must be a lowercase SHA-256 value.",
                )
            for field, maximum in (
                ("size_bytes", 64 * 1024 * 1024),
                ("event_count", 100_000),
            ):
                value = raw.get(field)
                if (
                    isinstance(value, bool)
                    or not isinstance(value, int)
                    or not 0 <= value <= maximum
                ):
                    _add_check(
                        checks,
                        "error",
                        "vm_agent_raw_bound_invalid",
                        f"$.raw_events.{field}",
                        f"Raw ETW {field} is outside its safety limit.",
                    )
        return

    if family == "vm-agent-session":
        for field in ("profile", "security"):
            _require_type(document, field, Mapping, checks)
        _require_type(document, "network_enabled", bool, checks)
        integer("target_size", 1, 512 * 1024 * 1024)
        digest("request_digest")
        return

    if family == "vm-agent-result":
        for field in (
            "events",
            "processes",
            "file_changes",
            "file_io",
            "thread_events",
            "handle_events",
            "limitations",
        ):
            _require_type(document, field, list, checks)
        _require_type(document, "network_enabled", bool, checks)
        if document.get("backend") != "vm-agent-etw":
            _add_check(
                checks,
                "error",
                "vm_agent_result_backend_invalid",
                "$.backend",
                "VM Agent result backend must be vm-agent-etw.",
            )
        if document.get("schema_version") == "1.1":
            _require_type(
                document,
                "dynamic_anti_debugging",
                Mapping,
                checks,
            )
            nested = document.get("dynamic_anti_debugging")
            if isinstance(nested, Mapping):
                required = (
                    "schema_version",
                    "document_type",
                    "status",
                    "message",
                    "assessment",
                    "observation_count",
                    "rejected_observation_count",
                    "observations",
                    "findings",
                    "limitations",
                )
                for field in required:
                    if field not in nested:
                        _add_check(
                            checks,
                            "error",
                            "vm_agent_dynamic_anti_debug_field_missing",
                            f"$.dynamic_anti_debugging.{field}",
                            (
                                "VM Agent Result 1.1 nested dynamic "
                                f"Anti-Debug result is missing {field}."
                            ),
                        )
                for field, expected in (
                    ("document_type", "twilight-dynamic-anti-debug-result"),
                    ("schema_version", "1.0"),
                ):
                    if nested.get(field) != expected:
                        _add_check(
                            checks,
                            "error",
                            "vm_agent_dynamic_anti_debug_contract_invalid",
                            f"$.dynamic_anti_debugging.{field}",
                            (
                                "VM Agent Result 1.1 nested dynamic "
                                f"Anti-Debug {field} must be {expected}."
                            ),
                        )
                nested_checks: list[dict[str, str]] = []
                _validate_dynamic_anti_debug(
                    "dynamic-anti-debug-result",
                    nested,
                    nested_checks,
                )
                for nested_check in nested_checks:
                    item = dict(nested_check)
                    path = item.get("path", "$")
                    item["path"] = (
                        "$.dynamic_anti_debugging"
                        if path == "$"
                        else f"$.dynamic_anti_debugging{path[1:]}"
                    )
                    checks.append(item)


def _validate_dynamic_anti_debug(
    family: str,
    document: Mapping[str, object],
    checks: list[dict[str, str]],
) -> None:
    def digest(field: str, path: str | None = None) -> None:
        value = document.get(field)
        if (
            not isinstance(value, str)
            or re.fullmatch(r"[0-9a-f]{64}", value) is None
        ):
            _add_check(
                checks,
                "error",
                "dynamic_anti_debug_digest_invalid",
                path or f"$.{field}",
                "Dynamic Anti-Debug digest must be a lowercase SHA-256 value.",
            )

    def integer(field: str, minimum: int, maximum: int) -> None:
        value = document.get(field)
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or not minimum <= value <= maximum
        ):
            _add_check(
                checks,
                "error",
                "dynamic_anti_debug_integer_invalid",
                f"$.{field}",
                f"Dynamic Anti-Debug {field} is outside its safety limit.",
            )

    from twilight.dynamic_anti_debug import (
        MAX_NORMALIZED_OBSERVATIONS,
        MAX_RAW_BYTES,
        MAX_RAW_OBSERVATIONS,
        OBSERVER,
    )

    if family == "dynamic-anti-debug-request":
        for field in ("observation_contract", "required_attestation"):
            _require_type(document, field, Mapping, checks)
        integer("duration_seconds", 5, 300)
        digest("target_sha256")
        if document.get("observer") != OBSERVER:
            _add_check(
                checks,
                "error",
                "dynamic_anti_debug_observer_invalid",
                "$.observer",
                "Dynamic Anti-Debug request observer is not supported.",
            )
        if document.get("target_mode") != "staged_copy":
            _add_check(
                checks,
                "error",
                "dynamic_anti_debug_target_boundary_invalid",
                "$.target_mode",
                "Dynamic Anti-Debug request must use a staged target copy.",
            )
        recorded = document.get("request_digest")
        canonical = dict(document)
        canonical.pop("request_digest", None)
        payload = json.dumps(
            canonical,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if recorded != hashlib.sha256(payload).hexdigest():
            _add_check(
                checks,
                "error",
                "dynamic_anti_debug_request_digest_mismatch",
                "$.request_digest",
                "Dynamic Anti-Debug request digest does not match canonical content.",
            )
        required = document.get("required_attestation")
        if isinstance(required, Mapping):
            for field, expected in (
                ("snapshot_restored", True),
                ("original_target_mounted", False),
                ("observer", OBSERVER),
                ("observer_started", True),
                ("observer_stopped", True),
            ):
                if (
                    required.get(field) is not expected
                    and required.get(field) != expected
                ):
                    _add_check(
                        checks,
                        "error",
                        "dynamic_anti_debug_request_boundary_invalid",
                        f"$.required_attestation.{field}",
                        f"Dynamic Anti-Debug request requires {field}={expected!r}.",
                    )
        contract = document.get("observation_contract")
        if isinstance(contract, Mapping):
            expected_bounds = (
                ("max_raw_observations", MAX_RAW_OBSERVATIONS),
                ("max_raw_bytes", MAX_RAW_BYTES),
                (
                    "max_normalized_observations",
                    MAX_NORMALIZED_OBSERVATIONS,
                ),
            )
            for field, expected in expected_bounds:
                if contract.get(field) != expected:
                    _add_check(
                        checks,
                        "error",
                        "dynamic_anti_debug_bound_invalid",
                        f"$.observation_contract.{field}",
                        f"Dynamic Anti-Debug {field} must be {expected}.",
                    )
        return

    for field in ("request_digest", "target_sha256"):
        if field in document:
            digest(field)

    if family == "dynamic-anti-debug-attestation":
        integer("target_exit_code", -(2**31), 2**31 - 1)
        _require_type(document, "raw_observations", Mapping, checks)
        for field, expected in (
            ("status", "completed"),
            ("snapshot_restored", True),
            ("original_target_mounted", False),
            ("observer", OBSERVER),
            ("observer_started", True),
            ("observer_stopped", True),
        ):
            if (
                document.get(field) is not expected
                and document.get(field) != expected
            ):
                _add_check(
                    checks,
                    "error",
                    "dynamic_anti_debug_attestation_boundary_invalid",
                    f"$.{field}",
                    f"Dynamic Anti-Debug attestation requires {field}={expected!r}.",
                )
        digest("agent_sha256")
        raw = document.get("raw_observations")
        if isinstance(raw, Mapping):
            value = raw.get("sha256")
            if (
                not isinstance(value, str)
                or re.fullmatch(r"[0-9a-f]{64}", value) is None
            ):
                _add_check(
                    checks,
                    "error",
                    "dynamic_anti_debug_raw_digest_invalid",
                    "$.raw_observations.sha256",
                    "Dynamic Anti-Debug raw digest must be lowercase SHA-256.",
                )
            for field, maximum in (
                ("size_bytes", MAX_RAW_BYTES),
                ("observation_count", MAX_RAW_OBSERVATIONS),
            ):
                value = raw.get(field)
                if (
                    isinstance(value, bool)
                    or not isinstance(value, int)
                    or not 0 <= value <= maximum
                ):
                    _add_check(
                        checks,
                        "error",
                        "dynamic_anti_debug_raw_bound_invalid",
                        f"$.raw_observations.{field}",
                        f"Dynamic Anti-Debug raw {field} is out of bounds.",
                    )
        return

    if family == "dynamic-anti-debug-result":
        for field in ("observations", "findings", "limitations"):
            _require_type(document, field, list, checks)
        integer("observation_count", 0, MAX_NORMALIZED_OBSERVATIONS)
        integer(
            "rejected_observation_count",
            0,
            MAX_RAW_OBSERVATIONS,
        )
        if document.get("status") == "completed":
            for field in ("request_digest", "target_sha256", "raw_sha256"):
                digest(field)
            integer("raw_size_bytes", 0, MAX_RAW_BYTES)
            integer("raw_observation_count", 0, MAX_RAW_OBSERVATIONS)
            _require_type(document, "attestation", Mapping, checks)
            _require_type(document, "correlation", Mapping, checks)


def _validate_update_document(
    family: str,
    document: Mapping[str, object],
    checks: list[dict[str, str]],
) -> None:
    approval = document.get("approval")
    boundary = document.get("boundary")
    _require_type(document, "approval", Mapping, checks)
    _require_type(document, "boundary", Mapping, checks)
    if not isinstance(approval, Mapping) or not isinstance(boundary, Mapping):
        return

    status = document.get("status")
    recognized = (
        {
            "blocked",
            "update-available",
            "up-to-date",
            "no-compatible-release",
        }
        if family == "update-check"
        else {"blocked", "up-to-date", "staged"}
    )
    if status not in recognized:
        _add_check(
            checks,
            "error",
            "update_status_invalid",
            "$.status",
            "Trusted Update status is not recognized.",
        )
    if document.get("channel") not in {"stable", "prerelease"}:
        _add_check(
            checks,
            "error",
            "update_channel_invalid",
            "$.channel",
            "Trusted Update channel must be stable or prerelease.",
        )
    if approval.get("stored_for_replay") is not False:
        _add_check(
            checks,
            "error",
            "update_approval_persisted",
            "$.approval.stored_for_replay",
            "Trusted Update approvals must never be stored for replay.",
        )

    expected_boundary = {
        "background_check_enabled": False,
        "automatic_install_performed": False,
        "privilege_escalation_requested": False,
        "application_launched": False,
        "analysis_target_executed": False,
        "credentials_stored": False,
        "approval_stored_for_replay": False,
        "github_metadata_is_publisher_signature": False,
        "asset_digest_alone_is_release_trust": False,
    }
    for field, expected in expected_boundary.items():
        if boundary.get(field) is not expected:
            _add_check(
                checks,
                "error",
                "update_boundary_invalid",
                f"$.boundary.{field}",
                f"Trusted Update boundary requires {field}=false.",
            )

    network_approved = approval.get("network_approved_for_this_run")
    if not isinstance(network_approved, bool):
        _add_check(
            checks,
            "error",
            "update_approval_invalid",
            "$.approval.network_approved_for_this_run",
            "Trusted Update network approval must be boolean.",
        )
    network_requested = boundary.get("network_requested")
    if not isinstance(network_requested, bool):
        _add_check(
            checks,
            "error",
            "update_boundary_invalid",
            "$.boundary.network_requested",
            "Trusted Update network request state must be boolean.",
        )
    if status == "blocked":
        if network_requested is not False:
            _add_check(
                checks,
                "error",
                "blocked_update_requested_network",
                "$.boundary.network_requested",
                "A blocked Trusted Update operation cannot claim a network request.",
            )
    elif network_approved is not True or network_requested is not True:
        _add_check(
            checks,
            "error",
            "update_network_claim_inconsistent",
            "$.approval",
            "A completed Trusted Update lookup requires fresh network approval evidence.",
        )

    package_downloaded = boundary.get("package_downloaded")
    if not isinstance(package_downloaded, bool):
        _add_check(
            checks,
            "error",
            "update_boundary_invalid",
            "$.boundary.package_downloaded",
            "Trusted Update package download state must be boolean.",
        )

    release = document.get("release")
    if release is not None and not isinstance(release, Mapping):
        _add_check(
            checks,
            "error",
            "update_release_invalid",
            "$.release",
            "Trusted Update release evidence must be an object or null.",
        )
    elif isinstance(release, Mapping):
        if release.get("repository") != "BJtaito/twilight-oss":
            _add_check(
                checks,
                "error",
                "update_repository_invalid",
                "$.release.repository",
                "Trusted Update release must belong to the fixed repository.",
            )
        version = release.get("version")
        if (
            not isinstance(version, str)
            or re.fullmatch(
                r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
                r"(?:(?:a|b|rc)(?:0|[1-9]\d*))?",
                version,
            )
            is None
        ):
            _add_check(
                checks,
                "error",
                "update_version_invalid",
                "$.release.version",
                "Trusted Update release version is invalid.",
            )
        for field in ("package", "trust_digest"):
            asset = release.get(field)
            if not isinstance(asset, Mapping):
                _add_check(
                    checks,
                    "error",
                    "update_asset_invalid",
                    f"$.release.{field}",
                    "Trusted Update release assets must be objects.",
                )
                continue
            digest = asset.get("sha256")
            if (
                not isinstance(digest, str)
                or re.fullmatch(r"[0-9a-f]{64}", digest) is None
            ):
                _add_check(
                    checks,
                    "error",
                    "update_digest_invalid",
                    f"$.release.{field}.sha256",
                    "Trusted Update asset digest must be lowercase SHA-256.",
                )
            size = asset.get("bytes")
            maximum = (
                4 * 1024
                if field == "trust_digest"
                else 4 * 1024 * 1024 * 1024
            )
            if (
                isinstance(size, bool)
                or not isinstance(size, int)
                or size < 1
                or size > maximum
            ):
                _add_check(
                    checks,
                    "error",
                    "update_asset_size_invalid",
                    f"$.release.{field}.bytes",
                    "Trusted Update asset size is outside the bounded range.",
                )

    if family == "update-check":
        _require_type(document, "feed", Mapping, checks)
        feed = document.get("feed")
        if isinstance(feed, Mapping):
            count = feed.get("release_count")
            if (
                feed.get("repository") != "BJtaito/twilight-oss"
                or feed.get("url")
                != (
                    "https://api.github.com/repos/BJtaito/twilight-oss/"
                    "releases?per_page=20"
                )
            ):
                _add_check(
                    checks,
                    "error",
                    "update_feed_invalid",
                    "$.feed",
                    "Trusted Update Evidence must preserve the fixed release feed.",
                )
            if (
                isinstance(count, bool)
                or not isinstance(count, int)
                or not 0 <= count <= 20
            ):
                _add_check(
                    checks,
                    "error",
                    "update_release_count_invalid",
                    "$.feed.release_count",
                    "Trusted Update release count is outside the bounded range.",
                )
        if package_downloaded is not False:
            _add_check(
                checks,
                "error",
                "update_check_download_claim",
                "$.boundary.package_downloaded",
                "Trusted Update checks cannot claim a package download.",
            )
        if status == "update-available" and not isinstance(release, Mapping):
            _add_check(
                checks,
                "error",
                "update_release_missing",
                "$.release",
                "Available update status requires bounded release evidence.",
            )
        return

    for field in (
        "download_approved_for_this_run",
        "package_trust_approved_for_this_run",
    ):
        if not isinstance(approval.get(field), bool):
            _add_check(
                checks,
                "error",
                "update_approval_invalid",
                f"$.approval.{field}",
                "Trusted Update staging approval must be boolean.",
            )
    if status != "staged":
        if package_downloaded is not False:
            _add_check(
                checks,
                "error",
                "update_stage_download_claim_inconsistent",
                "$.boundary.package_downloaded",
                "Only successful staging can claim a package download.",
            )
        return

    if (
        network_approved is not True
        or approval.get("download_approved_for_this_run") is not True
        or approval.get("package_trust_approved_for_this_run") is not True
        or package_downloaded is not True
    ):
        _add_check(
            checks,
            "error",
            "update_stage_approval_incomplete",
            "$.approval",
            "Successful update staging requires all fresh approvals and a bounded download.",
        )
    for field in ("release", "download", "package"):
        if not isinstance(document.get(field), Mapping):
            _add_check(
                checks,
                "error",
                "update_stage_evidence_missing",
                f"$.{field}",
                f"Successful update staging requires {field} evidence.",
            )
    digest = document.get("trust_policy_digest")
    if not isinstance(digest, str) or re.fullmatch(
        r"[0-9a-f]{64}",
        digest,
    ) is None:
        _add_check(
            checks,
            "error",
            "update_digest_invalid",
            "$.trust_policy_digest",
            "Successful update staging requires a lowercase Trust Policy SHA-256.",
        )
    package = document.get("package")
    if isinstance(package, Mapping):
        release_version = (
            release.get("version")
            if isinstance(release, Mapping)
            else None
        )
        package_identity = package.get("package")
        package_identity = (
            package_identity
            if isinstance(package_identity, Mapping)
            else {}
        )
        trust = package.get("trust")
        trust = trust if isinstance(trust, Mapping) else {}
        policy = trust.get("policy")
        policy = policy if isinstance(policy, Mapping) else {}
        download = document.get("download")
        download = download if isinstance(download, Mapping) else {}
        release_package = (
            release.get("package")
            if isinstance(release, Mapping)
            else {}
        )
        release_package = (
            release_package
            if isinstance(release_package, Mapping)
            else {}
        )
        if (
            package.get("release_ready") is not True
            or trust.get("status") != "release-ready"
        ):
            _add_check(
                checks,
                "error",
                "update_package_not_release_ready",
                "$.package",
                "Successful update staging requires release-ready Package Health evidence.",
            )
        if (
            package_identity.get("twilight_version") != release_version
            or policy.get("policy_digest") != digest
            or release_package.get("sha256")
            != download.get("archive_sha256")
            or download.get("github_digest_match") is not True
        ):
            _add_check(
                checks,
                "error",
                "update_stage_link_invalid",
                "$",
                "Staged version, ZIP digest, Policy Digest, and Package Health evidence must remain linked.",
            )
        if package.get("schema_version") in {"1.2", "1.3", "1.4"}:
            _validate_package_health(package, checks)


def _validate_package_health(
    document: Mapping[str, object],
    checks: list[dict[str, str]],
) -> None:
    for field in ("healthy", "installable", "release_ready"):
        _require_type(document, field, bool, checks)
        if field not in document:
            _add_check(
                checks,
                "error",
                "package_health_field_missing",
                f"$.{field}",
                f"Current Package Health requires {field}.",
            )
    _require_type(document, "trust", Mapping, checks)
    if "trust" not in document:
        _add_check(
            checks,
            "error",
            "package_health_field_missing",
            "$.trust",
            "Current Package Health requires trust.",
        )
    trust = document.get("trust")
    if not isinstance(trust, Mapping):
        return
    for field in (
        "inventory_healthy",
        "installable",
        "release_ready",
    ):
        if not isinstance(trust.get(field), bool):
            _add_check(
                checks,
                "error",
                "package_trust_state_invalid",
                f"$.trust.{field}",
                "Package trust decision state must be boolean.",
            )
    for field in (
        "policy",
        "publisher",
        "inventory",
        "signature_verification",
        "boundary",
    ):
        _require_type(trust, field, Mapping, checks, path="$.trust")
    for report_field, trust_field in (
        ("healthy", "inventory_healthy"),
        ("installable", "installable"),
        ("release_ready", "release_ready"),
    ):
        if document.get(report_field) != trust.get(trust_field):
            _add_check(
                checks,
                "error",
                "package_trust_report_inconsistent",
                f"$.{report_field}",
                f"Package report {report_field} must match trust.{trust_field}.",
            )
    if document.get("release_ready") is True and (
        document.get("healthy") is not True
        or document.get("installable") is not True
    ):
        _add_check(
            checks,
            "error",
            "package_release_readiness_inconsistent",
            "$.release_ready",
            "Release-ready package health must also be healthy and installable.",
        )

    if document.get("schema_version") == "1.4":
        signature_verification = trust.get("signature_verification")
        files = (
            signature_verification.get("files")
            if isinstance(signature_verification, Mapping)
            else None
        )
        if not isinstance(files, list):
            _add_check(
                checks,
                "error",
                "package_signature_source_rows_invalid",
                "$.trust.signature_verification.files",
                "Package Health schema 1.4 requires signature verification rows.",
            )
        else:
            for index, row in enumerate(files):
                if not isinstance(row, Mapping):
                    _add_check(
                        checks,
                        "error",
                        "package_signature_source_row_invalid",
                        f"$.trust.signature_verification.files[{index}]",
                        "Package signature verification rows must be objects.",
                    )
                    continue
                source = row.get("observed_signature_source")
                requirement_met = row.get("embedded_signature_requirement_met")
                if source not in {None, "embedded", "catalog", "none", "unknown"} or not isinstance(
                    requirement_met, bool
                ) or requirement_met is not (source == "embedded"):
                    _add_check(
                        checks,
                        "error",
                        "package_signature_source_row_invalid",
                        f"$.trust.signature_verification.files[{index}]",
                        "Observed source and embedded-signature requirement state must agree.",
                    )
                if (
                    document.get("release_ready") is True
                    and requirement_met is not True
                ):
                    _add_check(
                        checks,
                        "error",
                        "package_release_signature_source_invalid",
                        f"$.trust.signature_verification.files[{index}]",
                        "Release-ready Package Health requires embedded Authenticode rows.",
                    )

    package = document.get("package")
    if not isinstance(package, Mapping):
        _add_check(
            checks,
            "error",
            "package_identity_state_invalid",
            "$.package",
            "Current Package Health requires bounded package identity state.",
        )
    else:
        identity = package.get("application_identity")
        if not isinstance(identity, Mapping):
            _add_check(
                checks,
                "error",
                "package_identity_state_invalid",
                "$.package.application_identity",
                "Current Package Health requires Application Identity state.",
            )
        else:
            manifest_schema = package.get("manifest_schema_version")
            status = identity.get("status")
            required = identity.get("required")
            valid = identity.get("valid")
            if status not in {
                "legacy-unmeasured",
                "verified",
                "inventory-invalid",
                "identity-invalid",
                "descriptor-mismatch",
            }:
                _add_check(
                    checks,
                    "error",
                    "package_identity_status_invalid",
                    "$.package.application_identity.status",
                    "Application Identity status is not recognized.",
                )
            if not isinstance(required, bool) or not isinstance(valid, bool):
                _add_check(
                    checks,
                    "error",
                    "package_identity_state_invalid",
                    "$.package.application_identity",
                    "Application Identity required and valid states must be boolean.",
                )
            if manifest_schema == "1.2":
                for field in (
                    "metadata_sha256",
                    "master_sha256",
                    "windows_sha256",
                ):
                    value = identity.get(field)
                    if (
                        not isinstance(value, str)
                        or re.fullmatch(r"[0-9a-f]{64}", value) is None
                    ):
                        _add_check(
                            checks,
                            "error",
                            "package_identity_digest_invalid",
                            f"$.package.application_identity.{field}",
                            "Current Application Identity digests must be lowercase SHA-256.",
                        )
                if required is not True:
                    _add_check(
                        checks,
                        "error",
                        "package_identity_requirement_invalid",
                        "$.package.application_identity.required",
                        "Manifest schema 1.2 requires measured Application Identity.",
                    )
                if valid is True:
                    boundary = identity.get("boundary")
                    if status != "verified" or not isinstance(boundary, Mapping):
                        _add_check(
                            checks,
                            "error",
                            "package_identity_claim_inconsistent",
                            "$.package.application_identity",
                            "Valid Application Identity requires verified status and boundaries.",
                        )
                    elif any(
                        boundary.get(field) is not False
                        for field in (
                            "icon_is_publisher_authentication",
                            "icon_is_code_signature",
                            "product_metadata_is_release_trust",
                        )
                    ):
                        _add_check(
                            checks,
                            "error",
                            "package_identity_boundary_invalid",
                            "$.package.application_identity.boundary",
                            "Application Identity must preserve all non-authentication boundaries.",
                        )
                elif status == "verified":
                    _add_check(
                        checks,
                        "error",
                        "package_identity_claim_inconsistent",
                        "$.package.application_identity",
                        "Verified Application Identity must be valid.",
                    )
                if valid is not True and (
                    document.get("healthy") is True
                    or document.get("installable") is True
                ):
                    _add_check(
                        checks,
                        "error",
                        "package_identity_health_inconsistent",
                        "$.package.application_identity",
                        "Invalid current Application Identity cannot be healthy or installable.",
                    )
            elif manifest_schema in {"1.0", "1.1"} and (
                required is not False
                or valid is not False
                or status != "legacy-unmeasured"
            ):
                _add_check(
                    checks,
                    "error",
                    "package_identity_legacy_claim_invalid",
                    "$.package.application_identity",
                    "Legacy Manifests must report unmeasured Application Identity.",
                )

    policy = trust.get("policy")
    policy = policy if isinstance(policy, Mapping) else {}
    signature = trust.get("signature_verification")
    signature = signature if isinstance(signature, Mapping) else {}
    inventory = trust.get("inventory")
    inventory = inventory if isinstance(inventory, Mapping) else {}
    boundary = trust.get("boundary")
    boundary = boundary if isinstance(boundary, Mapping) else {}
    profile = policy.get("profile")
    status = trust.get("status")
    if profile not in {
        "legacy-unsigned",
        "development-unsigned",
        "authenticode-release",
    } and status != "trust-policy-invalid":
        _add_check(
            checks,
            "error",
            "package_trust_profile_invalid",
            "$.trust.policy.profile",
            "Package trust profile is not recognized.",
        )
    if not isinstance(status, str) or not status or len(status) > 128:
        _add_check(
            checks,
            "error",
            "package_trust_status_invalid",
            "$.trust.status",
            "Package trust status must be bounded non-empty text.",
        )
    if signature.get("stored_for_replay") is not False:
        _add_check(
            checks,
            "error",
            "package_trust_approval_persisted",
            "$.trust.signature_verification.stored_for_replay",
            "Package trust approval must never be stored for replay.",
        )
    if document.get("schema_version") == "1.5":
        for field, expected in {
            "network_approval_required": profile == "authenticode-release",
            "network_approved_for_this_run": (
                profile == "authenticode-release"
                and signature.get("requested") is True
            ),
        }.items():
            if signature.get(field) is not expected:
                _add_check(
                    checks,
                    "error",
                    "package_revocation_approval_invalid",
                    f"$.trust.signature_verification.{field}",
                    f"Current package trust requires {field}={str(expected).lower()}.",
                )
    for field, expected in {
        "inventory_hashes_are_publisher_authentication": False,
        "embedded_policy_is_trusted_without_external_anchor": False,
        "offline_trust_proves_not_revoked": False,
        "archive_transport_authenticated": False,
        "file_safety_claimed": False,
        "package_files_executed": False,
    }.items():
        if boundary.get(field) is not expected:
            _add_check(
                checks,
                "error",
                "package_trust_boundary_invalid",
                f"$.trust.boundary.{field}",
                f"Package trust boundary requires {field}={str(expected).lower()}.",
            )
    if (
        document.get("schema_version") == "1.5"
        and boundary.get("direct_revocation_server_contact_proven") is not False
    ):
        _add_check(
            checks,
            "error",
            "package_revocation_contact_claim_invalid",
            "$.trust.boundary.direct_revocation_server_contact_proven",
            "Windows may reuse valid revocation cache; direct server contact is not proven.",
        )
    if profile in {"legacy-unsigned", "development-unsigned"}:
        if document.get("release_ready") is not False:
            _add_check(
                checks,
                "error",
                "unsigned_package_release_claim",
                "$.release_ready",
                "Unsigned package profiles can never be release-ready.",
            )
    if document.get("release_ready") is True:
        files = signature.get("files")
        if (
            status != "release-ready"
            or profile != "authenticode-release"
            or (
                document.get("schema_version") in {"1.3", "1.4"}
                and policy.get("schema_version") != "1.1"
            )
            or (
                document.get("schema_version") == "1.5"
                and policy.get("schema_version") != "1.2"
            )
            or policy.get("external_digest_match") is not True
            or inventory.get("manifest_inventory_match") is not True
            or signature.get("requested") is not True
            or signature.get("approved_for_this_run") is not True
            or (
                document.get("schema_version") == "1.5"
                and signature.get("network_approved_for_this_run") is not True
            )
            or not isinstance(files, list)
            or not files
            or any(
                not isinstance(row, Mapping)
                or (
                    document.get("schema_version") in {"1.2", "1.3", "1.4"}
                    and row.get("trusted_offline") is not True
                )
                or (
                    document.get("schema_version") == "1.5"
                    and (
                        row.get("trusted_current") is not True
                        or row.get("revocation_checked") is not True
                        or row.get("network_requested") is not True
                        or row.get("revocation_requirement_met") is not True
                    )
                )
                or row.get("publisher_certificate_match") is not True
                or row.get("publisher_subject_match") is not True
                or row.get("manifest_sha256_match") is not True
                or row.get("timestamp_requirement_met") is not True
                or (
                    document.get("schema_version") in {"1.3", "1.4", "1.5"}
                    and (
                        row.get("timestamp_authority_certificate_match")
                        is not True
                        or row.get("timestamp_authority_subject_match")
                        is not True
                        or row.get("timestamp_authority_requirement_met")
                        is not True
                        or row.get("signature_inventory_supported") is not True
                        or row.get("secondary_signature_count") != 0
                        or row.get("signature_inventory_requirement_met")
                        is not True
                    )
                )
                for row in files
            )
        ):
            _add_check(
                checks,
                "error",
                "package_release_evidence_incomplete",
                "$.trust",
                "Release-ready state requires complete anchored signature evidence.",
            )


def _validate_alpha_contract_freeze(
    document: Mapping[str, object],
    checks: list[dict[str, str]],
) -> None:
    version = document.get("twilight_version")
    if (
        not isinstance(version, str)
        or re.fullmatch(r"0\.1\.0a\d+", version) is None
    ):
        _add_check(
            checks,
            "error",
            "alpha_freeze_version_invalid",
            "$.twilight_version",
            "Alpha freeze must name one bounded alpha version.",
        )
    if document.get("status") != "alpha-complete":
        _add_check(
            checks,
            "error",
            "alpha_freeze_status_invalid",
            "$.status",
            "Alpha freeze status must be alpha-complete.",
        )
    workflows = document.get("completed_workflows")
    if workflows != [f"a{number}" for number in range(73, 81)]:
        _add_check(
            checks,
            "error",
            "alpha_freeze_workflows_invalid",
            "$.completed_workflows",
            "Alpha closeout must preserve the ordered a73 through a80 workflow range.",
        )

    contracts = document.get("contracts")
    required_contracts = {
        "authenticode-verification",
        "package-trust-policy",
        "package-health-report",
        "update-check",
        "update-stage",
    }
    if not isinstance(contracts, Mapping) or set(contracts) != required_contracts:
        _add_check(
            checks,
            "error",
            "alpha_freeze_contracts_invalid",
            "$.contracts",
            "Alpha freeze must contain exactly the five trust handoff contracts.",
        )
    else:
        for family, contract in contracts.items():
            if not isinstance(contract, Mapping):
                _add_check(
                    checks,
                    "error",
                    "alpha_freeze_contract_invalid",
                    f"$.contracts.{family}",
                    "Frozen contract entries must be objects.",
                )
                continue
            supported = contract.get("supported_versions")
            if (
                not isinstance(contract.get("document_type"), str)
                or not isinstance(contract.get("current_version"), str)
                or not isinstance(supported, list)
                or not supported
                or len(supported) > 32
                or any(
                    not isinstance(item, str) or len(item) > 32
                    for item in supported
                )
            ):
                _add_check(
                    checks,
                    "error",
                    "alpha_freeze_contract_invalid",
                    f"$.contracts.{family}",
                    "Frozen contract identity and supported versions must be bounded.",
                )

    gates = document.get("required_gates")
    if not isinstance(gates, Mapping) or set(gates) != {
        "source_ci",
        "windows_package",
    }:
        _add_check(
            checks,
            "error",
            "alpha_freeze_gates_invalid",
            "$.required_gates",
            "Alpha freeze must name source CI and Windows package gates.",
        )
    elif any(
        not isinstance(rows, list)
        or not rows
        or len(rows) > 32
        or any(not isinstance(row, str) or not row or len(row) > 128 for row in rows)
        for rows in gates.values()
    ):
        _add_check(
            checks,
            "error",
            "alpha_freeze_gates_invalid",
            "$.required_gates",
            "Frozen gate inventories must contain bounded names.",
        )

    approval = document.get("approval_boundary")
    if (
        not isinstance(approval, Mapping)
        or not approval
        or any(value is not False for value in approval.values())
    ):
        _add_check(
            checks,
            "error",
            "alpha_freeze_approval_boundary_invalid",
            "$.approval_boundary",
            "Alpha freeze approval and automation boundaries must all remain false.",
        )
    non_claims = document.get("non_claims")
    if (
        not isinstance(non_claims, list)
        or not 1 <= len(non_claims) <= 32
        or any(
            not isinstance(item, str) or not item or len(item) > 512
            for item in non_claims
        )
    ):
        _add_check(
            checks,
            "error",
            "alpha_freeze_non_claims_invalid",
            "$.non_claims",
            "Alpha freeze non-claims must be a bounded non-empty list.",
        )


def _validate_authenticode(
    document: Mapping[str, object],
    checks: list[dict[str, str]],
) -> None:
    from twilight.authenticode import (
        AuthenticodeTrustPolicy,
        MAX_AUTHENTICODE_BYTES,
        MAX_CATALOG_CANDIDATES,
        MAX_SIGNER_CERTIFICATE_BYTES,
        MAX_SIGNER_SUBJECT_CHARS,
        MAX_SECONDARY_SIGNATURES,
        MAX_TIMESTAMP_SIGNERS,
        online_authenticode_policy,
    )

    schema_version = document.get("schema_version")
    raw_policy = document.get("policy")
    online_revocation = (
        schema_version == "1.6"
        and isinstance(raw_policy, Mapping)
        and raw_policy.get("policy_id") == online_authenticode_policy().policy_id
    )

    for field in (
        "target",
        "approval",
        "policy",
        "adapter",
        "verdict",
        "boundary",
    ):
        _require_type(document, field, Mapping, checks)
    _require_type(document, "limitations", list, checks)
    for field in ("started_at", "verified_at"):
        value = document.get(field)
        if not isinstance(value, str) or not value or len(value) > 128:
            _add_check(
                checks,
                "error",
                "authenticode_timestamp_invalid",
                f"$.{field}",
                "Authenticode timestamps must be bounded non-empty strings.",
            )

    target = document.get("target")
    if isinstance(target, Mapping):
        name = target.get("name")
        if (
            not isinstance(name, str)
            or not name
            or len(name) > 1_024
            or name in {".", ".."}
            or "/" in name
            or "\\" in name
            or "\x00" in name
        ):
            _add_check(
                checks,
                "error",
                "authenticode_target_name_invalid",
                "$.target.name",
                "Target name must be one bounded filename without a path.",
            )
        byte_count = target.get("bytes")
        if (
            isinstance(byte_count, bool)
            or not isinstance(byte_count, int)
            or not 1 <= byte_count <= MAX_AUTHENTICODE_BYTES
        ):
            _add_check(
                checks,
                "error",
                "authenticode_target_size_invalid",
                "$.target.bytes",
                "Target size must be from 1 byte through the Authenticode limit.",
            )
        for field in ("sha256", "snapshot_sha256"):
            value = target.get(field)
            if (
                not isinstance(value, str)
                or re.fullmatch(r"[0-9a-f]{64}", value) is None
            ):
                _add_check(
                    checks,
                    "error",
                    "authenticode_target_digest_invalid",
                    f"$.target.{field}",
                    "Target digests must be lowercase SHA-256 values.",
                )
        if (
            isinstance(target.get("sha256"), str)
            and target.get("sha256") != target.get("snapshot_sha256")
        ):
            _add_check(
                checks,
                "error",
                "authenticode_snapshot_digest_mismatch",
                "$.target.snapshot_sha256",
                "The verified snapshot digest must match the source digest.",
            )
        for field, expected in (
            ("source_identity_unchanged", True),
            ("executed_by_twilight", False),
        ):
            if target.get(field) is not expected:
                _add_check(
                    checks,
                    "error",
                    "authenticode_target_boundary_invalid",
                    f"$.target.{field}",
                    f"Authenticode target boundary requires {field}={str(expected).lower()}.",
                )

    approval = document.get("approval")
    if isinstance(approval, Mapping):
        for field, expected in (
            ("required", True),
            ("approved_for_this_run", True),
            ("stored_for_replay", False),
        ):
            if approval.get(field) is not expected:
                _add_check(
                    checks,
                    "error",
                    "authenticode_approval_boundary_invalid",
                    f"$.approval.{field}",
                    f"Authenticode approval boundary requires {field}={str(expected).lower()}.",
                )
        if schema_version == "1.6":
            for field, expected in (
                ("network_required", online_revocation),
                ("network_approved_for_this_run", online_revocation),
            ):
                if approval.get(field) is not expected:
                    _add_check(
                        checks,
                        "error",
                        "authenticode_network_approval_boundary_invalid",
                        f"$.approval.{field}",
                        f"Authenticode network approval requires {field}={str(expected).lower()}.",
                    )

    policy = document.get("policy")
    if isinstance(policy, Mapping):
        offline_policy = AuthenticodeTrustPolicy(
            signature_scope=(
                "embedded Authenticode signature"
                if schema_version in {"1.0", "1.1", "1.2", "1.3"}
                else AuthenticodeTrustPolicy().signature_scope
            )
        ).to_dict()
        allowed_policies = [offline_policy]
        if schema_version == "1.6":
            allowed_policies.append(online_authenticode_policy().to_dict())
        if not any(
            all(policy.get(field) == expected for field, expected in candidate.items())
            for candidate in allowed_policies
        ):
            _add_check(
                checks,
                "error",
                "authenticode_policy_invalid",
                "$.policy",
                "Authenticode policy does not match a registered trust contract.",
            )

    adapter = document.get("adapter")
    if isinstance(adapter, Mapping):
        for field in ("name", "message"):
            value = adapter.get(field)
            if not isinstance(value, str) or not value or len(value) > 2_048:
                _add_check(
                    checks,
                    "error",
                    "authenticode_adapter_field_invalid",
                    f"$.adapter.{field}",
                    "Adapter text fields must be bounded non-empty strings.",
                )
        if not isinstance(adapter.get("available"), bool):
            _add_check(
                checks,
                "error",
                "authenticode_adapter_available_invalid",
                "$.adapter.available",
                "Adapter availability must be boolean.",
            )
        status_code = adapter.get("status_code")
        if (
            not isinstance(status_code, str)
            or (
                status_code != ""
                and re.fullmatch(r"0x[0-9a-f]{8}", status_code) is None
            )
        ):
            _add_check(
                checks,
                "error",
                "authenticode_status_code_invalid",
                "$.adapter.status_code",
                "Adapter status code must be empty or an eight-digit HRESULT.",
            )
        expected_network_access = (
            "online-revocation-allowed" if online_revocation else "cache-only"
        )
        if adapter.get("network_access") != expected_network_access:
            _add_check(
                checks,
                "error",
                "authenticode_adapter_network_boundary_invalid",
                "$.adapter.network_access",
                "The Authenticode adapter network mode must match its registered policy.",
            )
        if adapter.get("target_executed") is not False:
            _add_check(
                checks,
                "error",
                "authenticode_adapter_execution_boundary_invalid",
                "$.adapter.target_executed",
                "The Authenticode adapter must not execute the target.",
            )

    verdict = document.get("verdict")
    if isinstance(verdict, Mapping):
        status = verdict.get("status")
        expected_states = {
            "trusted-current": (True, True, True),
            "trusted-offline": (True, True, True),
            "unsigned": (False, False, None),
            "invalid-signature": (False, False, None),
            "untrusted": (False, None, False),
            "revocation-unknown": (False, None, None),
            "catalog-inventory-incomplete": (False, None, None),
            "unavailable": (False, None, None),
            "error": (False, None, None),
        }
        if status == "trusted-current" and schema_version != "1.6":
            _add_check(
                checks,
                "error",
                "authenticode_verdict_status_invalid",
                "$.verdict.status",
                "trusted-current requires Authenticode schema 1.6.",
            )
        elif status not in expected_states:
            _add_check(
                checks,
                "error",
                "authenticode_verdict_status_invalid",
                "$.verdict.status",
                "Authenticode verdict status is not recognized.",
            )
        elif (
            verdict.get("trusted"),
            verdict.get("signature_valid"),
            verdict.get("chain_trusted"),
        ) != expected_states[status]:
            _add_check(
                checks,
                "error",
                "authenticode_verdict_inconsistent",
                "$.verdict",
                "Authenticode trust, signature, and chain fields contradict the status.",
            )
        if online_revocation and status == "trusted-offline":
            _add_check(
                checks,
                "error",
                "authenticode_verdict_policy_inconsistent",
                "$.verdict.status",
                "The online revocation policy cannot emit trusted-offline.",
            )
        if (
            status == "unavailable"
            and isinstance(adapter, Mapping)
            and adapter.get("available") is not False
        ) or (
            status != "unavailable"
            and isinstance(adapter, Mapping)
            and adapter.get("available") is not True
        ):
            _add_check(
                checks,
                "error",
                "authenticode_adapter_verdict_inconsistent",
                "$.adapter.available",
                "Adapter availability contradicts the Authenticode verdict.",
            )
        if verdict.get("revocation_checked") is not online_revocation:
            _add_check(
                checks,
                "error",
                "authenticode_verdict_boundary_invalid",
                "$.verdict.revocation_checked",
                "Authenticode revocation state must match the selected policy.",
            )
        publisher_extracted = verdict.get("publisher_identity_extracted")
        if publisher_extracted not in (True, False):
            _add_check(
                checks,
                "error",
                "authenticode_publisher_state_invalid",
                "$.verdict.publisher_identity_extracted",
                "Publisher identity extraction state must be boolean.",
            )
        explanation = verdict.get("explanation")
        if (
            not isinstance(explanation, str)
            or not explanation
            or len(explanation) > 2_048
        ):
            _add_check(
                checks,
                "error",
                "authenticode_explanation_invalid",
                "$.verdict.explanation",
                "Authenticode explanation must be a bounded non-empty string.",
            )

    if schema_version in {"1.4", "1.5", "1.6"}:
        signature = document.get("signature")
        _require_type(document, "signature", Mapping, checks)
        if isinstance(signature, Mapping):
            source = signature.get("source")
            lookup_performed = signature.get("catalog_lookup_performed")
            match_found = signature.get("catalog_match_found")
            algorithm = signature.get("catalog_hash_algorithm")
            member_tag = signature.get("catalog_member_tag")
            if source not in {"embedded", "catalog", "none", "unknown"}:
                _add_check(
                    checks,
                    "error",
                    "authenticode_signature_source_invalid",
                    "$.signature.source",
                    "Authenticode signature source must be embedded, catalog, none, or unknown.",
                )
            if not isinstance(lookup_performed, bool) or not isinstance(match_found, bool):
                _add_check(
                    checks,
                    "error",
                    "authenticode_catalog_state_invalid",
                    "$.signature",
                    "Catalog lookup and match states must be boolean.",
                )
            expected_lengths = {"SHA1": 40, "SHA256": 64}
            catalog_evidence_valid = (
                source == "catalog"
                and lookup_performed is True
                and match_found is True
                and algorithm in expected_lengths
                and isinstance(member_tag, str)
                and len(member_tag) == expected_lengths[algorithm]
                and re.fullmatch(r"[0-9a-f]+", member_tag) is not None
            )
            non_catalog_evidence_valid = (
                source != "catalog"
                and match_found is False
                and algorithm is None
                and member_tag is None
            )
            if not (catalog_evidence_valid or non_catalog_evidence_valid):
                _add_check(
                    checks,
                    "error",
                    "authenticode_catalog_evidence_inconsistent",
                    "$.signature",
                    "Catalog member evidence must be complete exactly for a catalog signature.",
                )
            if source == "embedded" and lookup_performed is not False:
                _add_check(
                    checks,
                    "error",
                    "authenticode_catalog_fallback_inconsistent",
                    "$.signature.catalog_lookup_performed",
                    "Embedded signatures must not claim catalog fallback.",
                )
            if (
                isinstance(verdict, Mapping)
                and source == "none"
                and verdict.get("status") != "unsigned"
            ):
                _add_check(
                    checks,
                    "error",
                    "authenticode_signature_source_verdict_inconsistent",
                    "$.signature.source",
                    "A none signature source requires an unsigned verdict.",
                )

    if schema_version in {"1.5", "1.6"}:
        catalog_inventory = document.get("catalog_inventory")
        _require_type(document, "catalog_inventory", Mapping, checks)
        if isinstance(catalog_inventory, Mapping):
            supported = catalog_inventory.get("supported")
            candidate_count = catalog_inventory.get("candidate_count")
            selected_index = catalog_inventory.get("selected_index")
            truncated = catalog_inventory.get("truncated")
            verified_count = catalog_inventory.get("verified_count")
            all_verified = catalog_inventory.get("all_candidates_verified")
            candidates = catalog_inventory.get("candidates")
            signature = document.get("signature")
            source = (
                signature.get("source")
                if isinstance(signature, Mapping)
                else None
            )
            if supported is True:
                counts_valid = (
                    isinstance(candidate_count, int)
                    and not isinstance(candidate_count, bool)
                    and 0 <= candidate_count <= MAX_CATALOG_CANDIDATES
                    and isinstance(truncated, bool)
                    and verified_count == candidate_count
                    and all_verified is (not truncated)
                    and isinstance(candidates, list)
                    and len(candidates) == candidate_count
                )
                if source == "catalog":
                    selection_valid = (
                        isinstance(selected_index, int)
                        and not isinstance(selected_index, bool)
                        and isinstance(candidate_count, int)
                        and 0 <= selected_index < candidate_count
                    )
                else:
                    selection_valid = selected_index is None and candidate_count == 0
                if not counts_valid or not selection_valid:
                    _add_check(
                        checks,
                        "error",
                        "authenticode_catalog_inventory_incomplete",
                        "$.catalog_inventory",
                        "Supported Catalog inventory must bound, verify, and canonically select every reported candidate.",
                    )
                if isinstance(candidates, list):
                    for index, row in enumerate(candidates):
                        identity = (
                            row.get("leaf_certificate_sha256"),
                            row.get("leaf_certificate_bytes"),
                            row.get("subject"),
                        ) if isinstance(row, Mapping) else (None, None, None)
                        identity_empty = all(value is None for value in identity)
                        identity_complete = (
                            isinstance(identity[0], str)
                            and re.fullmatch(r"[0-9a-f]{64}", identity[0]) is not None
                            and isinstance(identity[1], int)
                            and not isinstance(identity[1], bool)
                            and 1 <= identity[1] <= MAX_SIGNER_CERTIFICATE_BYTES
                            and isinstance(identity[2], str)
                            and bool(identity[2])
                            and len(identity[2]) <= MAX_SIGNER_SUBJECT_CHARS
                        )
                        if (
                            not isinstance(row, Mapping)
                            or row.get("index") != index
                            or re.fullmatch(
                                r"0x[0-9a-f]{8}",
                                str(row.get("status_code", "")),
                            ) is None
                            or not isinstance(row.get("trusted"), bool)
                            or (
                                schema_version == "1.6"
                                and row.get("revocation_checked")
                                is not online_revocation
                            )
                            or not (identity_empty or identity_complete)
                        ):
                            _add_check(
                                checks,
                                "error",
                                "authenticode_catalog_inventory_row_invalid",
                                f"$.catalog_inventory.candidates[{index}]",
                                "Catalog candidates must be canonical and contain complete-or-empty bounded signer identity.",
                            )
                if (
                    isinstance(verdict, Mapping)
                    and (verdict.get("status") == "catalog-inventory-incomplete")
                    is not truncated
                ):
                    _add_check(
                        checks,
                        "error",
                        "authenticode_catalog_inventory_verdict_inconsistent",
                        "$.catalog_inventory.truncated",
                        "A truncated Catalog inventory must fail closed and only a truncated inventory may use that verdict.",
                    )
            elif not (
                supported is False
                and candidate_count is None
                and selected_index is None
                and truncated is None
                and verified_count == 0
                and all_verified is False
                and candidates == []
            ):
                _add_check(
                    checks,
                    "error",
                    "authenticode_catalog_inventory_unsupported_inconsistent",
                    "$.catalog_inventory",
                    "Unsupported Catalog inventory must not claim candidates or completeness.",
                )

    if schema_version in {"1.1", "1.2", "1.3", "1.4", "1.5", "1.6"}:
        signer = document.get("signer")
        _require_type(document, "signer", Mapping, checks)
        if "signer" not in document:
            _add_check(
                checks,
                "error",
                "authenticode_signer_missing",
                "$.signer",
                f"Authenticode schema {schema_version} requires signer evidence.",
            )
        if isinstance(signer, Mapping):
            certificate_digest = signer.get("leaf_certificate_sha256")
            if certificate_digest is not None and (
                not isinstance(certificate_digest, str)
                or re.fullmatch(r"[0-9a-f]{64}", certificate_digest) is None
            ):
                _add_check(
                    checks,
                    "error",
                    "authenticode_signer_digest_invalid",
                    "$.signer.leaf_certificate_sha256",
                    "Signer certificate digest must be null or lowercase SHA-256.",
                )
            subject = signer.get("subject")
            if subject is not None and (
                not isinstance(subject, str)
                or not subject
                or len(subject) > MAX_SIGNER_SUBJECT_CHARS
                or (
                    schema_version in {"1.2", "1.3", "1.4", "1.5", "1.6"}
                    and (
                        subject != subject.strip()
                        or any(ord(character) < 0x20 for character in subject)
                    )
                )
            ):
                _add_check(
                    checks,
                    "error",
                    "authenticode_signer_subject_invalid",
                    "$.signer.subject",
                    "Signer subject must be null or bounded non-empty text.",
                )
            if signer.get("timestamp_present") not in (True, False, None):
                _add_check(
                    checks,
                    "error",
                    "authenticode_timestamp_state_invalid",
                    "$.signer.timestamp_present",
                    "Timestamp presence must be true, false, or null.",
                )
            identity_source = signer.get("identity_source")
            if identity_source is not None and (
                not isinstance(identity_source, str)
                or not identity_source
                or len(identity_source) > 2_048
            ):
                _add_check(
                    checks,
                    "error",
                    "authenticode_identity_source_invalid",
                    "$.signer.identity_source",
                    "Signer identity source must be null or bounded text.",
                )
            extracted = (
                isinstance(verdict, Mapping)
                and verdict.get("publisher_identity_extracted") is True
            )
            if schema_version == "1.1":
                identity_complete = isinstance(certificate_digest, str)
            else:
                certificate_bytes = signer.get("leaf_certificate_bytes")
                timestamp_count = signer.get("timestamp_signer_count")
                for field in (
                    "leaf_certificate_bytes",
                    "timestamp_signer_count",
                ):
                    if field not in signer:
                        _add_check(
                            checks,
                            "error",
                            "authenticode_signer_field_missing",
                            f"$.signer.{field}",
                            f"Authenticode schema {schema_version} requires {field}.",
                        )
                if certificate_bytes is not None and (
                    isinstance(certificate_bytes, bool)
                    or not isinstance(certificate_bytes, int)
                    or not 1
                    <= certificate_bytes
                    <= MAX_SIGNER_CERTIFICATE_BYTES
                ):
                    _add_check(
                        checks,
                        "error",
                        "authenticode_signer_size_invalid",
                        "$.signer.leaf_certificate_bytes",
                        "Signer certificate size must be null or within the bounded DER limit.",
                    )
                if timestamp_count is not None and (
                    isinstance(timestamp_count, bool)
                    or not isinstance(timestamp_count, int)
                    or not 0 <= timestamp_count <= MAX_TIMESTAMP_SIGNERS
                ):
                    _add_check(
                        checks,
                        "error",
                        "authenticode_timestamp_count_invalid",
                        "$.signer.timestamp_signer_count",
                        "Timestamp signer count must be null or within the provider limit.",
                    )
                identity_complete = (
                    isinstance(certificate_digest, str)
                    and isinstance(certificate_bytes, int)
                    and not isinstance(certificate_bytes, bool)
                    and isinstance(subject, str)
                    and isinstance(identity_source, str)
                )
                identity_empty = (
                    certificate_digest is None
                    and certificate_bytes is None
                    and subject is None
                    and identity_source is None
                )
                if not identity_complete and not identity_empty:
                    _add_check(
                        checks,
                        "error",
                        "authenticode_signer_identity_partial",
                        "$.signer",
                        "Signer digest, size, subject, and identity source must be complete or all null.",
                    )
                timestamp_present = signer.get("timestamp_present")
                timestamp_consistent = (
                    timestamp_present is None and timestamp_count is None
                ) or (
                    isinstance(timestamp_present, bool)
                    and isinstance(timestamp_count, int)
                    and not isinstance(timestamp_count, bool)
                    and timestamp_present == (timestamp_count > 0)
                )
                if not timestamp_consistent:
                    _add_check(
                        checks,
                        "error",
                        "authenticode_timestamp_evidence_inconsistent",
                        "$.signer",
                        "Timestamp presence must match the recognized timestamp signer count.",
                    )
                if schema_version in {"1.3", "1.4", "1.5", "1.6"}:
                    timestamp_digest = signer.get(
                        "timestamp_leaf_certificate_sha256"
                    )
                    timestamp_bytes = signer.get(
                        "timestamp_leaf_certificate_bytes"
                    )
                    timestamp_subject = signer.get("timestamp_subject")
                    for field in (
                        "timestamp_leaf_certificate_sha256",
                        "timestamp_leaf_certificate_bytes",
                        "timestamp_subject",
                    ):
                        if field not in signer:
                            _add_check(
                                checks,
                                "error",
                                "authenticode_timestamp_identity_field_missing",
                                f"$.signer.{field}",
                                f"Authenticode schema {schema_version} requires {field}.",
                            )
                    timestamp_identity_complete = (
                        isinstance(timestamp_digest, str)
                        and re.fullmatch(r"[0-9a-f]{64}", timestamp_digest)
                        is not None
                        and isinstance(timestamp_bytes, int)
                        and not isinstance(timestamp_bytes, bool)
                        and 1
                        <= timestamp_bytes
                        <= MAX_SIGNER_CERTIFICATE_BYTES
                        and isinstance(timestamp_subject, str)
                        and bool(timestamp_subject)
                        and timestamp_subject == timestamp_subject.strip()
                        and len(timestamp_subject) <= MAX_SIGNER_SUBJECT_CHARS
                        and not any(
                            ord(character) < 0x20
                            for character in timestamp_subject
                        )
                    )
                    timestamp_identity_empty = (
                        timestamp_digest is None
                        and timestamp_bytes is None
                        and timestamp_subject is None
                    )
                    if (
                        timestamp_present is True
                        and not (
                            timestamp_identity_complete
                            or timestamp_identity_empty
                        )
                    ) or (
                        timestamp_present in {False, None}
                        and not timestamp_identity_empty
                    ):
                        _add_check(
                            checks,
                            "error",
                            "authenticode_timestamp_identity_inconsistent",
                            "$.signer",
                            "Timestamp authority digest, size, and subject must be complete exactly when a timestamp is present.",
                        )
            if extracted != identity_complete:
                _add_check(
                    checks,
                    "error",
                    "authenticode_publisher_identity_inconsistent",
                    "$.signer.leaf_certificate_sha256",
                    "Publisher extraction state must match signer certificate evidence.",
                )

    if schema_version in {"1.3", "1.4", "1.5", "1.6"}:
        inventory = document.get("signature_inventory")
        _require_type(document, "signature_inventory", Mapping, checks)
        if isinstance(inventory, Mapping):
            supported = inventory.get("supported")
            secondary_count = inventory.get("secondary_count")
            total_count = inventory.get("total_count")
            verified_count = inventory.get("verified_count")
            signatures = inventory.get("signatures")
            if supported not in (True, False):
                _add_check(
                    checks,
                    "error",
                    "authenticode_signature_inventory_state_invalid",
                    "$.signature_inventory.supported",
                    "Signature inventory support state must be boolean.",
                )
            if supported is True:
                counts_valid = (
                    inventory.get("primary_count") == 1
                    and isinstance(secondary_count, int)
                    and not isinstance(secondary_count, bool)
                    and 0 <= secondary_count <= MAX_SECONDARY_SIGNATURES
                    and total_count == secondary_count + 1
                    and verified_count == total_count
                    and inventory.get("all_indices_verified") is True
                    and isinstance(signatures, list)
                    and len(signatures) == total_count
                )
                if not counts_valid:
                    _add_check(
                        checks,
                        "error",
                        "authenticode_signature_inventory_incomplete",
                        "$.signature_inventory",
                        "Supported signature inventory must verify primary and every bounded secondary index.",
                    )
                if isinstance(signatures, list):
                    for index, row in enumerate(signatures):
                        if (
                            not isinstance(row, Mapping)
                            or row.get("index") != index
                            or row.get("primary") is not (index == 0)
                            or not isinstance(row.get("trusted"), bool)
                            or (
                                schema_version == "1.6"
                                and row.get("revocation_checked")
                                is not online_revocation
                            )
                            or re.fullmatch(
                                r"0x[0-9a-f]{8}",
                                str(row.get("status_code", "")),
                            )
                            is None
                            or re.fullmatch(
                                r"[0-9a-f]{64}",
                                str(row.get("leaf_certificate_sha256", "")),
                            )
                            is None
                        ):
                            _add_check(
                                checks,
                                "error",
                                "authenticode_signature_inventory_row_invalid",
                                f"$.signature_inventory.signatures[{index}]",
                                "Signature rows must be canonical, indexed, and contain bounded signer evidence.",
                            )
            elif not (
                inventory.get("primary_count") is None
                and secondary_count is None
                and total_count is None
                and verified_count == 0
                and inventory.get("all_indices_verified") is False
                and signatures == []
            ):
                _add_check(
                    checks,
                    "error",
                    "authenticode_signature_inventory_unsupported_inconsistent",
                    "$.signature_inventory",
                    "Unsupported signature inventory must not claim counts or verified signatures.",
                )

    boundary = document.get("boundary")
    if isinstance(boundary, Mapping):
        verdict_status = (
            verdict.get("status") if isinstance(verdict, Mapping) else None
        )
        for field, expected in (
            ("point_in_time", True),
            ("offline", not online_revocation),
            ("network_requested", online_revocation),
            ("target_executed", False),
            ("temporary_snapshot_retained", False),
            (
                "revocation_good_claimed",
                online_revocation and verdict_status == "trusted-current",
            ),
            ("file_safety_claimed", False),
        ):
            if boundary.get(field) is not expected:
                _add_check(
                    checks,
                    "error",
                    "authenticode_boundary_invalid",
                    f"$.boundary.{field}",
                    f"Authenticode boundary requires {field}={str(expected).lower()}.",
                )
        if schema_version in {"1.3", "1.4", "1.5", "1.6"}:
            inventory = document.get("signature_inventory")
            expected_inventory = (
                isinstance(inventory, Mapping)
                and inventory.get("supported") is True
            )
            timestamp_identity = (
                isinstance(document.get("signer"), Mapping)
                and document["signer"].get(
                    "timestamp_leaf_certificate_sha256"
                )
                is not None
            )
            for field, expected in (
                ("nested_signatures_enumerated", expected_inventory),
                (
                    "timestamp_authority_identity_extracted",
                    timestamp_identity,
                ),
            ):
                if boundary.get(field) is not expected:
                    _add_check(
                        checks,
                        "error",
                        "authenticode_extended_boundary_invalid",
                        f"$.boundary.{field}",
                        f"Authenticode extended boundary requires {field}={str(expected).lower()}.",
                    )
        expected_catalog_checked = False
        if schema_version in {"1.4", "1.5", "1.6"} and isinstance(document.get("signature"), Mapping):
            expected_catalog_checked = (
                document["signature"].get("catalog_lookup_performed") is True
            )
        if boundary.get("catalog_signature_checked") is not expected_catalog_checked:
            _add_check(
                checks,
                "error",
                "authenticode_catalog_boundary_invalid",
                "$.boundary.catalog_signature_checked",
                "Catalog boundary must match whether local catalog fallback was performed.",
            )
        if schema_version in {"1.5", "1.6"}:
            inventory = document.get("catalog_inventory")
            expected_enumerated = (
                isinstance(inventory, Mapping)
                and inventory.get("supported") is True
            )
            if boundary.get("catalog_candidates_enumerated") is not expected_enumerated:
                _add_check(
                    checks,
                    "error",
                    "authenticode_catalog_inventory_boundary_invalid",
                    "$.boundary.catalog_candidates_enumerated",
                    "Catalog enumeration boundary must match inventory support.",
                )

    limitations = document.get("limitations")
    if isinstance(limitations, list):
        if not limitations or len(limitations) > 32 or any(
            not isinstance(value, str)
            or not value
            or len(value) > 2_048
            for value in limitations
        ):
            _add_check(
                checks,
                "error",
                "authenticode_limitations_invalid",
                "$.limitations",
                "Authenticode limitations must be 1–32 bounded text entries.",
            )


def _validate_primary(
    document: Mapping[str, object],
    checks: list[dict[str, str]],
    path: str,
) -> None:
    for field in (
        "analysis_id",
        "target_path",
        "target_name",
        "summary",
        "scanner_backend",
    ):
        if field in document and not isinstance(document.get(field), str):
            _add_check(
                checks,
                "error",
                "field_type_invalid",
                f"{path}.{field}",
                "Field must be a string.",
            )
    classification = document.get("classification")
    if classification is not None and not isinstance(classification, Mapping):
        _add_check(
            checks,
            "error",
            "classification_invalid",
            f"{path}.classification",
            "classification must be an object.",
        )
    elif isinstance(classification, Mapping):
        for field in ("family", "kind"):
            if not isinstance(classification.get(field), str):
                _add_check(
                    checks,
                    "error",
                    "classification_field_invalid",
                    f"{path}.classification.{field}",
                    "Classification field must be a string.",
                )

    evidence = document.get("evidence")
    findings = document.get("findings")
    for field in ("evidence", "findings", "recommendations", "limitations"):
        if field in document and not isinstance(document.get(field), list):
            _add_check(
                checks,
                "error",
                "field_type_invalid",
                f"{path}.{field}",
                "Field must be an array.",
            )

    evidence_ids: set[str] = set()
    if isinstance(evidence, list):
        for index, row in enumerate(evidence):
            row_path = f"{path}.evidence[{index}]"
            if not isinstance(row, Mapping):
                _add_check(
                    checks,
                    "error",
                    "evidence_row_invalid",
                    row_path,
                    "Evidence row must be an object.",
                )
                continue
            for field in ("id", "source", "label", "value"):
                if field not in row:
                    _add_check(
                        checks,
                        "error",
                        "evidence_field_missing",
                        f"{row_path}.{field}",
                        "Evidence field is required.",
                    )
            evidence_id = _text(row.get("id"))
            if not evidence_id:
                _add_check(
                    checks,
                    "error",
                    "evidence_id_invalid",
                    f"{row_path}.id",
                    "Evidence id must be a non-empty string.",
                )
            elif evidence_id in evidence_ids:
                _add_check(
                    checks,
                    "error",
                    "evidence_id_duplicate",
                    f"{row_path}.id",
                    f"Evidence id is duplicated: {evidence_id}.",
                )
            else:
                evidence_ids.add(evidence_id)
            for field in ("source", "label"):
                if field in row and not isinstance(row.get(field), str):
                    _add_check(
                        checks,
                        "error",
                        "evidence_field_invalid",
                        f"{row_path}.{field}",
                        "Evidence source and label must be strings.",
                    )

    finding_ids: set[str] = set()
    if isinstance(findings, list):
        for index, row in enumerate(findings):
            row_path = f"{path}.findings[{index}]"
            if not isinstance(row, Mapping):
                _add_check(
                    checks,
                    "error",
                    "finding_row_invalid",
                    row_path,
                    "Finding row must be an object.",
                )
                continue
            finding_id = _text(row.get("id"))
            if finding_id:
                if finding_id in finding_ids:
                    _add_check(
                        checks,
                        "error",
                        "finding_id_duplicate",
                        f"{row_path}.id",
                        f"Finding id is duplicated: {finding_id}.",
                    )
                finding_ids.add(finding_id)
            references = row.get("evidence_ids", [])
            if not isinstance(references, (list, tuple)):
                _add_check(
                    checks,
                    "error",
                    "finding_evidence_ids_invalid",
                    f"{row_path}.evidence_ids",
                    "Finding evidence_ids must be an array.",
                )
                continue
            for reference in references:
                if not isinstance(reference, str) or not reference:
                    _add_check(
                        checks,
                        "error",
                        "finding_evidence_reference_invalid",
                        f"{row_path}.evidence_ids",
                        "Evidence references must be non-empty strings.",
                    )
                elif reference not in evidence_ids:
                    _add_check(
                        checks,
                        "error",
                        "finding_evidence_reference_missing",
                        f"{row_path}.evidence_ids",
                        f"Finding references missing Evidence id: {reference}.",
                    )


def _validate_integrated(
    document: Mapping[str, object],
    checks: list[dict[str, str]],
    path: str,
) -> None:
    primary = document.get("primary")
    if not isinstance(primary, Mapping):
        _add_check(
            checks,
            "error",
            "primary_analysis_missing",
            f"{path}.primary",
            "Integrated Evidence must contain a Primary Analysis object.",
        )
    else:
        nested_contract = _CONTRACT_BY_FAMILY["primary-analysis"]
        nested_status = _version_status(
            nested_contract, _text(primary.get("schema_version"))
        )
        if nested_status not in {"current", "backward_compatible"}:
            _add_check(
                checks,
                "error",
                "primary_schema_unsupported",
                f"{path}.primary.schema_version",
                "Nested Primary Analysis schema is unsupported.",
            )
        for field in nested_contract.required_fields:
            if field not in primary:
                _add_check(
                    checks,
                    "error",
                    "required_field_missing",
                    f"{path}.primary.{field}",
                    "Required Primary Analysis field is missing.",
                )
        _validate_primary(primary, checks, f"{path}.primary")
    if "summary" in document and not isinstance(document.get("summary"), str):
        _add_check(
            checks,
            "error",
            "field_type_invalid",
            f"{path}.summary",
            "Integrated summary must be a string.",
        )
    for field in (
        "plugin_results",
        "network_evidence",
    ):
        if field in document and not isinstance(document.get(field), list):
            _add_check(
                checks,
                "error",
                "field_type_invalid",
                f"{path}.{field}",
                "Integrated collection must be an array.",
            )
    if "surface_map" in document and not isinstance(
        document.get("surface_map"), Mapping
    ):
        _add_check(
            checks,
            "error",
            "field_type_invalid",
            f"{path}.surface_map",
            "surface_map must be an object when present.",
        )


def _validate_history(
    document: Mapping[str, object],
    checks: list[dict[str, str]],
) -> None:
    status = document.get("status")
    if status not in ("completed", "failed", "cancelled"):
        _add_check(
            checks,
            "error",
            "history_status_invalid",
            "$.status",
            "History status must be completed, failed, or cancelled.",
        )
        return
    if status == "completed":
        _validate_nested_analysis(document.get("result"), checks, "$.result")
    elif not isinstance(document.get("failure"), Mapping):
        _add_check(
            checks,
            "warning",
            "legacy_failure_context_missing",
            "$.failure",
            (
                "Legacy terminal history has no structured failure context; "
                "it remains readable without being rewritten."
            ),
        )


def _validate_case(
    document: object,
    checks: list[dict[str, str]],
    path: str,
    *,
    validate_version: bool = True,
) -> None:
    if not isinstance(document, Mapping):
        _add_check(
            checks,
            "error",
            "case_document_invalid",
            path,
            "Case Evidence must be an object.",
        )
        return
    if validate_version:
        contract = _CONTRACT_BY_FAMILY["investigation-case"]
        status = _version_status(contract, _text(document.get("schema_version")))
        if status not in {"current", "backward_compatible"}:
            _add_check(
                checks,
                "error",
                "case_schema_unsupported",
                f"{path}.schema_version",
                "Nested Investigation Case schema is unsupported.",
            )
    analyses = document.get("analyses")
    if not isinstance(analyses, list):
        _add_check(
            checks,
            "error",
            "case_analyses_invalid",
            f"{path}.analyses",
            "Case analyses must be an array.",
        )
        return
    analysis_ids: set[str] = set()
    integrated = _CONTRACT_BY_FAMILY["integrated-analysis"]
    for index, snapshot in enumerate(analyses):
        row_path = f"{path}.analyses[{index}]"
        if not isinstance(snapshot, Mapping):
            _add_check(
                checks,
                "error",
                "case_snapshot_invalid",
                row_path,
                "Case analysis snapshot must be an object.",
            )
            continue
        analysis_id = _text(snapshot.get("analysis_id"))
        if not analysis_id:
            _add_check(
                checks,
                "error",
                "case_analysis_id_missing",
                f"{row_path}.analysis_id",
                "Case snapshot analysis_id must be a non-empty string.",
            )
        elif analysis_id in analysis_ids:
            _add_check(
                checks,
                "error",
                "case_analysis_id_duplicate",
                f"{row_path}.analysis_id",
                f"Case analysis_id is duplicated: {analysis_id}.",
            )
        else:
            analysis_ids.add(analysis_id)
        if "target" in snapshot and not isinstance(
            snapshot.get("target"), Mapping
        ):
            _add_check(
                checks,
                "error",
                "case_target_invalid",
                f"{row_path}.target",
                "Case snapshot target must be an object.",
            )
        result_version = snapshot.get("result_schema_version")
        if result_version is not None:
            nested_status = _version_status(integrated, _text(result_version))
            if nested_status not in {"current", "backward_compatible"}:
                _add_check(
                    checks,
                    "error",
                    "case_result_schema_unsupported",
                    f"{row_path}.result_schema_version",
                    (
                        "Snapshot result_schema_version is not explicitly "
                        "supported."
                    ),
                )
        for field in ("network_evidence", "artifacts"):
            if field in snapshot and not isinstance(snapshot.get(field), list):
                _add_check(
                    checks,
                    "error",
                    "case_collection_invalid",
                    f"{row_path}.{field}",
                    "Case snapshot collection must be an array.",
                )
        if "indicators" in snapshot and not isinstance(
            snapshot.get("indicators"), Mapping
        ):
            _add_check(
                checks,
                "error",
                "case_indicators_invalid",
                f"{row_path}.indicators",
                "Case snapshot indicators must be an object.",
            )


def _validate_nested_analysis(
    value: object,
    checks: list[dict[str, str]],
    path: str,
) -> None:
    if not isinstance(value, Mapping):
        _add_check(
            checks,
            "error",
            "analysis_document_missing",
            path,
            "Nested analysis must be an object.",
        )
        return
    contract = (
        _CONTRACT_BY_FAMILY["integrated-analysis"]
        if isinstance(value.get("primary"), Mapping)
        else _CONTRACT_BY_FAMILY["primary-analysis"]
    )
    status = _version_status(contract, _text(value.get("schema_version")))
    if status not in {"current", "backward_compatible"}:
        _add_check(
            checks,
            "error",
            "analysis_schema_unsupported",
            f"{path}.schema_version",
            "Nested analysis schema is not explicitly supported.",
        )
    for field in contract.required_fields:
        if field not in value:
            _add_check(
                checks,
                "error",
                "required_field_missing",
                f"{path}.{field}",
                "Required nested analysis field is missing.",
            )
    if contract.family == "integrated-analysis":
        _validate_integrated(value, checks, path)
    else:
        _validate_primary(value, checks, path)


def _require_type(
    document: Mapping[str, object],
    field: str,
    expected_type: type,
    checks: list[dict[str, str]],
    *,
    path: str = "$",
) -> None:
    if field in document and not isinstance(document.get(field), expected_type):
        _add_check(
            checks,
            "error",
            "field_type_invalid",
            f"{path}.{field}",
            f"{field} has an invalid JSON type.",
        )


def _version_status(contract: SchemaContract, value: str) -> str:
    parsed = _parse_version(value)
    if parsed is None:
        return "invalid"
    if value == contract.current_version:
        return "current"
    if value in contract.supported_versions:
        return "backward_compatible"
    current = _parse_version(contract.current_version)
    oldest = _parse_version(contract.supported_versions[0])
    if current is None or oldest is None:
        return "unsupported"
    if parsed > current:
        return "unsupported_newer"
    if parsed < oldest:
        return "unsupported_older"
    return "unsupported"


def _parse_version(value: object) -> tuple[int, int] | None:
    if not isinstance(value, str):
        return None
    match = _VERSION_PATTERN.fullmatch(value)
    if match is None:
        return None
    return int(match.group(1)), int(match.group(2))


def _report(
    source: Mapping[str, object],
    contract: SchemaContract | None,
    version: str,
    status: str,
    checks: list[dict[str, str]],
    *,
    generated_at: str | None,
) -> dict[str, object]:
    errors = sum(item["severity"] == "error" for item in checks)
    warnings = sum(item["severity"] == "warning" for item in checks)
    information = sum(item["severity"] == "info" for item in checks)
    compatible = (
        contract is not None
        and status in {"current", "backward_compatible"}
        and errors == 0
    )
    return {
        "schema_version": COMPATIBILITY_REPORT_SCHEMA_VERSION,
        "document_type": COMPATIBILITY_REPORT_DOCUMENT_TYPE,
        "generated_at": generated_at or _now(),
        "source": dict(source),
        "detected": {
            "family": contract.family if contract else "unrecognized",
            "title": contract.title if contract else "Unrecognized JSON",
            "document_type": contract.document_type if contract else None,
            "schema_version": version,
        },
        "compatibility": {
            "status": status,
            "compatible": compatible,
            "safe_to_open": compatible,
            "current_version": contract.current_version if contract else "",
            "supported_versions": (
                list(contract.supported_versions) if contract else []
            ),
            "automatic_migration": False,
            "source_modified": False,
        },
        "counts": {
            "errors": errors,
            "warnings": warnings,
            "information": information,
        },
        "checks": checks[:MAX_CHECKS],
        "boundaries": [
            "Compatibility does not prove authenticity, safety, provenance, malware status, or chain of custody.",
            "The checker does not execute files, plugins, external references, or network requests.",
            "Unknown future schemas are not guessed, migrated, or rewritten.",
        ],
    }


def _invalid_report(
    source: Mapping[str, object],
    code: str,
    path: str,
    message: str,
) -> dict[str, object]:
    checks: list[dict[str, str]] = []
    _add_check(checks, "error", code, path, message)
    return _report(source, None, "", "invalid", checks, generated_at=None)


def _add_check(
    checks: list[dict[str, str]],
    severity: str,
    code: str,
    path: str,
    message: str,
) -> None:
    if len(checks) >= MAX_CHECKS:
        return
    checks.append(
        {
            "severity": severity,
            "code": code,
            "path": path,
            "message": message,
        }
    )


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _optional_nonnegative_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return max(0, value)


def _digest(value: object) -> str:
    text = _text(value).casefold()
    return text if re.fullmatch(r"[0-9a-f]{64}", text) else ""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
