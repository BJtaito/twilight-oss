from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from types import SimpleNamespace
from typing import Mapping, Sequence

from twilight.ctf_regression import built_in_regression_cases, regression_suite_document
from twilight.reverse_dataflow import analyze_function_data_flow
from twilight.pcode_constants import MAX_CONSTANT_BITS
from twilight.runtime_overlay import verify_runtime_overlay_replay_record


GHIDRA_E2E_SCHEMA_VERSION = "1.3"
GHIDRA_EXPORT_SCHEMA_VERSION = "2.0"
GHIDRA_E2E_RELEASE = "Ghidra_12.0.4_build"
GHIDRA_E2E_ARCHIVE_SHA256 = (
    "c3b458661d69e26e203d739c0c82d143cc8a4a29d9e571f099c2cf4bda62a120"
)
GHIDRA_E2E_VERSION_PREFIX = "Ghidra 12.0.4"
MAX_GHIDRA_E2E_RECORD_BYTES = 2 * 1024 * 1024
MAX_GHIDRA_E2E_TARGET_BYTES = 32 * 1024 * 1024

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_EXPORT_LIMITS = {
    "instructions_per_function": 20_000,
    "references_per_function": 20_000,
    "pcode_per_function": 50_000,
    "tokens_per_function": 50_000,
    "lines_per_function": 50_000,
    "variables_per_function": 4_096,
    "jump_tables_per_function": 4_096,
    "jump_cases_per_function": 65_536,
    "function_links_per_function": 20_000,
    "code_chars_per_function": 1_000_128,
    "instructions_total": 50_000,
    "references_total": 100_000,
    "pcode_total": 120_000,
    "tokens_total": 120_000,
    "lines_total": 120_000,
    "variables_total": 50_000,
    "jump_tables_total": 10_000,
    "jump_cases_total": 100_000,
    "function_links_total": 100_000,
    "code_chars_total": 16_000_128,
}


@dataclass(frozen=True, slots=True)
class GhidraE2ECase:
    case_id: str
    regression_case_id: str
    source_name: str
    binary_name: str
    platform: str
    expected_executable_format: str
    expected_language_id: str
    compiler_key: str
    required_functions: tuple[str, ...]
    source_sha256: str

    def to_document(self) -> dict[str, object]:
        return {
            "case_id": self.case_id,
            "regression_case_id": self.regression_case_id,
            "source_name": self.source_name,
            "binary_name": self.binary_name,
            "platform": self.platform,
            "expected_executable_format": self.expected_executable_format,
            "expected_language_id": self.expected_language_id,
            "compiler_key": self.compiler_key,
            "required_functions": list(self.required_functions),
            "source_sha256": self.source_sha256,
        }


def built_in_ghidra_e2e_cases() -> tuple[GhidraE2ECase, ...]:
    sources = {case.case_id: case.source_sha256 for case in built_in_regression_cases()}
    fixtures = (
        ("xor-loop-01", "crackme_xor.c", "crackme_xor"),
        ("add-xor-01", "crackme_add_xor.c", "crackme_add_xor"),
        ("z3-bytevec-01", "crackme_z3.c", "crackme_z3"),
    )
    cases: list[GhidraE2ECase] = []
    for regression_case_id, source_name, binary_stem in fixtures:
        cases.append(
            GhidraE2ECase(
                case_id=f"{regression_case_id}-elf-x86-64",
                regression_case_id=regression_case_id,
                source_name=source_name,
                binary_name=f"elf/{binary_stem}",
                platform="linux-elf-x86-64",
                expected_executable_format="Executable and Linking Format (ELF)",
                expected_language_id="x86:LE:64:default",
                compiler_key="elf",
                required_functions=("main", "check"),
                source_sha256=sources[regression_case_id],
            )
        )
    for regression_case_id, source_name, binary_stem in fixtures:
        cases.append(
            GhidraE2ECase(
                case_id=f"{regression_case_id}-pe-x86-64",
                regression_case_id=regression_case_id,
                source_name=source_name,
                binary_name=f"pe/{binary_stem}.exe",
                platform="windows-pe-x86-64",
                expected_executable_format="Portable Executable (PE)",
                expected_language_id="x86:LE:64:default",
                compiler_key="pe",
                required_functions=("main", "check"),
                source_sha256=sources[regression_case_id],
            )
        )
    return tuple(cases)


def validate_ghidra_e2e_result(
    case_id: str,
    result: Mapping[str, object],
    *,
    target_sha256: str,
    compiler: str,
    ghidra_release: str,
    ghidra_archive_sha256: str,
    expected_version_prefix: str,
    runtime_overlay_replay: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Validate one real Headless export without executing the target binary."""

    case = _case_by_id(case_id)
    target_digest = _require_sha256(target_sha256, "target_sha256")
    archive_digest = _require_sha256(
        ghidra_archive_sha256,
        "ghidra_archive_sha256",
    )
    compiler_text = _bounded_text(compiler, 1, 512, "compiler")
    release_text = _bounded_text(ghidra_release, 1, 160, "ghidra_release")
    version_prefix = _bounded_text(
        expected_version_prefix,
        1,
        160,
        "expected_version_prefix",
    )
    _require_reviewed_baseline(release_text, archive_digest, version_prefix)

    issues: list[str] = []
    warnings: list[str] = []
    if result.get("schema_version") != GHIDRA_EXPORT_SCHEMA_VERSION:
        issues.append("Ghidra exporter schema is not 2.0")
    if result.get("backend") != "ghidra-headless":
        issues.append("analysis backend is not ghidra-headless")
    if result.get("exit_code") != 0:
        issues.append("Ghidra Headless did not exit successfully")
    status = result.get("status")
    if status not in {"success", "partial"}:
        issues.append("Ghidra analysis status is neither success nor partial")
    if status == "partial":
        warnings.append("unrelated functions may have failed to decompile")
    if bool(result.get("truncated")):
        issues.append("function export was truncated")

    backend_version = result.get("backend_version")
    if not isinstance(backend_version, str) or not backend_version.startswith(
        version_prefix
    ):
        issues.append(
            "Ghidra version does not match the reviewed compatibility baseline"
        )

    executable_format = str(result.get("executable_format") or "")
    language_id = str(result.get("language_id") or "")
    compiler_spec_id = str(result.get("compiler_spec_id") or "")
    image_base = _integer(result.get("image_base"))
    minimum_address = _integer(result.get("minimum_address"))
    maximum_address = _integer(result.get("maximum_address"))
    if executable_format != case.expected_executable_format:
        issues.append("Ghidra executable format does not match the case platform")
    if language_id != case.expected_language_id:
        issues.append("Ghidra language ID does not match x86-64 little-endian")
    if not compiler_spec_id:
        issues.append("Ghidra compiler spec ID is missing")
    if image_base <= 0:
        issues.append("Ghidra image base is missing or invalid")
    if minimum_address <= 0 or maximum_address < minimum_address:
        issues.append("Ghidra program address range is invalid")

    raw_functions = result.get("functions")
    functions = (
        [item for item in raw_functions if isinstance(item, Mapping)]
        if isinstance(raw_functions, (list, tuple))
        else []
    )
    if not isinstance(raw_functions, (list, tuple)):
        issues.append("functions must be an array")
    if result.get("function_count") != len(functions):
        issues.append("function_count does not match the exported function array")

    by_name: dict[str, Mapping[str, object]] = {}
    for function in functions:
        name = function.get("name")
        if isinstance(name, str) and name not in by_name:
            by_name[name] = function
    required: dict[str, Mapping[str, object]] = {}
    for name in case.required_functions:
        function = by_name.get(name)
        if function is None:
            issues.append(f"required function is missing: {name}")
        else:
            required[name] = function
            _validate_required_function(name, function, issues)
            address = _function_address(function)
            if not minimum_address <= address <= maximum_address:
                issues.append(f"required function is outside the program range: {name}")

    call_edge = False
    if "main" in required and "check" in required:
        call_edge = _has_call_edge(required["main"], required["check"])
        if not call_edge:
            issues.append("main-to-check call edge is missing from rich evidence")

    data_flow = _validate_data_flow(required, issues)

    metrics = _collect_metrics(functions, issues)
    _validate_export_limits(metrics, functions, issues)
    failed_count = sum(function.get("status") != "success" for function in functions)
    rich_truncated_count = sum(
        bool(function.get("rich_truncated")) for function in functions
    )
    if result.get("decompiled_count") != metrics["decompiled_function_count"]:
        issues.append("decompiled_count does not match the function evidence")
    if result.get("failed_count") != failed_count:
        issues.append("failed_count does not match the function evidence")
    if result.get("rich_truncated_count") != rich_truncated_count:
        issues.append("rich_truncated_count does not match the function evidence")
    if metrics["instruction_count"] <= 0:
        issues.append("no instruction evidence was exported")
    if metrics["reference_count"] <= 0:
        issues.append("no reference evidence was exported")
    if metrics["pcode_count"] <= 0:
        issues.append("no P-code evidence was exported")
    if metrics["mapped_token_count"] <= 0:
        issues.append("no decompiler token retained an address mapping")
    if metrics["parameter_count"] <= 0:
        issues.append("no function parameter evidence was exported")

    replay_record = dict(runtime_overlay_replay) if runtime_overlay_replay else None
    if case.platform == "windows-pe-x86-64":
        if replay_record is None:
            issues.append("PE case is missing the Runtime Overlay replay record")
        else:
            replay_verification = verify_runtime_overlay_replay_record(replay_record)
            if not replay_verification["healthy"]:
                issues.append("PE Runtime Overlay replay record is invalid")
            if replay_record.get("target_sha256") != target_digest:
                issues.append("PE Runtime Overlay replay target digest does not match")
    elif replay_record is not None:
        issues.append("Runtime Overlay replay is only permitted for PE cases")

    evidence = {
        "schema_version": result.get("schema_version"),
        "backend": result.get("backend"),
        "status": status,
        "backend_version": backend_version,
        "executable_format": executable_format,
        "language_id": language_id,
        "compiler_spec_id": compiler_spec_id,
        "image_base": image_base,
        "minimum_address": minimum_address,
        "maximum_address": maximum_address,
        "function_count": result.get("function_count"),
        "decompiled_count": result.get("decompiled_count"),
        "failed_count": result.get("failed_count"),
        "rich_truncated_count": result.get("rich_truncated_count"),
        "truncated": result.get("truncated"),
        "functions": functions,
    }
    matched_functions = {
        name: _function_address(function)
        for name, function in sorted(required.items())
    }
    record: dict[str, object] = {
        "document_type": "twilight-ghidra-e2e-case-record",
        "schema_version": GHIDRA_E2E_SCHEMA_VERSION,
        "status": "passed" if not issues else "failed",
        "case": case.to_document(),
        "target_sha256": target_digest,
        "compiler": compiler_text,
        "ghidra_release": release_text,
        "ghidra_archive_sha256": archive_digest,
        "expected_version_prefix": version_prefix,
        "observed_version": backend_version,
        "program": {
            "name": str(result.get("program_name") or ""),
            "executable_format": executable_format,
            "language_id": language_id,
            "compiler_spec_id": compiler_spec_id,
            "image_base": image_base,
            "minimum_address": minimum_address,
            "maximum_address": maximum_address,
        },
        "evidence_digest": _document_digest(evidence),
        "matched_functions": matched_functions,
        "main_to_check_call_edge": call_edge,
        "metrics": metrics,
        "runtime_overlay_replay": replay_record,
        "data_flow": data_flow,
        "issues": issues[:128],
        "warnings": warnings[:64],
        "boundary": {
            "transparent_safe_source": True,
            "target_binary_executed": False,
            "target_binary_static_parsed": True,
            "ghidra_project_disposable": True,
            "archive_digest_bound": True,
            "record_contains_target_bytes": False,
            "record_contains_decompiler_code": False,
            "runtime_overlay_live_collected": False,
            "runtime_overlay_replayed": case.platform == "windows-pe-x86-64",
        },
    }
    record["record_digest"] = _document_digest(record)
    return record


def build_ghidra_e2e_suite_record(
    case_records: Sequence[Mapping[str, object]],
    *,
    ghidra_release: str,
    ghidra_archive_sha256: str,
) -> dict[str, object]:
    release = _bounded_text(ghidra_release, 1, 160, "ghidra_release")
    archive_digest = _require_sha256(
        ghidra_archive_sha256,
        "ghidra_archive_sha256",
    )
    _require_reviewed_baseline(
        release,
        archive_digest,
        GHIDRA_E2E_VERSION_PREFIX,
    )
    copied = [dict(record) for record in case_records]
    expected_ids = [case.case_id for case in built_in_ghidra_e2e_cases()]
    observed_ids = [
        str(record.get("case", {}).get("case_id"))
        if isinstance(record.get("case"), Mapping)
        else ""
        for record in copied
    ]
    issues: list[str] = []
    if observed_ids != expected_ids:
        issues.append("case records do not match the built-in suite order")
    for record in copied:
        verification = verify_ghidra_e2e_case_record(record)
        if not verification["healthy"]:
            case = record.get("case")
            case_id = case.get("case_id") if isinstance(case, Mapping) else "unknown"
            issues.append(f"case record is invalid: {case_id}")
        if record.get("ghidra_release") != release:
            issues.append("case record Ghidra release does not match the suite")
        if record.get("ghidra_archive_sha256") != archive_digest:
            issues.append("case record archive digest does not match the suite")

    regression = regression_suite_document()
    record: dict[str, object] = {
        "document_type": "twilight-ghidra-e2e-suite-record",
        "schema_version": GHIDRA_E2E_SCHEMA_VERSION,
        "status": "passed" if not issues else "failed",
        "suite_id": "twilight-ghidra-elf-pe-safe-crackme-e2e",
        "solver_regression_suite_digest": regression["suite_digest"],
        "ghidra_release": release,
        "ghidra_archive_sha256": archive_digest,
        "case_count": len(copied),
        "passed_case_count": sum(record.get("status") == "passed" for record in copied),
        "case_records": copied,
        "issues": issues[:128],
        "boundary": {
            "built_in_safe_cases_only": True,
            "target_binaries_executed": False,
            "target_binaries_static_parsed": True,
            "archive_digest_bound": True,
            "elf_case_count": 3,
            "windows_pe_case_count": 3,
            "runtime_overlay_replay_only": True,
            "runtime_overlay_live_collected": False,
        },
    }
    record["record_digest"] = _document_digest(record)
    return record


def verify_ghidra_e2e_case_record(
    document: Mapping[str, object],
) -> dict[str, object]:
    issues = _verify_record_digest_and_type(
        document,
        "twilight-ghidra-e2e-case-record",
    )
    case_document = document.get("case")
    case_id = case_document.get("case_id") if isinstance(case_document, Mapping) else None
    try:
        case = _case_by_id(str(case_id))
    except ValueError:
        case = None
        issues.append("case_id is not part of the built-in E2E suite")
    if case is not None:
        if case_document != case.to_document():
            issues.append("case definition does not match the built-in E2E suite")
    for field in ("target_sha256", "ghidra_archive_sha256", "evidence_digest"):
        value = document.get(field)
        if not isinstance(value, str) or not _SHA256_PATTERN.fullmatch(value):
            issues.append(f"{field} is not a lowercase SHA-256 digest")
    if document.get("ghidra_release") != GHIDRA_E2E_RELEASE:
        issues.append("record Ghidra release is not the reviewed baseline")
    if document.get("ghidra_archive_sha256") != GHIDRA_E2E_ARCHIVE_SHA256:
        issues.append("record Ghidra archive digest is not the reviewed baseline")
    expected_prefix = document.get("expected_version_prefix")
    observed_version = document.get("observed_version")
    if expected_prefix != GHIDRA_E2E_VERSION_PREFIX:
        issues.append("record version prefix is not the reviewed baseline")
    if not isinstance(observed_version, str) or not observed_version.startswith(
        GHIDRA_E2E_VERSION_PREFIX
    ):
        issues.append("record observed Ghidra version does not match the baseline")
    metrics = document.get("metrics")
    if not isinstance(metrics, Mapping):
        issues.append("metrics must be an object")
    elif any(not isinstance(value, int) or value < 0 for value in metrics.values()):
        issues.append("metrics must contain non-negative integer counts")
    if document.get("main_to_check_call_edge") is not True:
        issues.append("record does not preserve the required call edge")
    program = document.get("program")
    if not isinstance(program, Mapping):
        issues.append("program metadata must be an object")
    elif case is not None:
        if program.get("executable_format") != case.expected_executable_format:
            issues.append("record executable format does not match the case")
        if program.get("language_id") != case.expected_language_id:
            issues.append("record language ID does not match the case")
        for field in ("image_base", "minimum_address", "maximum_address"):
            value = program.get(field)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                issues.append(f"program {field} is invalid")
        if not isinstance(program.get("compiler_spec_id"), str) or not program.get(
            "compiler_spec_id"
        ):
            issues.append("program compiler_spec_id is missing")
    replay_record = document.get("runtime_overlay_replay")
    if case is not None and case.platform == "windows-pe-x86-64":
        if not isinstance(replay_record, Mapping):
            issues.append("PE case record is missing Runtime Overlay replay evidence")
        else:
            replay_verification = verify_runtime_overlay_replay_record(replay_record)
            if not replay_verification["healthy"]:
                issues.append("PE case Runtime Overlay replay evidence is invalid")
            if replay_record.get("target_sha256") != document.get("target_sha256"):
                issues.append("PE case Runtime Overlay target digest does not match")
    elif replay_record is not None:
        issues.append("non-PE case unexpectedly contains Runtime Overlay replay evidence")
    flow = document.get("data_flow")
    if document.get("schema_version") == "1.1" and flow is None:
        pass  # b23 records did not claim SSA evidence.
    elif not isinstance(flow, Mapping):
        issues.append("record is missing SSA data-flow evidence")
    else:
        counts = (
            "required_function_count", "ssa_value_count", "linked_use_count",
            "branch_constraint_count", "typed_branch_constraint_count",
        )
        for name in counts:
            value = flow.get(name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                issues.append(f"SSA data-flow {name} is invalid")
        if flow.get("identity_status") != "ssa" or flow.get("ambiguous_variable_count") != 0:
            issues.append("SSA data-flow identities are ambiguous or missing")
        if document.get("schema_version") == "1.3":
            _verify_constant_summary(flow.get("constant_folding"), issues, flow.get("branch_constraint_count"))
    if document.get("issues") != []:
        issues.append("case record contains validation issues")
    if document.get("status") != "passed":
        issues.append("case record is not passing")
    boundary = document.get("boundary")
    if not isinstance(boundary, Mapping) or boundary.get("target_binary_executed") is not False:
        issues.append("case record does not preserve the non-execution boundary")
    elif boundary.get("runtime_overlay_live_collected") is not False:
        issues.append("case record incorrectly claims live Runtime Overlay collection")
    return _verification("case", document, issues)


def verify_ghidra_e2e_suite_record(
    document: Mapping[str, object],
) -> dict[str, object]:
    issues = _verify_record_digest_and_type(
        document,
        "twilight-ghidra-e2e-suite-record",
    )
    raw_records = document.get("case_records")
    records = (
        [item for item in raw_records if isinstance(item, Mapping)]
        if isinstance(raw_records, list)
        else []
    )
    if not isinstance(raw_records, list) or len(records) != len(raw_records or []):
        issues.append("case_records must contain only objects")
    expected = built_in_ghidra_e2e_cases()
    if len(records) != len(expected):
        issues.append("suite record does not contain every built-in case")
    for index, case in enumerate(expected):
        if index >= len(records):
            break
        verification = verify_ghidra_e2e_case_record(records[index])
        case_document = records[index].get("case")
        observed_id = (
            case_document.get("case_id") if isinstance(case_document, Mapping) else None
        )
        if observed_id != case.case_id:
            issues.append(f"suite case order mismatch at index {index}")
        if not verification["healthy"]:
            issues.append(f"suite contains an invalid case record: {case.case_id}")
    if document.get("case_count") != len(expected):
        issues.append("case_count is incorrect")
    if document.get("passed_case_count") != len(expected):
        issues.append("passed_case_count is incorrect")
    if document.get("solver_regression_suite_digest") != regression_suite_document()[
        "suite_digest"
    ]:
        issues.append("solver regression suite digest is stale")
    if document.get("issues") != [] or document.get("status") != "passed":
        issues.append("suite record is not passing")
    boundary = document.get("boundary")
    if not isinstance(boundary, Mapping) or boundary.get("target_binaries_executed") is not False:
        issues.append("suite record does not preserve the non-execution boundary")
    elif (
        boundary.get("windows_pe_case_count") != 3
        or boundary.get("runtime_overlay_replay_only") is not True
        or boundary.get("runtime_overlay_live_collected") is not False
    ):
        issues.append("suite record does not preserve the PE replay boundary")
    return _verification("suite", document, issues)


def load_ghidra_e2e_record(path: str | Path) -> dict[str, object]:
    source = Path(path)
    if source.is_symlink() or not source.is_file():
        raise ValueError("Ghidra E2E record must be a regular file")
    if source.stat().st_size > MAX_GHIDRA_E2E_RECORD_BYTES:
        raise ValueError("Ghidra E2E record exceeds the 2 MiB input limit")
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Ghidra E2E record cannot be read: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError("Ghidra E2E record root must be an object")
    return document


def write_ghidra_e2e_record(
    path: str | Path,
    document: Mapping[str, object],
    *,
    overwrite: bool = False,
) -> None:
    destination = Path(path)
    if destination.is_symlink():
        raise ValueError("Ghidra E2E record destination cannot be a symlink")
    if destination.exists() and not overwrite:
        raise ValueError("Ghidra E2E record already exists; use overwrite explicitly")
    if not destination.parent.is_dir():
        raise ValueError("Ghidra E2E record parent directory does not exist")
    encoded = (
        json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    if len(encoded) > MAX_GHIDRA_E2E_RECORD_BYTES:
        raise ValueError("Ghidra E2E record exceeds the 2 MiB output limit")
    destination.write_bytes(encoded)


def sha256_regular_file(path: str | Path) -> str:
    source = Path(path)
    if source.is_symlink() or not source.is_file():
        raise ValueError("Ghidra E2E target must be a regular file")
    if source.stat().st_size > MAX_GHIDRA_E2E_TARGET_BYTES:
        raise ValueError("Ghidra E2E target exceeds the 32 MiB fixture limit")
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def sha256_utf8_source_file(path: str | Path) -> str:
    """Hash a reviewed source as UTF-8 text with platform newlines normalized."""

    source = Path(path)
    if source.is_symlink() or not source.is_file():
        raise ValueError("Ghidra E2E source must be a regular file")
    if source.stat().st_size > MAX_GHIDRA_E2E_TARGET_BYTES:
        raise ValueError("Ghidra E2E source exceeds the 32 MiB fixture limit")
    try:
        with source.open("r", encoding="utf-8", newline=None) as stream:
            text = stream.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Ghidra E2E source cannot be read as UTF-8: {exc}") from exc
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _validate_data_flow(required, issues: list[str]) -> dict[str, object]:
    constants = {
        "value_count": 0, "constant_count": 0, "unknown_count": 0,
        "condition_count": 0, "constant_condition_count": 0,
        "unknown_condition_count": 0, "truncated_count": 0,
        "literal_only": True, "memory_read": False,
    }
    summary: dict[str, object] = {
        "identity_status": "ssa",
        "required_function_count": len(required),
        "ssa_value_count": 0,
        "linked_use_count": 0,
        "ambiguous_variable_count": 0,
        "branch_constraint_count": 0,
        "typed_branch_constraint_count": 0,
        "reused_storage_count": 0,
        "constant_folding": constants,
    }
    for name, function in required.items():
        pcode = _mapping_sequence(function.get("pcode"))
        operations = {str(row.get("id") or ""): row for row in pcode}
        values: dict[str, Mapping[str, object]] = {}
        storage_values: dict[str, set[str]] = {}
        for row in pcode:
            operands = [*_mapping_sequence(row.get("inputs"))]
            if isinstance(row.get("output"), Mapping):
                operands.append(row["output"])
            for value in operands:
                if value.get("constant"):
                    continue
                identifier = value.get("id")
                storage = value.get("storage_id")
                if not isinstance(identifier, str) or not identifier.startswith("ssa:"):
                    issues.append(f"required function has non-SSA P-code values: {name}")
                    summary["identity_status"] = "legacy"
                    continue
                if not isinstance(storage, str) or not storage or _integer(value.get("size")) <= 0:
                    issues.append(f"required function has incomplete SSA storage/width: {name}")
                values[identifier] = value
                storage_values.setdefault(str(storage), set()).add(identifier)
                definition = value.get("defining_op")
                if definition is not None:
                    defining_row = operations.get(str(definition), {})
                    output = defining_row.get("output")
                    if not isinstance(output, Mapping) or output.get("id") != identifier:
                        issues.append(f"required function has an unbound SSA definition: {name}")
        flow = analyze_function_data_flow(SimpleNamespace(
            pcode=pcode, instructions=(), rich_truncated=False,
        ), max_nodes=512)
        summary["ssa_value_count"] += len(values)
        summary["linked_use_count"] += len(flow.edges)
        summary["ambiguous_variable_count"] += flow.ambiguous_variable_count
        summary["branch_constraint_count"] += len(flow.branch_constraints)
        summary["typed_branch_constraint_count"] += sum(
            row.get("condition_bits") is not None for row in flow.branch_constraints
        )
        summary["reused_storage_count"] += sum(len(ids) > 1 for ids in storage_values.values())
        for node in flow.nodes:
            if node.get("output"):
                _count_constant_proof(node.get("constant"), constants, issues, condition=False)
        for branch in flow.branch_constraints:
            _count_constant_proof(branch.get("constant_condition"), constants, issues, condition=True)
        if flow.ambiguous_variable_count:
            issues.append(f"required function has ambiguous SSA definitions: {name}")
    if not summary["linked_use_count"] or not summary["typed_branch_constraint_count"]:
        issues.append("required functions lack typed SSA branch/def-use evidence")
    return summary


def _count_constant_proof(proof, counts, issues, *, condition: bool) -> None:
    prefix = "condition" if condition else "value"
    counts[f"{prefix}_count"] += 1
    if not isinstance(proof, Mapping) or proof.get("status") not in {"constant", "unknown"}:
        issues.append("constant evaluation status is missing or invalid")
        return
    known = proof["status"] == "constant"
    key = ("constant_condition_count" if known else "unknown_condition_count") if condition else ("constant_count" if known else "unknown_count")
    counts[key] += 1
    counts["truncated_count"] += int(proof.get("truncated") is True)
    if known:
        bits = proof.get("bits")
        try:
            raw = proof.get("hex")
            if (isinstance(bits, bool) or not isinstance(bits, int)
                    or not 0 < bits <= MAX_CONSTANT_BITS or bits % 8
                    or not isinstance(raw, str) or not raw.startswith("0x")
                    or len(raw) > 2 + MAX_CONSTANT_BITS // 4):
                raise ValueError
            value = int(raw, 16)
            signed = value - (1 << bits) if value & (1 << (bits - 1)) else value
            if (not 0 <= value < 1 << bits or proof.get("unsigned_decimal") != str(value)
                    or proof.get("signed_decimal") != str(signed) or proof.get("truncated") is not False):
                raise ValueError
        except (TypeError, ValueError):
            issues.append("constant evaluation has invalid width or exact integer encodings")
    elif any(proof.get(field) is not None for field in ("hex", "unsigned_decimal", "signed_decimal")):
        issues.append("unknown constant evaluation contains a fabricated value")


def _verify_constant_summary(value, issues, condition_count) -> None:
    names = ("value_count", "constant_count", "unknown_count", "condition_count",
             "constant_condition_count", "unknown_condition_count", "truncated_count")
    if not isinstance(value, Mapping):
        issues.append("record is missing bounded constant-evaluation evidence")
        return
    if any(isinstance(value.get(name), bool) or not isinstance(value.get(name), int)
           or value[name] < 0 for name in names):
        issues.append("constant-evaluation summary counts are invalid")
        return
    if (value["value_count"] <= 0
            or value["constant_count"] + value["unknown_count"] != value["value_count"]
            or value["constant_condition_count"] + value["unknown_condition_count"] != value["condition_count"]
            or value["condition_count"] != condition_count
            or value["truncated_count"] > value["value_count"] + value["condition_count"]
            or value.get("literal_only") is not True or value.get("memory_read") is not False):
        issues.append("constant-evaluation summary or literal-only boundary is inconsistent")


def _validate_required_function(
    name: str,
    function: Mapping[str, object],
    issues: list[str],
) -> None:
    address = _function_address(function)
    end = function.get("end")
    if address <= 0 or not isinstance(end, int) or end <= address:
        issues.append(f"required function has an invalid address range: {name}")
    if function.get("status") != "success" or not str(function.get("code", "")).strip():
        issues.append(f"required function did not decompile successfully: {name}")
    for field in ("instructions", "pcode", "decompiler_lines"):
        value = function.get(field)
        if not isinstance(value, list) or not value:
            issues.append(f"required function has no {field} evidence: {name}")
    if not isinstance(function.get("stack_frame"), Mapping):
        issues.append(f"required function has no stack frame evidence: {name}")
    if bool(function.get("rich_truncated")):
        issues.append(f"required function rich evidence was truncated: {name}")


def _has_call_edge(
    caller: Mapping[str, object],
    callee: Mapping[str, object],
) -> bool:
    target_address = _function_address(callee)
    for item in _mapping_sequence(caller.get("callees")):
        if item.get("name") == callee.get("name"):
            return True
        if _integer(item.get("address")) == target_address:
            return True
    for item in _mapping_sequence(callee.get("callers")):
        if item.get("name") == caller.get("name"):
            return True
        if _integer(item.get("address")) == _function_address(caller):
            return True
    for item in _mapping_sequence(caller.get("references")):
        if item.get("call") is True and _integer(item.get("target")) == target_address:
            return True
    for item in _mapping_sequence(caller.get("instructions")):
        if item.get("flow") != "call":
            continue
        if _integer(item.get("target_address")) == target_address:
            return True
        flows = item.get("flows")
        if isinstance(flows, list) and target_address in flows:
            return True
    return False


def _collect_metrics(
    functions: Sequence[Mapping[str, object]],
    issues: list[str],
) -> dict[str, int]:
    metrics = {
        "function_count": len(functions),
        "decompiled_function_count": 0,
        "instruction_count": 0,
        "instruction_byte_count": 0,
        "reference_count": 0,
        "pcode_count": 0,
        "decompiler_line_count": 0,
        "token_count": 0,
        "mapped_token_count": 0,
        "parameter_count": 0,
        "local_count": 0,
        "jump_table_count": 0,
        "jump_case_count": 0,
        "caller_count": 0,
        "callee_count": 0,
        "code_character_count": 0,
    }
    for function in functions:
        if function.get("status") == "success" and str(function.get("code", "")):
            metrics["decompiled_function_count"] += 1
        metrics["code_character_count"] += len(str(function.get("code", "")))
        instructions = _mapping_sequence(function.get("instructions"))
        metrics["instruction_count"] += len(instructions)
        for instruction in instructions:
            size = _integer(instruction.get("size"))
            encoded = instruction.get("bytes_hex")
            if size <= 0 or not isinstance(encoded, str) or len(encoded) != size * 2:
                issues.append("instruction bytes do not match the declared size")
                break
            metrics["instruction_byte_count"] += size
        metrics["reference_count"] += len(_mapping_sequence(function.get("references")))
        metrics["pcode_count"] += len(_mapping_sequence(function.get("pcode")))
        lines = _mapping_sequence(function.get("decompiler_lines"))
        metrics["decompiler_line_count"] += len(lines)
        for line in lines:
            tokens = _mapping_sequence(line.get("tokens"))
            metrics["token_count"] += len(tokens)
            metrics["mapped_token_count"] += sum(
                _integer(token.get("min_address")) > 0
                or _integer(token.get("max_address")) > 0
                for token in tokens
            )
        metrics["parameter_count"] += len(_mapping_sequence(function.get("parameters")))
        metrics["local_count"] += len(_mapping_sequence(function.get("locals")))
        tables = _mapping_sequence(function.get("jump_tables"))
        metrics["jump_table_count"] += len(tables)
        for table in tables:
            cases = table.get("cases")
            if isinstance(cases, list):
                metrics["jump_case_count"] += len(cases)
        metrics["caller_count"] += len(_mapping_sequence(function.get("callers")))
        metrics["callee_count"] += len(_mapping_sequence(function.get("callees")))
    return metrics


def _validate_export_limits(
    metrics: Mapping[str, int],
    functions: Sequence[Mapping[str, object]],
    issues: list[str],
) -> None:
    total_checks = {
        "instruction_count": "instructions_total",
        "reference_count": "references_total",
        "pcode_count": "pcode_total",
        "token_count": "tokens_total",
        "decompiler_line_count": "lines_total",
        "jump_table_count": "jump_tables_total",
        "jump_case_count": "jump_cases_total",
        "code_character_count": "code_chars_total",
    }
    variable_total = metrics["parameter_count"] + metrics["local_count"]
    link_total = metrics["caller_count"] + metrics["callee_count"]
    if variable_total > _EXPORT_LIMITS["variables_total"]:
        issues.append("total variable evidence exceeds the exporter budget")
    if link_total > _EXPORT_LIMITS["function_links_total"]:
        issues.append("total function-link evidence exceeds the exporter budget")
    for metric, limit_name in total_checks.items():
        if metrics[metric] > _EXPORT_LIMITS[limit_name]:
            issues.append(f"{metric} exceeds the exporter budget")

    for function in functions:
        checks = (
            (len(_mapping_sequence(function.get("instructions"))), "instructions_per_function"),
            (len(_mapping_sequence(function.get("references"))), "references_per_function"),
            (len(_mapping_sequence(function.get("pcode"))), "pcode_per_function"),
            (len(_mapping_sequence(function.get("decompiler_lines"))), "lines_per_function"),
            (len(_mapping_sequence(function.get("jump_tables"))), "jump_tables_per_function"),
            (len(_mapping_sequence(function.get("callers"))), "function_links_per_function"),
            (len(_mapping_sequence(function.get("callees"))), "function_links_per_function"),
            (len(str(function.get("code", ""))), "code_chars_per_function"),
        )
        variables = len(_mapping_sequence(function.get("parameters"))) + len(
            _mapping_sequence(function.get("locals"))
        )
        if variables > _EXPORT_LIMITS["variables_per_function"]:
            issues.append("per-function variable evidence exceeds the exporter budget")
        token_count = sum(
            len(_mapping_sequence(line.get("tokens")))
            for line in _mapping_sequence(function.get("decompiler_lines"))
        )
        if token_count > _EXPORT_LIMITS["tokens_per_function"]:
            issues.append("per-function token evidence exceeds the exporter budget")
        jump_cases = sum(
            len(table.get("cases")) if isinstance(table.get("cases"), list) else 0
            for table in _mapping_sequence(function.get("jump_tables"))
        )
        if jump_cases > _EXPORT_LIMITS["jump_cases_per_function"]:
            issues.append("per-function jump cases exceed the exporter budget")
        for value, limit_name in checks:
            if value > _EXPORT_LIMITS[limit_name]:
                issues.append(f"per-function evidence exceeds {limit_name}")


def _verify_record_digest_and_type(
    document: Mapping[str, object],
    expected_type: str,
) -> list[str]:
    issues: list[str] = []
    if document.get("document_type") != expected_type:
        issues.append("record document_type is not recognized")
    if document.get("schema_version") not in {"1.1", "1.2", GHIDRA_E2E_SCHEMA_VERSION}:
        issues.append("record schema_version is not supported")
    supplied = document.get("record_digest")
    payload = dict(document)
    payload.pop("record_digest", None)
    if supplied != _document_digest(payload):
        issues.append("record digest does not match its content")
    return issues


def _verification(
    kind: str,
    document: Mapping[str, object],
    issues: Sequence[str],
) -> dict[str, object]:
    unique_issues = list(dict.fromkeys(issues))[:128]
    return {
        "document_type": f"twilight-ghidra-e2e-{kind}-verification",
        "schema_version": GHIDRA_E2E_SCHEMA_VERSION,
        "status": "verified" if not unique_issues else "invalid",
        "healthy": not unique_issues,
        "record_digest": document.get("record_digest"),
        "issues": unique_issues,
        "rerun_started": False,
        "boundary": {
            "record_only": True,
            "ghidra_executed": False,
            "target_binary_executed": False,
            "ssa_evidence_verified": not unique_issues and isinstance(document.get("data_flow"), Mapping),
            "constant_evidence_verified": (
                not unique_issues and document.get("schema_version") == "1.3"
                and isinstance(document.get("data_flow"), Mapping)
                and isinstance(document["data_flow"].get("constant_folding"), Mapping)
            ),
        },
    }


def _case_by_id(case_id: str) -> GhidraE2ECase:
    for case in built_in_ghidra_e2e_cases():
        if case.case_id == case_id:
            return case
    raise ValueError(f"unknown Ghidra E2E case: {case_id}")


def _function_address(function: Mapping[str, object]) -> int:
    return _integer(function.get("address"))


def _integer(value: object) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return 0
    return 0


def _mapping_sequence(value: object) -> list[Mapping[str, object]]:
    if not isinstance(value, (list, tuple)):
        return []
    return [item for item in value if isinstance(item, Mapping)]


def _require_sha256(value: object, field: str) -> str:
    if not isinstance(value, str) or not _SHA256_PATTERN.fullmatch(value):
        raise ValueError(f"{field} must be a lowercase SHA-256 digest")
    return value


def _require_reviewed_baseline(
    release: str,
    archive_digest: str,
    version_prefix: str,
) -> None:
    if release != GHIDRA_E2E_RELEASE:
        raise ValueError("ghidra_release does not match the reviewed E2E baseline")
    if archive_digest != GHIDRA_E2E_ARCHIVE_SHA256:
        raise ValueError(
            "ghidra_archive_sha256 does not match the reviewed E2E baseline"
        )
    if version_prefix != GHIDRA_E2E_VERSION_PREFIX:
        raise ValueError(
            "expected_version_prefix does not match the reviewed E2E baseline"
        )


def _bounded_text(value: object, minimum: int, maximum: int, field: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string")
    normalized = value.strip()
    if not minimum <= len(normalized) <= maximum:
        raise ValueError(f"{field} must contain {minimum} to {maximum} characters")
    return normalized


def _document_digest(document: object) -> str:
    encoded = json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
