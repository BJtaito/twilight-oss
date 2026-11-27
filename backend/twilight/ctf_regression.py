from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Callable, Mapping

from twilight.ctf_solver import (
    DEFAULT_SOLVER_TIMEOUT_SECONDS,
    SolverDraft,
    build_solver_draft,
    run_solver_subprocess,
)


REGRESSION_SCHEMA_VERSION = "1.0"
REGRESSION_SUITE_ID = "twilight-safe-crackme-baseline"
MAX_REGRESSION_RECORD_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class RegressionCase:
    case_id: str
    title: str
    technique: str
    source: str
    evidence: Mapping[str, object]
    draft: SolverDraft
    expected_stdout: str

    @property
    def source_sha256(self) -> str:
        return _sha256_text(self.source)

    @property
    def evidence_sha256(self) -> str:
        return _document_digest(self.evidence)

    @property
    def expected_stdout_sha256(self) -> str:
        return _sha256_text(self.expected_stdout)

    def to_document(self) -> dict[str, object]:
        return {
            "case_id": self.case_id,
            "title": self.title,
            "technique": self.technique,
            "source_language": "c",
            "source": self.source,
            "source_sha256": self.source_sha256,
            "evidence": dict(self.evidence),
            "evidence_sha256": self.evidence_sha256,
            "solver_draft": self.draft.to_document(),
            "expected_stdout": self.expected_stdout,
            "expected_stdout_sha256": self.expected_stdout_sha256,
        }


def built_in_regression_cases() -> tuple[RegressionCase, ...]:
    return (
        _xor_case(),
        _add_xor_case(),
        _z3_case(),
    )


def regression_suite_document() -> dict[str, object]:
    payload: dict[str, object] = {
        "document_type": "twilight-ctf-regression-suite",
        "schema_version": REGRESSION_SCHEMA_VERSION,
        "suite_id": REGRESSION_SUITE_ID,
        "cases": [case.to_document() for case in built_in_regression_cases()],
        "boundary": {
            "transparent_safe_sources": True,
            "target_binaries_executed": False,
            "solver_execution_requires_exact_suite_digest": True,
            "solver_runs_in_restricted_subprocess": True,
            "candidate_validated_against_target": False,
        },
    }
    payload["suite_digest"] = _document_digest(payload)
    return payload


def run_regression_suite(
    *,
    approved_suite_digest: str,
    timeout_seconds: int = DEFAULT_SOLVER_TIMEOUT_SECONDS,
    runner: Callable[..., dict[str, object]] = run_solver_subprocess,
) -> dict[str, object]:
    suite = regression_suite_document()
    suite_digest = str(suite["suite_digest"])
    if approved_suite_digest != suite_digest:
        return {
            "document_type": "twilight-ctf-regression-run",
            "schema_version": REGRESSION_SCHEMA_VERSION,
            "status": "approval_required",
            "suite_id": REGRESSION_SUITE_ID,
            "suite_digest": suite_digest,
            "approved_suite_digest": approved_suite_digest,
            "execution_started": False,
            "case_results": [],
            "record_digest": None,
            "error": "the approved digest does not match the built-in regression suite",
            "boundary": _run_boundary(),
        }

    results: list[dict[str, object]] = []
    for case in built_in_regression_cases():
        try:
            execution = runner(case.draft, timeout_seconds=timeout_seconds)
        except Exception as exc:
            execution = {
                "status": "runner_error",
                "stdout": "",
                "stderr": "",
                "error": f"{type(exc).__name__}: {str(exc)[:2_000]}",
                "limits": {},
                "boundary": {},
            }
        results.append(_case_result(case, execution))

    matched = sum(bool(result["matched_expected_output"]) for result in results)
    record: dict[str, object] = {
        "document_type": "twilight-ctf-regression-record",
        "schema_version": REGRESSION_SCHEMA_VERSION,
        "status": "passed" if matched == len(results) else "failed",
        "suite_id": REGRESSION_SUITE_ID,
        "suite_digest": suite_digest,
        "approved_suite_digest": approved_suite_digest,
        "execution_started": True,
        "case_count": len(results),
        "matched_case_count": matched,
        "case_results": results,
        "error": None if matched == len(results) else "one or more baseline cases failed",
        "boundary": _run_boundary(),
    }
    record["record_digest"] = _document_digest(record)
    return record


def verify_regression_record(document: Mapping[str, object]) -> dict[str, object]:
    issues: list[str] = []
    if document.get("document_type") != "twilight-ctf-regression-record":
        issues.append("record document_type is not recognized")
    if document.get("schema_version") != REGRESSION_SCHEMA_VERSION:
        issues.append("record schema_version is not supported")

    supplied_digest = document.get("record_digest")
    digest_payload = dict(document)
    digest_payload.pop("record_digest", None)
    if supplied_digest != _document_digest(digest_payload):
        issues.append("record digest does not match its content")

    suite = regression_suite_document()
    if document.get("suite_id") != REGRESSION_SUITE_ID:
        issues.append("record suite_id does not match the built-in suite")
    if document.get("suite_digest") != suite["suite_digest"]:
        issues.append("record suite digest does not match the built-in suite")
    if document.get("approved_suite_digest") != document.get("suite_digest"):
        issues.append("record approval is not bound to its suite digest")

    raw_results = document.get("case_results")
    if not isinstance(raw_results, list):
        raw_results = []
        issues.append("case_results must be an array")
    expected_cases = {case.case_id: case for case in built_in_regression_cases()}
    seen: set[str] = set()
    matched = 0
    for index, result in enumerate(raw_results):
        if not isinstance(result, Mapping):
            issues.append(f"case_results[{index}] must be an object")
            continue
        case_id = result.get("case_id")
        if not isinstance(case_id, str) or case_id not in expected_cases:
            issues.append(f"case_results[{index}] has an unknown case_id")
            continue
        if case_id in seen:
            issues.append(f"case result is duplicated: {case_id}")
            continue
        seen.add(case_id)
        case = expected_cases[case_id]
        result_payload = dict(result)
        result_digest = result_payload.pop("result_digest", None)
        if result_digest != _document_digest(result_payload):
            issues.append(f"case result digest mismatch: {case_id}")
        actual_stdout = result.get("stdout")
        actual_stderr = result.get("stderr")
        correct = (
            result.get("source_sha256") == case.source_sha256
            and result.get("evidence_sha256") == case.evidence_sha256
            and result.get("draft_digest") == case.draft.digest
            and result.get("expected_stdout_sha256") == case.expected_stdout_sha256
            and isinstance(actual_stdout, str)
            and result.get("actual_stdout_sha256") == _sha256_text(actual_stdout)
            and actual_stdout == case.expected_stdout
            and actual_stderr == ""
            and result.get("execution_status") == "completed"
            and result.get("matched_expected_output") is True
        )
        if correct:
            matched += 1
        else:
            issues.append(f"case result does not reproduce the baseline: {case_id}")
    missing = sorted(set(expected_cases) - seen)
    if missing:
        issues.append("record is missing cases: " + ", ".join(missing))
    if document.get("case_count") != len(expected_cases):
        issues.append("record case_count is incorrect")
    if document.get("matched_case_count") != matched:
        issues.append("record matched_case_count is incorrect")
    if document.get("status") != "passed" or matched != len(expected_cases):
        issues.append("record does not contain a complete passing run")

    return {
        "document_type": "twilight-ctf-regression-verification",
        "schema_version": REGRESSION_SCHEMA_VERSION,
        "status": "verified" if not issues else "invalid",
        "healthy": not issues,
        "suite_id": REGRESSION_SUITE_ID,
        "suite_digest": suite["suite_digest"],
        "record_digest": supplied_digest,
        "case_count": len(expected_cases),
        "matched_case_count": matched,
        "issues": issues[:64],
        "rerun_started": False,
        "boundary": {
            "record_only": True,
            "solver_executed": False,
            "target_binaries_executed": False,
            "candidate_validated_against_target": False,
        },
    }


def load_regression_record(path: str | Path) -> dict[str, object]:
    source = Path(path)
    if source.is_symlink() or not source.is_file():
        raise ValueError("regression record must be a regular file")
    if source.stat().st_size > MAX_REGRESSION_RECORD_BYTES:
        raise ValueError("regression record exceeds the 2 MiB input limit")
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"regression record cannot be read: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError("regression record root must be an object")
    return document


def write_regression_record(
    path: str | Path,
    document: Mapping[str, object],
    *,
    overwrite: bool = False,
) -> None:
    destination = Path(path)
    if destination.is_symlink():
        raise ValueError("regression record destination cannot be a symlink")
    if destination.exists() and not overwrite:
        raise ValueError("regression record already exists; use --overwrite explicitly")
    if not destination.parent.is_dir():
        raise ValueError("regression record parent directory does not exist")
    encoded = (
        json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    if len(encoded) > MAX_REGRESSION_RECORD_BYTES:
        raise ValueError("regression record exceeds the 2 MiB output limit")
    destination.write_bytes(encoded)


def _case_result(
    case: RegressionCase,
    execution: Mapping[str, object],
) -> dict[str, object]:
    stdout = execution.get("stdout") if isinstance(execution.get("stdout"), str) else ""
    stderr = execution.get("stderr") if isinstance(execution.get("stderr"), str) else ""
    status = execution.get("status") if isinstance(execution.get("status"), str) else "runner_error"
    result: dict[str, object] = {
        "case_id": case.case_id,
        "source_sha256": case.source_sha256,
        "evidence_sha256": case.evidence_sha256,
        "draft_digest": case.draft.digest,
        "execution_status": status,
        "stdout": stdout,
        "stderr": stderr,
        "error": execution.get("error"),
        "expected_stdout_sha256": case.expected_stdout_sha256,
        "actual_stdout_sha256": _sha256_text(stdout),
        "matched_expected_output": (
            status == "completed" and stdout == case.expected_stdout and stderr == ""
        ),
        "limits": dict(execution.get("limits") or {})
        if isinstance(execution.get("limits"), Mapping)
        else {},
        "solver_boundary": dict(execution.get("boundary") or {})
        if isinstance(execution.get("boundary"), Mapping)
        else {},
    }
    result["result_digest"] = _document_digest(result)
    return result


def _run_boundary() -> dict[str, object]:
    return {
        "built_in_cases_only": True,
        "transparent_safe_sources": True,
        "target_binaries_executed": False,
        "solver_subprocess_only": True,
        "network_access": False,
        "candidate_validated_against_target": False,
        "approval_persisted": False,
    }


def _document_digest(document: object) -> str:
    encoded = json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


_XOR_SOURCE = """#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int check(const char *input) {
    static const uint8_t encoded[] = {0x73, 0x06, 0x5a, 0x6b, 0x18, 0x54, 0x6f, 0x05, 0x68, 0x7f, 0x1e, 0x41, 0x5a};
    static const uint8_t key[] = {0x27, 0x51, 0x13};
    if (strlen(input) != sizeof(encoded)) return 0;
    for (size_t i = 0; i < sizeof(encoded); ++i) {
        if (((uint8_t)input[i] ^ key[i % sizeof(key)]) != encoded[i]) return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    return argc == 2 && check(argv[1]) ? 0 : 1;
}
"""

_ADD_XOR_SOURCE = """#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int check(const char *input) {
    static const uint8_t encoded[] = {0x0d, 0x06, 0x0a, 0x0d, 0x16, 0x16, 0x15, 0x05, 0x24, 0x1c, 0x11, 0x15, 0xda};
    static const uint8_t add[] = {3, 5, 7, 11};
    if (strlen(input) != sizeof(encoded)) return 0;
    for (size_t i = 0; i < sizeof(encoded); ++i) {
        uint8_t transformed = ((uint8_t)input[i] + add[i % sizeof(add)]) ^ 0x5a;
        if (transformed != encoded[i]) return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    return argc == 2 && check(argv[1]) ? 0 : 1;
}
"""

_Z3_SOURCE = """#include <stddef.h>
#include <stdint.h>
#include <string.h>

static int check(const char *input) {
    static const uint8_t target[] = {0x45, 0x75, 0x7a, 0x08, 0x58, 0x65, 0x7b, 0x10, 0x6a, 0x78, 0x00, 0x39};
    static const uint8_t mask[] = {0x11, 0x22, 0x33, 0x44};
    if (strlen(input) != sizeof(target)) return 0;
    for (size_t i = 0; i < sizeof(target); ++i) {
        if (((uint8_t)input[i] ^ mask[i % sizeof(mask)]) != target[i]) return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    return argc == 2 && check(argv[1]) ? 0 : 1;
}
"""


def _xor_case() -> RegressionCase:
    encoded = [0x73, 0x06, 0x5A, 0x6B, 0x18, 0x54, 0x6F, 0x05, 0x68, 0x7F, 0x1E, 0x41, 0x5A]
    key = [0x27, 0x51, 0x13]
    return RegressionCase(
        case_id="xor-loop-01",
        title="Repeating-key XOR comparison",
        technique="xor-loop",
        source=_XOR_SOURCE,
        evidence={
            "function_address": "0x140001000",
            "compare_address": "0x140001068",
            "input_length": len(encoded),
            "encoded": encoded,
            "key": key,
            "pseudocode": "(input[i] ^ key[i % 3]) == encoded[i]",
        },
        draft=build_solver_draft(
            title="xor-loop-01 baseline solver",
            code=(
                f"encoded = {encoded!r}\n"
                f"key = {key!r}\n"
                "candidate = bytes(value ^ key[index % len(key)] for index, value in enumerate(encoded))\n"
                "print(candidate.decode('ascii'))\n"
            ),
            explanation="Reverses the byte comparison at 0x140001068.",
            evidence_addresses=["0x140001000", "0x140001068"],
            requires_z3=False,
        ),
        expected_stdout="TWILIGHT{XOR}\n",
    )


def _add_xor_case() -> RegressionCase:
    encoded = [0x0D, 0x06, 0x0A, 0x0D, 0x16, 0x16, 0x15, 0x05, 0x24, 0x1C, 0x11, 0x15, 0xDA]
    add = [3, 5, 7, 11]
    return RegressionCase(
        case_id="add-xor-01",
        title="Add then XOR byte transform",
        technique="inverse-arithmetic",
        source=_ADD_XOR_SOURCE,
        evidence={
            "function_address": "0x140002000",
            "compare_address": "0x14000207c",
            "input_length": len(encoded),
            "encoded": encoded,
            "add": add,
            "xor": 0x5A,
            "pseudocode": "((input[i] + add[i % 4]) & 0xff) ^ 0x5a == encoded[i]",
        },
        draft=build_solver_draft(
            title="add-xor-01 baseline solver",
            code=(
                f"encoded = {encoded!r}\n"
                f"add = {add!r}\n"
                "candidate = bytes((((value ^ 0x5a) - add[index % len(add)]) & 0xff) for index, value in enumerate(encoded))\n"
                "print(candidate.decode('ascii'))\n"
            ),
            explanation="Inverts the arithmetic comparison at 0x14000207c.",
            evidence_addresses=["0x140002000", "0x14000207c"],
            requires_z3=False,
        ),
        expected_stdout="TWILIGHT{ADD}\n",
    )


def _z3_case() -> RegressionCase:
    target = [0x45, 0x75, 0x7A, 0x08, 0x58, 0x65, 0x7B, 0x10, 0x6A, 0x78, 0x00, 0x39]
    mask = [0x11, 0x22, 0x33, 0x44]
    code = f"""import z3
target = {target!r}
mask = {mask!r}
values = [z3.BitVec('c%d' % index, 8) for index in range(len(target))]
solver = z3.Solver()
for index, value in enumerate(values):
    solver.add(value >= 0x20, value <= 0x7e)
    solver.add(value ^ mask[index % len(mask)] == target[index])
assert solver.check() == z3.sat
model = solver.model()
print(''.join(chr(model[value].as_long()) for value in values))
"""
    return RegressionCase(
        case_id="z3-bytevec-01",
        title="Z3 byte-vector comparison",
        technique="z3-bitvector",
        source=_Z3_SOURCE,
        evidence={
            "function_address": "0x140003000",
            "compare_address": "0x140003084",
            "input_length": len(target),
            "target": target,
            "mask": mask,
            "pseudocode": "(input[i] ^ mask[i % 4]) == target[i] with printable-byte constraints",
        },
        draft=build_solver_draft(
            title="z3-bytevec-01 baseline solver",
            code=code,
            explanation="Models the byte-vector constraints at 0x140003084.",
            evidence_addresses=["0x140003000", "0x140003084"],
            requires_z3=True,
        ),
        expected_stdout="TWILIGHT{Z3}\n",
    )
