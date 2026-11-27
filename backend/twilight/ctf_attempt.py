from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Mapping

from twilight.ctf_agent import CtfCopilotResult
from twilight.ctf_regression import (
    REGRESSION_SUITE_ID,
    built_in_regression_cases,
    regression_suite_document,
)


ATTEMPT_SCHEMA_VERSION = "1.0"
MAX_ATTEMPT_RECORD_BYTES = 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def build_agent_attempt(
    *,
    question: str,
    result: CtfCopilotResult,
    solver_execution: Mapping[str, object] | None = None,
    regression_case_id: str | None = None,
) -> dict[str, object]:
    normalized_question = str(question).strip()
    if not normalized_question or len(normalized_question) > 4_000:
        raise ValueError("question must contain 1 to 4000 characters")
    cases = {case.case_id: case for case in built_in_regression_cases()}
    if regression_case_id is not None and regression_case_id not in cases:
        raise ValueError(f"unknown built-in regression case: {regression_case_id}")

    trace = [entry.to_document() for entry in result.tool_trace]
    if len(trace) > 16:
        raise ValueError("agent tool trace exceeds the 16-call limit")
    draft = result.solver_draft.to_document() if result.solver_draft else None
    execution = _solver_execution_snapshot(solver_execution)
    agent: dict[str, object] = {
        "status": result.status,
        "answer": result.answer,
        "answer_sha256": _sha256_text(result.answer),
        "turns": result.turns,
        "tool_call_count": result.tool_call_count,
        "tools_used": list(result.tools_used),
        "cited_addresses": list(result.cited_addresses),
        "provider": result.provider,
        "model": result.model,
        "error": result.error,
    }
    regression = (
        _regression_evaluation(
            cases[regression_case_id],
            agent=agent,
            trace=trace,
            draft=draft,
            execution=execution,
        )
        if regression_case_id is not None
        else None
    )
    document: dict[str, object] = {
        "document_type": "twilight-ctf-agent-attempt",
        "schema_version": ATTEMPT_SCHEMA_VERSION,
        "question_sha256": _sha256_text(normalized_question),
        "question_characters": len(normalized_question),
        "question_retained": False,
        "agent": agent,
        "tool_trace": trace,
        "solver_draft": draft,
        "solver_execution": execution,
        "regression": regression,
        "boundary": {
            "explicit_user_export": True,
            "question_text_retained": False,
            "tool_arguments_retained": False,
            "tool_results_retained": False,
            "tool_trace_digest_only": True,
            "model_network_scope": "loopback-only",
            "target_binary_executed_by_attempt_recorder": False,
            "solver_executed_by_attempt_recorder": False,
            "verification_reruns_agent": False,
            "verification_reruns_solver": False,
            "candidate_validated_against_target": False,
            "record_signed": False,
            "record_authenticity_proven": False,
        },
    }
    document["attempt_digest"] = _document_digest(document)
    return document


def verify_agent_attempt(document: Mapping[str, object]) -> dict[str, object]:
    issues: list[str] = []
    if document.get("document_type") != "twilight-ctf-agent-attempt":
        issues.append("attempt document_type is not recognized")
    if document.get("schema_version") != ATTEMPT_SCHEMA_VERSION:
        issues.append("attempt schema_version is not supported")
    supplied_digest = document.get("attempt_digest")
    payload = dict(document)
    payload.pop("attempt_digest", None)
    if supplied_digest != _document_digest(payload):
        issues.append("attempt digest does not match its content")
    if not isinstance(document.get("question_sha256"), str) or not _SHA256_RE.fullmatch(
        str(document.get("question_sha256", ""))
    ):
        issues.append("question_sha256 is invalid")
    if document.get("question_retained") is not False:
        issues.append("attempt must not retain raw question text")

    agent = document.get("agent")
    if not isinstance(agent, Mapping):
        agent = {}
        issues.append("agent must be an object")
    answer = agent.get("answer")
    if not isinstance(answer, str) or agent.get("answer_sha256") != _sha256_text(
        answer if isinstance(answer, str) else ""
    ):
        issues.append("agent answer digest does not match")
    trace = document.get("tool_trace")
    if not isinstance(trace, list) or len(trace) > 16:
        trace = []
        issues.append("tool_trace must be an array with at most 16 entries")
    _verify_trace(trace, agent, issues)

    draft = document.get("solver_draft")
    if draft is not None and not isinstance(draft, Mapping):
        issues.append("solver_draft must be an object or null")
        draft = None
    execution = document.get("solver_execution")
    if execution is not None and not isinstance(execution, Mapping):
        issues.append("solver_execution must be an object or null")
        execution = None
    if isinstance(execution, Mapping):
        stdout = execution.get("stdout")
        stderr = execution.get("stderr")
        if not isinstance(stdout, str) or execution.get("stdout_sha256") != _sha256_text(
            stdout if isinstance(stdout, str) else ""
        ):
            issues.append("solver stdout digest does not match")
        if not isinstance(stderr, str) or execution.get("stderr_sha256") != _sha256_text(
            stderr if isinstance(stderr, str) else ""
        ):
            issues.append("solver stderr digest does not match")

    regression = document.get("regression")
    evaluation_status = "not_requested"
    if regression is not None:
        if not isinstance(regression, Mapping):
            issues.append("regression must be an object or null")
        else:
            cases = {case.case_id: case for case in built_in_regression_cases()}
            case_id = regression.get("case_id")
            case = cases.get(case_id) if isinstance(case_id, str) else None
            if case is None:
                issues.append("regression case_id is not recognized")
            else:
                expected = _regression_evaluation(
                    case,
                    agent=agent,
                    trace=trace,
                    draft=draft if isinstance(draft, Mapping) else None,
                    execution=execution if isinstance(execution, Mapping) else None,
                )
                evaluation_status = str(expected["status"])
                if dict(regression) != expected:
                    issues.append("regression evaluation does not match attempt content")

    return {
        "document_type": "twilight-ctf-agent-attempt-verification",
        "schema_version": ATTEMPT_SCHEMA_VERSION,
        "status": "verified" if not issues else "invalid",
        "healthy": not issues,
        "attempt_digest": supplied_digest,
        "evaluation_status": evaluation_status,
        "issues": issues[:64],
        "rerun_started": False,
        "boundary": {
            "record_only": True,
            "agent_contacted": False,
            "solver_executed": False,
            "target_binary_executed": False,
            "network_used": False,
            "candidate_validated_against_target": False,
            "record_authenticity_proven": False,
        },
    }


def load_agent_attempt(path: str | Path) -> dict[str, object]:
    source = Path(path)
    if source.is_symlink() or not source.is_file():
        raise ValueError("agent attempt must be a regular file")
    if source.stat().st_size > MAX_ATTEMPT_RECORD_BYTES:
        raise ValueError("agent attempt exceeds the 1 MiB input limit")
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"agent attempt cannot be read: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError("agent attempt root must be an object")
    return document


def write_agent_attempt(
    path: str | Path,
    document: Mapping[str, object],
    *,
    overwrite: bool = False,
) -> None:
    destination = Path(path)
    if destination.is_symlink():
        raise ValueError("agent attempt destination cannot be a symlink")
    if destination.exists() and not overwrite:
        raise ValueError("agent attempt already exists")
    if not destination.parent.is_dir():
        raise ValueError("agent attempt parent directory does not exist")
    encoded = (
        json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    if len(encoded) > MAX_ATTEMPT_RECORD_BYTES:
        raise ValueError("agent attempt exceeds the 1 MiB output limit")
    destination.write_bytes(encoded)


def regression_case_choices() -> tuple[str, ...]:
    return tuple(case.case_id for case in built_in_regression_cases())


def _solver_execution_snapshot(
    execution: Mapping[str, object] | None,
) -> dict[str, object] | None:
    if execution is None:
        return None
    stdout = execution.get("stdout") if isinstance(execution.get("stdout"), str) else ""
    stderr = execution.get("stderr") if isinstance(execution.get("stderr"), str) else ""
    return {
        "document_type": execution.get("document_type"),
        "schema_version": execution.get("schema_version"),
        "status": execution.get("status"),
        "draft_digest": execution.get("draft_digest"),
        "stdout": stdout,
        "stdout_sha256": _sha256_text(stdout),
        "stderr": stderr,
        "stderr_sha256": _sha256_text(stderr),
        "error": execution.get("error"),
        "limits": dict(execution.get("limits") or {})
        if isinstance(execution.get("limits"), Mapping)
        else {},
        "boundary": dict(execution.get("boundary") or {})
        if isinstance(execution.get("boundary"), Mapping)
        else {},
    }


def _regression_evaluation(
    case,
    *,
    agent: Mapping[str, object],
    trace: list[object],
    draft: Mapping[str, object] | None,
    execution: Mapping[str, object] | None,
) -> dict[str, object]:
    suite = regression_suite_document()
    safe_trace = all(
        isinstance(row, Mapping)
        and row.get("read_only") is True
        and row.get("target_executed") is False
        and row.get("network_used") is False
        and row.get("workspace_modified") is False
        for row in trace
    )
    cited = {
        str(value).lower()
        for value in agent.get("cited_addresses", [])
        if isinstance(value, str)
    }
    expected_addresses = {value.lower() for value in case.draft.evidence_addresses}
    tools = agent.get("tools_used") if isinstance(agent.get("tools_used"), list) else []
    draft_digest = draft.get("digest") if isinstance(draft, Mapping) else None
    execution_stdout = execution.get("stdout") if isinstance(execution, Mapping) else None
    criteria = {
        "agent_completed": agent.get("status") == "completed",
        "trace_count_matches": agent.get("tool_call_count") == len(trace),
        "read_only_trace": safe_trace,
        "analysis_tool_used": any(str(name) != "propose_solver_draft" for name in tools),
        "solver_draft_proposed": "propose_solver_draft" in tools and draft is not None,
        "case_evidence_cited": bool(cited & expected_addresses),
        "solver_execution_bound": (
            isinstance(execution, Mapping)
            and execution.get("status") == "completed"
            and execution.get("draft_digest") == draft_digest
        ),
        "expected_output_matched": execution_stdout == case.expected_stdout,
    }
    matched = all(criteria.values())
    return {
        "suite_id": REGRESSION_SUITE_ID,
        "suite_digest": suite["suite_digest"],
        "case_id": case.case_id,
        "case_source_sha256": case.source_sha256,
        "case_evidence_sha256": case.evidence_sha256,
        "expected_stdout_sha256": case.expected_stdout_sha256,
        "status": "matched_known_baseline" if matched else "not_matched",
        "matched_criteria": sum(bool(value) for value in criteria.values()),
        "criteria_count": len(criteria),
        "criteria": criteria,
        "target_identity_proven": False,
        "general_ctf_success_proven": False,
    }


def _verify_trace(
    trace: list[object],
    agent: Mapping[str, object],
    issues: list[str],
) -> None:
    if agent.get("tool_call_count") != len(trace):
        issues.append("agent tool_call_count does not match tool_trace")
    tools = agent.get("tools_used")
    if not isinstance(tools, list) or tools != [
        row.get("tool") for row in trace if isinstance(row, Mapping)
    ]:
        issues.append("agent tools_used does not match tool_trace")
    for index, row in enumerate(trace):
        if not isinstance(row, Mapping):
            issues.append(f"tool_trace[{index}] must be an object")
            continue
        if not _SHA256_RE.fullmatch(str(row.get("request_digest", ""))):
            issues.append(f"tool_trace[{index}] request_digest is invalid")
        if not _SHA256_RE.fullmatch(str(row.get("result_digest", ""))):
            issues.append(f"tool_trace[{index}] result_digest is invalid")
        if (
            row.get("read_only") is not True
            or row.get("target_executed") is not False
            or row.get("network_used") is not False
            or row.get("workspace_modified") is not False
        ):
            issues.append(f"tool_trace[{index}] violates the read-only boundary")


def _document_digest(document: object) -> str:
    return hashlib.sha256(
        json.dumps(
            document,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
