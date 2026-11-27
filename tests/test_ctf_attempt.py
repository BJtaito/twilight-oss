import contextlib
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from twilight.cli import main
from twilight.ctf_agent import CtfCopilotResult, CtfToolTraceEntry
from twilight.ctf_attempt import (
    build_agent_attempt,
    verify_agent_attempt,
    write_agent_attempt,
)
from twilight.ctf_regression import built_in_regression_cases


class CtfAgentAttemptTests(unittest.TestCase):
    def test_known_case_attempt_matches_without_claiming_target_execution(self):
        case = built_in_regression_cases()[0]
        attempt = build_agent_attempt(
            question="이 crackme의 검증 조건과 Solver를 찾아줘",
            result=_result(case),
            solver_execution=_execution(case),
            regression_case_id=case.case_id,
        )
        verification = verify_agent_attempt(attempt)

        self.assertEqual(attempt["regression"]["status"], "matched_known_baseline")
        self.assertFalse(attempt["regression"]["target_identity_proven"])
        self.assertFalse(attempt["regression"]["general_ctf_success_proven"])
        self.assertTrue(verification["healthy"])
        self.assertEqual(verification["evaluation_status"], "matched_known_baseline")
        self.assertFalse(verification["rerun_started"])

    def test_question_text_is_not_retained(self):
        case = built_in_regression_cases()[0]
        secret_question = "private-question-marker-9812"

        attempt = build_agent_attempt(question=secret_question, result=_result(case))

        self.assertNotIn(secret_question, json.dumps(attempt, ensure_ascii=False))
        self.assertFalse(attempt["question_retained"])
        self.assertIsNone(attempt["regression"])

    def test_attempt_tampering_is_rejected_without_rerun(self):
        case = built_in_regression_cases()[0]
        attempt = build_agent_attempt(question="solver", result=_result(case))
        attempt["agent"]["answer"] = "tampered"

        verification = verify_agent_attempt(attempt)

        self.assertFalse(verification["healthy"])
        self.assertIn("attempt digest does not match its content", verification["issues"])
        self.assertIn("agent answer digest does not match", verification["issues"])
        self.assertFalse(verification["boundary"]["agent_contacted"])
        self.assertFalse(verification["boundary"]["solver_executed"])

    def test_cli_verifies_an_exported_attempt_record_only(self):
        case = built_in_regression_cases()[0]
        attempt = build_agent_attempt(
            question="export",
            result=_result(case),
            solver_execution=_execution(case),
            regression_case_id=case.case_id,
        )
        with TemporaryDirectory() as directory:
            path = Path(directory) / "attempt.json"
            write_agent_attempt(path, attempt)
            output = StringIO()
            with contextlib.redirect_stdout(output):
                status = main(["ctf-attempt", "verify", str(path), "--json"])

        verification = json.loads(output.getvalue())
        self.assertEqual(status, 0)
        self.assertEqual(verification["status"], "verified")
        self.assertFalse(verification["rerun_started"])


def _result(case):
    digest_a = "1" * 64
    digest_b = "2" * 64
    return CtfCopilotResult(
        status="completed",
        answer=f"검증 근거는 {case.draft.evidence_addresses[-1]}입니다.",
        turns=3,
        tool_call_count=2,
        tools_used=("get_pseudocode", "propose_solver_draft"),
        cited_addresses=(case.draft.evidence_addresses[-1],),
        model="scripted-model",
        provider="ollama",
        tool_trace=(
            CtfToolTraceEntry(
                1,
                "get_pseudocode",
                digest_a,
                digest_b,
                "ok",
                True,
                False,
                False,
                False,
            ),
            CtfToolTraceEntry(
                2,
                "propose_solver_draft",
                digest_b,
                digest_a,
                "draft_ready",
                True,
                False,
                False,
                False,
            ),
        ),
        solver_draft=case.draft,
    )


def _execution(case):
    return {
        "document_type": "twilight-ctf-solver-execution",
        "schema_version": "1.0",
        "status": "completed",
        "draft_digest": case.draft.digest,
        "stdout": case.expected_stdout,
        "stderr": "",
        "error": None,
        "limits": {"memory_enforced": True},
        "boundary": {
            "separate_process": True,
            "filesystem_api_exposed": False,
            "network_api_exposed": False,
            "process_api_exposed": False,
        },
    }


if __name__ == "__main__":
    unittest.main()
