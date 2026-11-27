import contextlib
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from twilight.cli import main
from twilight.ctf_solver import build_solver_draft


class CtfSolverCliTests(unittest.TestCase):
    def test_inspect_validates_without_execution(self):
        draft = build_solver_draft(
            title="CLI draft",
            code="print('must-not-run')",
            explanation="Evidence at 0x1000.",
            evidence_addresses=["0x1000"],
            requires_z3=False,
        )
        with TemporaryDirectory() as directory:
            path = Path(directory) / "draft.json"
            path.write_text(
                json.dumps(draft.to_document(), ensure_ascii=False),
                encoding="utf-8",
            )
            output = StringIO()
            with contextlib.redirect_stdout(output):
                status = main(["ctf-solver", "inspect", str(path), "--json"])

        document = json.loads(output.getvalue())
        self.assertEqual(status, 0)
        self.assertEqual(document["status"], "draft_ready")
        self.assertFalse(document["execution_started"])
        self.assertEqual(document["draft"]["digest"], draft.digest)

    def test_execute_rejects_a_mismatched_approval_before_spawning(self):
        draft = build_solver_draft(
            title="CLI approval",
            code="print('must-not-run')",
            explanation="Evidence at 0x2000.",
            evidence_addresses=["0x2000"],
            requires_z3=False,
        )
        with TemporaryDirectory() as directory:
            path = Path(directory) / "draft.json"
            path.write_text(json.dumps(draft.to_document()), encoding="utf-8")
            output = StringIO()
            with contextlib.redirect_stdout(output):
                status = main(
                    [
                        "ctf-solver",
                        "execute",
                        str(path),
                        "--approve-digest",
                        "0" * 64,
                        "--json",
                    ]
                )

        document = json.loads(output.getvalue())
        self.assertEqual(status, 2)
        self.assertEqual(document["status"], "approval_required")


if __name__ == "__main__":
    unittest.main()
