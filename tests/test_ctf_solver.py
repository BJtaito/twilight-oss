import json
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from twilight.ctf_solver import (
    SolverDraft,
    SolverDraftCollector,
    build_solver_draft,
    execute_solver_draft,
    load_solver_draft,
    solver_draft_from_document,
    validate_solver_code,
)


class CtfSolverTests(unittest.TestCase):
    def test_collector_creates_review_only_digest_bound_draft(self):
        collector = SolverDraftCollector()

        result = collector.invoke(
            {
                "title": "XOR check solver",
                "code": "value = bytes([0x66 ^ 0x20, 0x4c ^ 0x20])\nprint(value.decode())",
                "explanation": "Reverses constants observed at 0x140001000.",
                "evidence_addresses": ["0x140001000", "0X140001000"],
                "requires_z3": False,
            }
        )

        self.assertEqual(result["status"], "draft_ready")
        self.assertFalse(result["result"]["execution_started"])
        self.assertIsNotNone(collector.draft)
        self.assertEqual(collector.draft.evidence_addresses, ("0x140001000",))
        self.assertEqual(len(collector.draft.digest), 64)

    def test_validation_blocks_files_network_process_and_private_introspection(self):
        self.assertIn(
            "import is not allowed: os",
            validate_solver_code("import os\nprint(os.getcwd())", requires_z3=False),
        )
        issues = validate_solver_code(
            "print((1).__class__)\nopen('flag.txt').read()",
            requires_z3=False,
        )
        self.assertIn("private attribute is not allowed: __class__", issues)
        self.assertIn("blocked call: open", issues)
        self.assertIn(
            "blocked attribute: open_log",
            validate_solver_code("import z3\nz3.open_log('trace.log')", requires_z3=True),
        )

    def test_validation_blocks_module_walk_escapes(self):
        # An allowed module transitively exposes other modules; the validator
        # must reject the attribute chain that reaches os/sys.
        reenum = validate_solver_code(
            'import re\nos_ = re.enum.sys.modules["os"]\nprint(os_.getcwd())\n',
            requires_z3=False,
        )
        self.assertIn("blocked attribute: enum", reenum)
        self.assertIn("blocked attribute: sys", reenum)
        self.assertIn("blocked attribute: modules", reenum)

    def test_validation_blocks_private_from_import_alias(self):
        # ``from collections import _sys as s`` smuggles a private module past
        # the Name private-name check because the import symbol is not a Name.
        issues = validate_solver_code(
            'from collections import _sys as s\nprint(s.modules["os"])\n',
            requires_z3=False,
        )
        self.assertIn("private import is not allowed: _sys", issues)

    def test_module_walk_escape_is_rejected_at_build(self):
        # The normal user path builds the draft, which validates the code.
        with self.assertRaisesRegex(ValueError, "blocked attribute"):
            _draft('import re\nprint(re.enum.sys.modules["os"].getcwd())\n')

    def test_execute_revalidates_escape_from_untrusted_draft(self):
        # A draft reconstructed outside build_solver_draft (e.g. loaded from a
        # file) must still be re-validated by execute_solver_draft itself.
        escape_code = 'import re\nprint(re.enum.sys.modules["os"].getcwd())\n'
        # execute_solver_draft only compares draft.digest against the approved
        # digest, so a self-consistent pair is enough to pass the approval gate
        # and reach the code validation it must still enforce.
        digest = "a" * 64
        escape = SolverDraft(
            title="Unit solver",
            code=escape_code,
            explanation="Unit-test evidence at 0x1000.",
            evidence_addresses=("0x1000",),
            requires_z3=False,
            digest=digest,
        )
        blocked = execute_solver_draft(
            escape, approved_digest=digest, apply_process_limits=False
        )
        self.assertEqual(blocked["status"], "validation_failed")

        legit = _draft('print("".join(chr(b ^ 0x42) for b in bytes([0x13, 0x27])))')
        ran = execute_solver_draft(
            legit, approved_digest=legit.digest, apply_process_limits=False
        )
        self.assertEqual(ran["status"], "completed")

    def test_guarded_module_blocks_module_and_private_attributes(self):
        from twilight.ctf_solver import _safe_import

        guarded = _safe_import("re")
        self.assertTrue(callable(guarded.compile))
        with self.assertRaises(AttributeError):
            guarded.enum  # a module attribute
        with self.assertRaises(AttributeError):
            guarded._getframe  # a private attribute

    def test_formatter_attribute_walk_and_submodule_imports_are_rejected(self):
        for code in (
            'import string\nstring.Formatter().get_field("0", (), {})',
            '"{0.__class__}".format(1)',
            '"{name}".format_map({})',
            'from string import Formatter',
            'import z3.z3core',
            'from z3.z3core import Z3_get_version',
            'import z3\nz3.Solver().from_file("input.smt2")',
            'import z3\nz3.Z3_get_version()',
            'import re as _hidden',
        ):
            with self.subTest(code=code):
                self.assertTrue(validate_solver_code(code, requires_z3="z3" in code))

    def test_runtime_import_guard_also_rejects_reflection_symbols(self):
        from twilight.ctf_solver import _safe_import
        for name, symbols in (("string", ("Formatter",)), ("collections", ("_sys",)),
                              ("z3", ("Z3_get_version",)), ("re", ("*",))):
            with self.subTest(name=name, symbols=symbols):
                with self.assertRaises(ImportError):
                    _safe_import(name, fromlist=symbols)
        with self.assertRaises(ImportError):
            _safe_import("z3.z3core")
        guarded = _safe_import("string")
        with self.assertRaises(AttributeError):
            guarded.Formatter
        with self.assertRaises(AttributeError):
            guarded._tw_module
        with self.assertRaises(AttributeError):
            guarded.__dict__
        with self.assertRaises(AttributeError):
            guarded.ascii_letters = "modified"

    def test_execution_recomputes_digest_for_an_in_memory_draft(self):
        draft = _draft("print(7)")
        changed = replace(draft, code="print(8)\n")
        result = execute_solver_draft(
            changed, approved_digest=draft.digest, apply_process_limits=False,
        )
        self.assertEqual(result["status"], "validation_failed")
        self.assertEqual(result["stdout"], "")
        self.assertIn("digest", result["error"])

    def test_guard_keeps_regular_module_imports_and_decoding_working(self):
        draft = _draft(
            'import re\nfrom collections import Counter\n'
            'print(re.sub("x", "y", "xx"))\nprint(Counter("aba")["a"])'
        )
        result = execute_solver_draft(
            draft, approved_digest=draft.digest, apply_process_limits=False,
        )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["stdout"], "yy\n2\n")

    def test_z3_declaration_and_import_must_agree(self):
        self.assertIn(
            "requires_z3 is true but the draft does not import z3",
            validate_solver_code("print(1)", requires_z3=True),
        )
        self.assertIn(
            "the draft imports z3 but requires_z3 is false",
            validate_solver_code("import z3\nprint(z3.Int('x'))", requires_z3=False),
        )

    def test_execution_requires_exact_one_time_digest_and_captures_output(self):
        draft = _draft("print('flag{bounded}')")

        rejected = execute_solver_draft(draft, approved_digest="0" * 64)
        accepted = execute_solver_draft(
            draft,
            approved_digest=draft.digest,
            apply_process_limits=False,
        )

        self.assertEqual(rejected["status"], "approval_required")
        self.assertEqual(accepted["status"], "completed")
        self.assertEqual(accepted["stdout"], "flag{bounded}\n")
        self.assertTrue(accepted["boundary"]["imports_allowlisted"])
        self.assertFalse(accepted["boundary"]["filesystem_api_exposed"])

    def test_digest_detects_code_tampering_on_load(self):
        draft = _draft("print(7)")
        document = draft.to_document()
        document["code"] = "print(8)\n"

        with self.assertRaisesRegex(ValueError, "digest"):
            solver_draft_from_document(document)

        with TemporaryDirectory() as directory:
            path = Path(directory) / "draft.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "digest"):
                load_solver_draft(path)


def _draft(code):
    return build_solver_draft(
        title="Unit solver",
        code=code,
        explanation="Unit-test evidence at 0x1000.",
        evidence_addresses=["0x1000"],
        requires_z3=False,
    )


if __name__ == "__main__":
    unittest.main()
