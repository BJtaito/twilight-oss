import copy
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from twilight.ghidra_e2e import (
    GHIDRA_E2E_ARCHIVE_SHA256,
    build_ghidra_e2e_suite_record,
    built_in_ghidra_e2e_cases,
    load_ghidra_e2e_record,
    sha256_regular_file,
    sha256_utf8_source_file,
    validate_ghidra_e2e_result,
    verify_ghidra_e2e_case_record,
    verify_ghidra_e2e_suite_record,
    write_ghidra_e2e_record,
)
from twilight.reverse_workspace import build_reverse_workspace
from twilight.runtime_overlay import (
    build_runtime_overlay_replay_record,
    verify_runtime_overlay_replay_record,
)


ARCHIVE_DIGEST = GHIDRA_E2E_ARCHIVE_SHA256
TARGET_DIGEST = "b" * 64


class GhidraE2ETests(unittest.TestCase):
    def test_built_in_cases_are_bound_to_regression_sources(self):
        fixture_root = Path(__file__).parent / "fixtures" / "ctf"

        for case in built_in_ghidra_e2e_cases():
            source = fixture_root / case.source_name
            self.assertEqual(sha256_utf8_source_file(source), case.source_sha256)

    def test_real_export_shape_produces_digest_bound_passing_record(self):
        record = _case_record("xor-loop-01-elf-x86-64")
        verification = verify_ghidra_e2e_case_record(record)

        self.assertEqual(record["status"], "passed")
        self.assertTrue(record["main_to_check_call_edge"])
        self.assertGreater(record["metrics"]["pcode_count"], 0)
        self.assertGreater(record["metrics"]["mapped_token_count"], 0)
        self.assertFalse(record["boundary"]["target_binary_executed"])
        self.assertTrue(verification["healthy"])
        self.assertFalse(verification["rerun_started"])

    def test_missing_pcode_and_call_edge_fail_closed(self):
        result = _synthetic_result()
        result["functions"][0]["instructions"][0]["flows"] = []
        result["functions"][0]["instructions"][0]["target_address"] = 0
        result["functions"][0]["references"] = []
        result["functions"][0]["callees"] = []
        result["functions"][1]["callers"] = []
        result["functions"][1]["pcode"] = []

        record = _validate("xor-loop-01-elf-x86-64", result)

        self.assertEqual(record["status"], "failed")
        self.assertFalse(record["main_to_check_call_edge"])
        self.assertTrue(any("call edge" in issue for issue in record["issues"]))
        self.assertTrue(any("pcode" in issue.lower() for issue in record["issues"]))
        self.assertFalse(verify_ghidra_e2e_case_record(record)["healthy"])

    def test_instruction_byte_mismatch_is_rejected(self):
        result = _synthetic_result()
        result["functions"][1]["instructions"][0]["bytes_hex"] = "90"

        record = _validate("add-xor-01-elf-x86-64", result)

        self.assertEqual(record["status"], "failed")
        self.assertTrue(any("instruction bytes" in issue for issue in record["issues"]))

    def test_version_mismatch_is_rejected(self):
        result = _synthetic_result()
        result["backend_version"] = "Ghidra 12.1.4 PUBLIC"

        record = _validate("z3-bytevec-01-elf-x86-64", result)

        self.assertEqual(record["status"], "failed")
        self.assertTrue(any("version" in issue.lower() for issue in record["issues"]))

    def test_windows_pe_case_binds_program_metadata_and_replay_overlay(self):
        record = _case_record("xor-loop-01-pe-x86-64")
        replay = record["runtime_overlay_replay"]

        self.assertEqual(record["program"]["executable_format"], "Portable Executable (PE)")
        self.assertEqual(record["program"]["language_id"], "x86:LE:64:default")
        self.assertEqual(replay["overlay"]["address_matched_function_count"], 2)
        self.assertEqual(replay["overlay"]["executed_function_count"], 0)
        self.assertTrue(verify_runtime_overlay_replay_record(replay)["healthy"])
        self.assertTrue(verify_ghidra_e2e_case_record(record)["healthy"])

    def test_ssa_flow_gate_requires_linked_and_typed_branch_evidence(self):
        record = _case_record("xor-loop-01-elf-x86-64")

        self.assertEqual(record["schema_version"], "1.3")
        self.assertEqual(record["data_flow"]["identity_status"], "ssa")
        self.assertGreater(record["data_flow"]["linked_use_count"], 0)
        self.assertGreater(record["data_flow"]["typed_branch_constraint_count"], 0)
        self.assertGreater(record["data_flow"]["constant_folding"]["value_count"], 0)
        self.assertTrue(verify_ghidra_e2e_case_record(record)["boundary"]["constant_evidence_verified"])
        result = _synthetic_result()
        result["functions"][1]["pcode"][0]["output"]["id"] = "legacy-register"

        failed = _validate("xor-loop-01-elf-x86-64", result)

        self.assertEqual(failed["status"], "failed")
        self.assertTrue(any("SSA" in issue for issue in failed["issues"]))

    def test_b23_record_is_readable_without_claiming_ssa_verification(self):
        record = _case_record("xor-loop-01-elf-x86-64")
        record["schema_version"] = "1.1"
        del record["data_flow"]
        record.pop("record_digest")
        record["record_digest"] = hashlib.sha256(json.dumps(
            record, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode()).hexdigest()

        verification = verify_ghidra_e2e_case_record(record)

        self.assertTrue(verification["healthy"])
        self.assertFalse(verification["boundary"]["ssa_evidence_verified"])

    def test_b25_record_is_readable_without_claiming_constant_evidence(self):
        record = _case_record("xor-loop-01-elf-x86-64")
        record["schema_version"] = "1.2"
        del record["data_flow"]["constant_folding"]
        record.pop("record_digest")
        record["record_digest"] = hashlib.sha256(json.dumps(
            record, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode()).hexdigest()
        verification = verify_ghidra_e2e_case_record(record)
        self.assertTrue(verification["healthy"])
        self.assertTrue(verification["boundary"]["ssa_evidence_verified"])
        self.assertFalse(verification["boundary"]["constant_evidence_verified"])

    def test_constant_summary_cannot_invent_known_results_or_read_memory(self):
        for change in ({"constant_count": 1000}, {"memory_read": True}, {"unknown_count": True}):
            record = _case_record("xor-loop-01-elf-x86-64")
            record["data_flow"]["constant_folding"].update(change)
            record.pop("record_digest")
            record["record_digest"] = hashlib.sha256(json.dumps(
                record, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
            ).encode()).hexdigest()
            self.assertFalse(verify_ghidra_e2e_case_record(record)["healthy"])

    def test_unreviewed_archive_digest_is_rejected_before_analysis_record(self):
        with self.assertRaisesRegex(ValueError, "reviewed E2E baseline"):
            validate_ghidra_e2e_result(
                "xor-loop-01-elf-x86-64",
                _synthetic_result(),
                target_sha256=TARGET_DIGEST,
                compiler="gcc 13.3.0",
                ghidra_release="Ghidra_12.0.4_build",
                ghidra_archive_sha256="0" * 64,
                expected_version_prefix="Ghidra 12.0.4",
            )

    def test_suite_record_requires_all_cases_and_verifies_without_rerun(self):
        records = [_case_record(case.case_id) for case in built_in_ghidra_e2e_cases()]
        suite = build_ghidra_e2e_suite_record(
            records,
            ghidra_release="Ghidra_12.0.4_build",
            ghidra_archive_sha256=ARCHIVE_DIGEST,
        )
        verification = verify_ghidra_e2e_suite_record(suite)

        self.assertEqual(suite["status"], "passed")
        self.assertEqual(suite["passed_case_count"], 6)
        self.assertEqual(suite["boundary"]["windows_pe_case_count"], 3)
        self.assertTrue(verification["healthy"])
        self.assertFalse(verification["boundary"]["ghidra_executed"])

    def test_record_tampering_and_existing_destination_are_rejected(self):
        records = [_case_record(case.case_id) for case in built_in_ghidra_e2e_cases()]
        suite = build_ghidra_e2e_suite_record(
            records,
            ghidra_release="Ghidra_12.0.4_build",
            ghidra_archive_sha256=ARCHIVE_DIGEST,
        )
        tampered = copy.deepcopy(suite)
        tampered["case_records"][0]["metrics"]["pcode_count"] = 0

        self.assertFalse(verify_ghidra_e2e_suite_record(tampered)["healthy"])
        with TemporaryDirectory() as directory:
            path = Path(directory) / "ghidra-e2e.json"
            write_ghidra_e2e_record(path, suite)
            loaded = load_ghidra_e2e_record(path)
            self.assertEqual(loaded, suite)
            with self.assertRaises(ValueError):
                write_ghidra_e2e_record(path, suite)

    def test_regular_file_digest_is_exact(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.bin"
            path.write_bytes(b"safe-static-fixture")

            self.assertEqual(
                sha256_regular_file(path),
                hashlib.sha256(b"safe-static-fixture").hexdigest(),
            )

    def test_source_digest_normalizes_windows_newlines(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.c"
            path.write_bytes(b"line one\r\nline two\r\n")

            self.assertEqual(
                sha256_utf8_source_file(path),
                hashlib.sha256(b"line one\nline two\n").hexdigest(),
            )


def _case_record(case_id):
    return _validate(case_id, _synthetic_result(pe="-pe-" in case_id))


def _validate(case_id, result):
    replay = _runtime_overlay_replay(result) if "-pe-" in case_id else None
    return validate_ghidra_e2e_result(
        case_id,
        result,
        target_sha256=TARGET_DIGEST,
        compiler="gcc 13.3.0",
        ghidra_release="Ghidra_12.0.4_build",
        ghidra_archive_sha256=ARCHIVE_DIGEST,
        expected_version_prefix="Ghidra 12.0.4",
        runtime_overlay_replay=replay,
    )


def _synthetic_result(*, pe=False):
    image_base = 0x140000000 if pe else 0x400000
    main_address = image_base + 0x1000
    check_address = image_base + 0x1100
    main = {
        "address": main_address,
        "end": main_address + 0x20,
        "name": "main",
        "signature": "int main(int argc, char **argv)",
        "calling_convention": "unknown",
        "status": "success",
        "code": "return check(argv[1]);",
        "error": "",
        "parameters": [
            {"name": "argc", "type": "int", "length": 4, "parameter": True}
        ],
        "locals": [],
        "stack_frame": {"frame_size": 32, "grows_negative": True},
        "instructions": [
            {
                "address": main_address,
                "size": 5,
                "bytes_hex": "e8fb000000",
                "mnemonic": "CALL",
                "flow": "call",
                "flows": [check_address],
                "target_address": check_address,
            }
        ],
        "references": [
            {
                "source": main_address,
                "target": check_address,
                "type": "UNCONDITIONAL_CALL",
                "call": True,
            }
        ],
        "callers": [],
        "callees": [{"name": "check", "address": check_address}],
        "pcode": [
            {"address": main_address, "mnemonic": "CALL", "inputs": []}
        ],
        "decompiler_lines": [
            {
                "line": 1,
                "text": "return check(argv[1]);",
                "tokens": [
                    {
                        "text": "check",
                        "min_address": main_address,
                        "max_address": main_address + 4,
                    }
                ],
            }
        ],
        "jump_tables": [],
        "rich_truncated": False,
    }
    check = {
        "address": check_address,
        "end": check_address + 0x30,
        "name": "check",
        "signature": "int check(char *input)",
        "calling_convention": "unknown",
        "status": "success",
        "code": "return input[0] == 'T';",
        "error": "",
        "parameters": [
            {"name": "input", "type": "char *", "length": 8, "parameter": True}
        ],
        "locals": [{"name": "i", "type": "size_t", "length": 8}],
        "stack_frame": {"frame_size": 32, "grows_negative": True},
        "instructions": [
            {
                "address": check_address,
                "size": 3,
                "bytes_hex": "4889f8",
                "mnemonic": "MOV",
                "flow": "",
                "flows": [],
            }
        ],
        "references": [
            {
                "source": check_address,
                "target": image_base + 0x2000,
                "type": "READ",
                "data": True,
            }
        ],
        "callers": [{"name": "main", "address": main_address}],
        "callees": [],
        "pcode": _ssa_check_pcode(check_address),
        "decompiler_lines": [
            {
                "line": 1,
                "text": "return input[0] == 'T';",
                "tokens": [
                    {
                        "text": "input",
                        "min_address": check_address,
                        "max_address": check_address + 2,
                    }
                ],
            }
        ],
        "jump_tables": [],
        "rich_truncated": False,
    }
    return {
        "schema_version": "2.0",
        "backend": "ghidra-headless",
        "status": "success",
        "backend_version": "Ghidra 12.0.4 PUBLIC",
        "program_name": "crackme.exe" if pe else "crackme",
        "executable_format": (
            "Portable Executable (PE)"
            if pe
            else "Executable and Linking Format (ELF)"
        ),
        "language_id": "x86:LE:64:default",
        "compiler_spec_id": "windows" if pe else "gcc",
        "image_base": image_base,
        "minimum_address": image_base,
        "maximum_address": image_base + 0x2FFF,
        "exit_code": 0,
        "function_count": 2,
        "decompiled_count": 2,
        "failed_count": 0,
        "rich_truncated_count": 0,
        "truncated": False,
        "functions": [main, check],
    }


def _ssa_check_pcode(address):
    input_value = {
        "id": "ssa:1", "size": 1, "space": "register", "offset": "0x0",
        "storage_id": "(register, 0x0, 1)", "input": True, "defining_op": None,
        "name": "input_byte",
    }
    condition = {
        "id": "ssa:2", "size": 1, "space": "unique", "offset": "0x100",
        "storage_id": "(unique, 0x100, 1)", "input": False, "defining_op": "compare",
    }
    return [
        {
            "id": "compare", "address": address, "mnemonic": "INT_EQUAL",
            "output": condition, "inputs": [input_value, {"id": "constant", "constant": True, "offset": "0x54", "size": 1}],
        },
        {
            "id": "branch", "address": address + 1, "mnemonic": "CBRANCH", "output": None,
            "inputs": [{"id": "destination", "constant": True, "offset": hex(address + 2), "size": 8}, condition],
        },
    ]


def _runtime_overlay_replay(result):
    image_base = result["image_base"]
    runtime_base = 0x7FF600000000
    events = [
        {
            "timestamp": "replay-0",
            "category": "module",
            "action": "module_loaded",
            "source": "vm-agent-etw",
            "module_base": runtime_base,
            "module_size": 0x10000,
            "module_sha256": TARGET_DIGEST,
            "fields": {},
        }
    ]
    for index, function in enumerate(result["functions"], start=1):
        events.append(
            {
                "timestamp": f"replay-{index}",
                "category": "trace",
                "action": "function_entered",
                "source": "vm-agent-etw",
                "instruction_pointer": runtime_base
                + (function["address"] - image_base),
                "module_base": runtime_base,
                "module_size": 0x10000,
                "module_sha256": TARGET_DIGEST,
                "fields": {},
            }
        )
    primary = {
        "target_sha256": TARGET_DIGEST,
        "disassembly": {"image_base": image_base, "instructions": []},
        "decompilation": result,
        "dynamic_analysis": {
            "backend": "vm-agent-etw",
            "capture_mode": "replay",
            "status": "completed",
            "target_sha256": TARGET_DIGEST,
            "events": events,
        },
    }
    return build_runtime_overlay_replay_record(
        primary,
        build_reverse_workspace(primary),
    )


if __name__ == "__main__":
    unittest.main()
