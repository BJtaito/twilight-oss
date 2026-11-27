from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from twilight.binary_fuzz import (
    ExeFuzzError,
    ExeFuzzSpec,
    find_input_candidates,
    generate_exe_fuzz_plan,
    parse_rva,
    write_exe_fuzz_plan,
)
from twilight.cli import main

IMAGE_BASE = 0x140000000
LOADER, PARSER, OTHER = IMAGE_BASE + 0x1000, IMAGE_BASE + 0x1100, IMAGE_BASE + 0x1200


def _primary():
    """Static analysis of a loader that opens and reads a file, and a reader."""
    calls = [
        (LOADER + 0x4, IMAGE_BASE + 0x2000), (LOADER + 0xA, IMAGE_BASE + 0x2008),
        (LOADER + 0x10, IMAGE_BASE + 0x2010), (PARSER + 0x4, IMAGE_BASE + 0x2008),
    ]
    symbols = {
        IMAGE_BASE + 0x2000: "KERNEL32.dll!CreateFileW",
        IMAGE_BASE + 0x2008: "KERNEL32.dll!ReadFile",
        IMAGE_BASE + 0x2010: "KERNEL32.dll!GetFileSizeEx",
    }
    instructions = [
        {"address": source, "size": 6, "mnemonic": "call", "operands": "qword ptr [rip]",
         "flow": "call", "target_address": target, "target_kind": "rip-indirect-slot"}
        for source, target in calls
    ] + [{"address": OTHER, "size": 1, "mnemonic": "ret", "flow": "return"}]
    return SimpleNamespace(
        target_path="C:/samples/viewer.exe",
        disassembly={"image_base": IMAGE_BASE, "entry_point": LOADER, "instructions": instructions},
        control_flow={"function_candidates": [
            {"address": LOADER, "end": LOADER + 0x20, "name": "load_document"},
            {"address": PARSER, "end": PARSER + 0x20, "name": f"sub_{PARSER:x}"},
            {"address": OTHER, "end": OTHER + 0x10, "name": f"sub_{OTHER:x}"},
        ]},
        cross_references={"records": [
            {"source": source, "target": target, "kind": "import", "symbol": symbols[target], "resolved": True}
            for source, target in calls
        ]},
        decompilation={"functions": []},
    )


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class InputCandidateTests(unittest.TestCase):
    def test_loader_ranks_above_a_plain_reader_and_others_are_skipped(self):
        from twilight.reverse_workspace import build_reverse_workspace

        functions = build_reverse_workspace(_primary()).functions
        candidates = find_input_candidates(functions, image_base=IMAGE_BASE)
        self.assertEqual([item.address for item in candidates], [LOADER, PARSER])
        loader = candidates[0]
        self.assertEqual(loader.rva, 0x1000)
        self.assertEqual(loader.apis, ("createfilew", "readfile", "getfilesizeex"))
        self.assertIn("파일을 열고 읽음 (로더 후보)", loader.reasons)
        self.assertIn("파일·매핑에서 읽음", candidates[1].reasons)

    def test_cli_lists_candidates_from_the_static_analysis(self):
        with patch("twilight.triage.analyze_file", return_value=_primary()):
            code, out, _ = _run(["fuzz", "exe-candidates", "viewer.exe", "--json"])
        self.assertEqual(code, 0)
        document = json.loads(out)
        self.assertEqual(document["candidates"][0]["rva"], 0x1000)
        self.assertEqual(document["candidates"][0]["name"], "load_document")


class ExeFuzzPlanTests(unittest.TestCase):
    def test_winafl_direct_plan_targets_the_rva(self):
        plan = generate_exe_fuzz_plan(ExeFuzzSpec("viewer.exe", target_offset=0x1270, nargs=2))
        self.assertEqual(plan.mode, "direct")
        self.assertIn("-target_module viewer.exe -target_offset 0x1270 -nargs 2", plan.fuzz_command)
        self.assertIn("-coverage_module viewer.exe", plan.fuzz_command)
        self.assertTrue(plan.fuzz_command.endswith("-- viewer.exe @@"))
        self.assertIn("drrun.exe -c winafl.dll -debug", plan.check_command)
        self.assertNotIn("@@", plan.check_command)
        self.assertIsNone(plan.harness_source)

    def test_jackalope_harness_plan_instruments_the_dll(self):
        plan = generate_exe_fuzz_plan(ExeFuzzSpec(
            "viewer.exe", engine="jackalope", dll="imgcodec.dll", dll_export="DecodeImage",
            export_input="buffer", architecture="x86",
        ))
        self.assertEqual(plan.mode, "dll-harness")
        self.assertIn("-instrument_module imgcodec.dll -target_module harness.exe -target_method fuzz_target",
                      plan.fuzz_command)
        self.assertIn('LoadLibraryA("imgcodec.dll")', plan.harness_source)
        self.assertIn('GetProcAddress(module, "DecodeImage")', plan.harness_source)
        self.assertIn("int result = target(data, size);", plan.harness_source)
        self.assertTrue(plan.check_command.startswith("litecov.exe"))
        self.assertIn("x86 Developer Command Prompt", plan.instructions())

    def test_invalid_specs_are_rejected(self):
        cases = [
            ExeFuzzSpec("viewer.exe"),
            ExeFuzzSpec("viewer.exe", target_offset=0x10, target_method="Parse"),
            ExeFuzzSpec("viewer", target_offset=0x10),
            ExeFuzzSpec("viewer.exe", target_offset=0x10, target_arguments=("input.bin",)),
            ExeFuzzSpec("viewer.exe", target_offset=0x10, call_convention="stdcall"),
            ExeFuzzSpec("viewer.exe", dll="codec.dll"),
            ExeFuzzSpec("viewer.exe", dll="codec.dll", dll_export="Decode", target_offset=0x10),
            ExeFuzzSpec("viewer.exe", dll='codec".dll', dll_export="Decode"),
            ExeFuzzSpec("viewer.exe", dll="codec.dll", dll_export="Decode(void)"),
        ]
        for spec in cases:
            with self.subTest(spec=spec), self.assertRaises(ExeFuzzError):
                generate_exe_fuzz_plan(spec)
        self.assertEqual(parse_rva("0x1270"), parse_rva("1270"))
        with self.assertRaises(ExeFuzzError):
            parse_rva("main")

    def test_plan_is_written_without_overwriting(self):
        plan = generate_exe_fuzz_plan(ExeFuzzSpec("viewer.exe", dll="codec.dll", dll_export="Decode"))
        with tempfile.TemporaryDirectory() as directory:
            written = write_exe_fuzz_plan(plan, Path(directory))
            self.assertEqual(sorted(path.name for path in written), ["FUZZ_PLAN.txt", "harness.c"])
            with self.assertRaisesRegex(ExeFuzzError, "already exists"):
                write_exe_fuzz_plan(plan, Path(directory))

    def test_cli_plan_json_and_errors(self):
        code, out, _ = _run(["fuzz", "exe-plan", "viewer.exe", "--target-offset", "0x1270",
                             "--engine", "jackalope", "--arg", "/open", "--arg", "@@", "--json"])
        self.assertEqual(code, 0)
        document = json.loads(out)
        self.assertTrue(document["fuzz_command"].endswith("-- viewer.exe /open @@"))
        self.assertEqual(document["written"], [])
        code, _, err = _run(["fuzz", "exe-plan", "viewer.exe"])
        self.assertEqual(code, 2)
        self.assertIn("target_offset", err)
