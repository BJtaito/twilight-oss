from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from twilight._afl_dictionaries import AFL_DICTIONARIES
from twilight.cli import main
from twilight.fuzz_dictionary import FuzzDictionaryError, compose_dictionary, preset_names
from twilight.harness_gen import HarnessError, generate_harness, HarnessSpec, write_harness_files


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class FuzzHarnessCliTests(unittest.TestCase):
    def test_json_harness_matches_the_generator(self):
        code, out, _ = _run([
            "fuzz", "harness", "parse_header", "--header", "parser.h",
            "--input-adapter", "cstring", "--sanitizer", "address", "--json",
        ])
        self.assertEqual(code, 0)
        document = json.loads(out)
        expected = generate_harness(HarnessSpec(
            "parse_header", headers=("parser.h",), input_adapter="cstring", sanitizers=("address",),
        ))
        self.assertEqual(document["harness_source"], expected.harness_source)
        self.assertEqual(document["build_commands"], list(expected.build_commands))
        self.assertEqual(document["written"], [])

    def test_output_dir_writes_harness_and_build_notes_without_overwriting(self):
        with tempfile.TemporaryDirectory() as directory:
            argv = ["fuzz", "harness", "load", "--input-adapter", "file", "--output-dir", directory]
            self.assertEqual(_run(argv)[0], 0)
            self.assertIn("load(path);", (Path(directory) / "harness.c").read_text(encoding="utf-8"))
            self.assertIn("-fsanitize=fuzzer", (Path(directory) / "BUILD.txt").read_text(encoding="utf-8"))
            code, _, err = _run(argv)
            self.assertEqual(code, 2)
            self.assertIn("already exists", err)

    def test_fdp_fields_and_invalid_input_are_reported(self):
        code, out, _ = _run([
            "fuzz", "harness", "decode", "--input-adapter", "fdp", "--language", "cpp",
            "--fdp-field", "int:size", "--fdp-field", "bytes:payload", "--json",
        ])
        self.assertEqual(code, 0)
        self.assertIn("decode(size, payload);", json.loads(out)["harness_source"])
        for argv in (
            ["fuzz", "harness", "bad name"],
            ["fuzz", "harness", "decode", "--input-adapter", "fdp", "--language", "cpp", "--fdp-field", "size"],
        ):
            with self.subTest(argv=argv):
                code, _, err = _run(argv)
                self.assertEqual(code, 2)
                self.assertIn("TWILIGHT error:", err)

    def test_write_refuses_an_existing_build_file(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "BUILD.txt").write_text("mine", encoding="utf-8")
            with self.assertRaisesRegex(HarnessError, "BUILD.txt already exists"):
                write_harness_files(generate_harness(HarnessSpec("f")), directory)
            self.assertFalse((Path(directory) / "harness.c").exists())


class FuzzDictionaryCliTests(unittest.TestCase):
    def test_presets_are_bundled_unmodified(self):
        self.assertIn("png", preset_names())
        self.assertEqual(len(preset_names()), len(AFL_DICTIONARIES))
        code, out, _ = _run(["fuzz", "dictionary", "--preset", "png"])
        self.assertEqual(code, 0)
        self.assertIn('header_png="\\x89PNG\\x0d\\x0a\\x1a\\x0a"', out)
        self.assertIn(AFL_DICTIONARIES["png"].strip(), out)

    def test_tokens_from_files_and_literals_are_merged_and_written_once(self):
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "sample.bin"
            sample.write_bytes(b"\x00\x01CONFIG_MAGIC\x00ab\x00\xffsecond-token\x00")
            output = Path(directory) / "out.dict"
            argv = ["fuzz", "dictionary", "--preset", "json", "--from-file", str(sample),
                    "--token", "CONFIG_MAGIC", "--token", "TAG", "--output", str(output)]
            code, out, _ = _run(argv)
            self.assertEqual(code, 0)
            text = output.read_text(encoding="utf-8")
            self.assertIn("json.dict", text)
            self.assertEqual(text.count('"CONFIG_MAGIC"'), 1)
            self.assertIn('"second-token"', text)
            self.assertNotIn('"ab"', text)  # shorter than the 4-byte file token minimum
            self.assertIn("entries", out)
            self.assertEqual(_run(argv)[0], 2)  # never overwrites

    def test_unknown_preset_and_empty_request_are_rejected(self):
        with self.assertRaisesRegex(FuzzDictionaryError, "Unknown dictionary preset"):
            compose_dictionary(presets=["nope"])
        with self.assertRaisesRegex(FuzzDictionaryError, "Choose a preset"):
            compose_dictionary()
        code, out, _ = _run(["fuzz", "dictionary", "--list-presets"])
        self.assertEqual((code, out.split()), (0, list(preset_names())))
