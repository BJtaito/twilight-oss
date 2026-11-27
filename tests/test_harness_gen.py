import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from twilight.harness_gen import (
    FdpField,
    HarnessError,
    HarnessSpec,
    generate_harness,
)

_CLANG = shutil.which("clang")

# Target declarations whose signature matches each adapter's generated call.
_TARGET_DECLS = {
    "bytes": "void foo(const uint8_t *d, size_t s);",
    "cstring": "void foo(char *s);",
    "file": "void foo(const char *p);",
}


def _compiles(artifacts, declaration: str) -> tuple[bool, str]:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "target.h").write_text(
            "#pragma once\n#include <stddef.h>\n#include <stdint.h>\n" + declaration + "\n"
        )
        (root / artifacts.harness_filename).write_text(artifacts.harness_source)
        result = subprocess.run(
            ["clang", "-fsyntax-only", "-Werror", "-I", str(root),
             str(root / artifacts.harness_filename)],
            capture_output=True, text=True,
        )
        return result.returncode == 0, result.stderr


class HarnessGenTests(unittest.TestCase):
    @unittest.skipIf(_CLANG is None, "clang not available")
    def test_generated_harnesses_compile(self):
        for adapter, declaration in _TARGET_DECLS.items():
            with self.subTest(adapter=adapter):
                artifacts = generate_harness(
                    HarnessSpec(
                        target_function="foo",
                        headers=("target.h",),
                        input_adapter=adapter,
                        language="c",
                    )
                )
                compiled, errors = _compiles(artifacts, declaration)
                self.assertTrue(compiled, errors)

    def test_file_adapter_builds_on_windows_and_posix(self):
        source = generate_harness(
            HarnessSpec(target_function="load", headers=("target.h",), input_adapter="file")
        ).harness_source
        # The CRT opt-out only takes effect ahead of every CRT header.
        self.assertLess(source.index("_CRT_SECURE_NO_WARNINGS"), source.index("#include"))
        # windows.h follows the target header so its lean settings cannot
        # hide declarations the target header relies on.
        self.assertLess(source.index('#include "target.h"'), source.index("#include <windows.h>"))
        self.assertIn("GetTempFileNameA(", source)
        self.assertIn("#include <unistd.h>", source)
        self.assertIn("mkstemp(path)", source)
        self.assertEqual(source.count("load(path);"), 2)

        other = generate_harness(HarnessSpec(target_function="load")).harness_source
        self.assertNotIn("windows.h", other)
        self.assertNotIn("_CRT_SECURE_NO_WARNINGS", other)

    def test_fdp_harness_shape_is_cpp_and_typed(self):
        artifacts = generate_harness(
            HarnessSpec(
                target_function="parse",
                headers=("target.h",),
                input_adapter="fdp",
                language="cpp",
                fdp_fields=(FdpField("uint", "flags"), FdpField("string", "name")),
            )
        )
        self.assertTrue(artifacts.harness_filename.endswith(".cc"))
        self.assertIn("#include <fuzzer/FuzzedDataProvider.h>", artifacts.harness_source)
        self.assertIn("ConsumeIntegral<unsigned>()", artifacts.harness_source)
        self.assertIn("ConsumeRandomLengthString()", artifacts.harness_source)
        self.assertIn("parse(flags, name);", artifacts.harness_source)

    def test_engine_selects_compiler_and_run_command(self):
        libfuzzer = generate_harness(HarnessSpec(target_function="foo", engine="libfuzzer"))
        self.assertIn("-fsanitize=fuzzer,address,undefined", libfuzzer.build_commands[0])
        self.assertTrue(libfuzzer.run_command.startswith("./fuzz_target"))

        afl = generate_harness(HarnessSpec(target_function="foo", engine="afl++"))
        self.assertIn("afl-clang-fast", afl.build_commands[0])
        self.assertIn("afl-fuzz", afl.run_command)

    def test_invalid_specifications_are_rejected(self):
        with self.assertRaises(HarnessError):
            generate_harness(HarnessSpec(target_function="2bad"))
        with self.assertRaises(HarnessError):
            generate_harness(
                HarnessSpec(target_function="f", input_adapter="fdp",
                            fdp_fields=(FdpField("int", "x"),))  # language defaults to c
            )
        with self.assertRaises(HarnessError):
            generate_harness(HarnessSpec(target_function="f", sanitizers=("address", "memory")))
        with self.assertRaises(HarnessError):
            generate_harness(HarnessSpec(target_function="f", sanitizers=("bogus",)))
        with self.assertRaises(HarnessError):
            generate_harness(HarnessSpec(target_function="f", headers=('a">evil',)))


if __name__ == "__main__":
    unittest.main()
