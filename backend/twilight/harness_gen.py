"""Generate a fuzzing harness and its build/run commands for a target.

The hardest step for someone new to fuzzing is writing the first harness and
getting the sanitizer build flags right. Given a target function and how it
consumes input, this produces a libFuzzer ``LLVMFuzzerTestOneInput`` harness
(the de-facto standard, which modern AFL++ also drives), the clang build command
with the chosen sanitizers, and a run command — plus notes on corpus and seeds.

This module only emits text; it never compiles or runs anything. The caller
builds and fuzzes under their own isolation and approval.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# How the fuzzer's byte buffer is turned into the target's argument(s).
INPUT_ADAPTERS = ("bytes", "cstring", "file", "fdp")
ENGINES = ("libfuzzer", "afl++")
_KNOWN_SANITIZERS = ("address", "undefined", "memory", "thread", "leak")
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class HarnessError(ValueError):
    """Raised when a harness specification is invalid."""


@dataclass(frozen=True, slots=True)
class FdpField:
    """One value drawn from the fuzz input via FuzzedDataProvider."""

    kind: str  # "int", "uint", "bool", "bytes", "string"
    name: str


@dataclass(frozen=True, slots=True)
class HarnessSpec:
    target_function: str
    headers: tuple[str, ...] = ()
    input_adapter: str = "bytes"
    language: str = "c"  # "c" or "cpp"
    engine: str = "libfuzzer"
    sanitizers: tuple[str, ...] = ("address", "undefined")
    fdp_fields: tuple[FdpField, ...] = ()


@dataclass(frozen=True, slots=True)
class HarnessArtifacts:
    harness_filename: str
    harness_source: str
    build_commands: tuple[str, ...]
    run_command: str
    notes: tuple[str, ...] = field(default_factory=tuple)


def _validate(spec: HarnessSpec) -> None:
    if not _IDENTIFIER.match(spec.target_function):
        raise HarnessError(f"target_function is not a C identifier: {spec.target_function!r}")
    if spec.input_adapter not in INPUT_ADAPTERS:
        raise HarnessError(f"input_adapter must be one of {INPUT_ADAPTERS}")
    if spec.engine not in ENGINES:
        raise HarnessError(f"engine must be one of {ENGINES}")
    if spec.language not in ("c", "cpp"):
        raise HarnessError("language must be 'c' or 'cpp'")
    for sanitizer in spec.sanitizers:
        if sanitizer not in _KNOWN_SANITIZERS:
            raise HarnessError(f"unknown sanitizer: {sanitizer}")
    if "memory" in spec.sanitizers and "address" in spec.sanitizers:
        raise HarnessError("MemorySanitizer and AddressSanitizer cannot be combined")
    if spec.input_adapter == "fdp":
        if spec.language != "cpp":
            raise HarnessError("the 'fdp' adapter requires language 'cpp'")
        if not spec.fdp_fields:
            raise HarnessError("the 'fdp' adapter requires at least one fdp field")
        for item in spec.fdp_fields:
            if not _IDENTIFIER.match(item.name):
                raise HarnessError(f"fdp field name is not an identifier: {item.name!r}")
            if item.kind not in ("int", "uint", "bool", "bytes", "string"):
                raise HarnessError(f"unknown fdp field kind: {item.kind!r}")
    for header in spec.headers:
        # Headers are emitted verbatim into an #include, so keep them to a path.
        if '"' in header or "\n" in header or ">" in header or "<" in header:
            raise HarnessError(f"invalid header name: {header!r}")


def _includes(spec: HarnessSpec) -> str:
    lines = []
    if spec.input_adapter == "file":
        # Must precede every CRT header, the target's included: the MSVC CRT
        # marks fopen deprecated, which -Werror builds reject. Guarded because
        # Windows builds often pass it on the command line already.
        lines += [
            "#if defined(_WIN32) && !defined(_CRT_SECURE_NO_WARNINGS)",
            "#define _CRT_SECURE_NO_WARNINGS",
            "#endif",
        ]
    lines += ["#include <stdint.h>", "#include <stddef.h>"]
    if spec.input_adapter in ("cstring", "file"):
        lines.append("#include <stdlib.h>")
        lines.append("#include <string.h>")
    if spec.input_adapter == "file":
        lines.append("#include <stdio.h>")
    if spec.input_adapter == "fdp":
        lines.append("#include <fuzzer/FuzzedDataProvider.h>")
    for header in spec.headers:
        lines.append(f'#include "{header}"')
    if spec.input_adapter == "file":
        # The temp-file API is Win32 on Windows and POSIX elsewhere. It comes
        # after the target's headers so the lean windows.h settings cannot
        # hide declarations a target header expects from a full windows.h.
        lines += [
            "#ifdef _WIN32",
            "#ifndef WIN32_LEAN_AND_MEAN",
            "#define WIN32_LEAN_AND_MEAN",
            "#endif",
            "#ifndef NOMINMAX",
            "#define NOMINMAX",
            "#endif",
            "#include <windows.h>",
            "#else",
            "#include <unistd.h>",
            "#endif",
        ]
    return "\n".join(lines)


_FDP_CALLS = {
    "int": "ConsumeIntegral<int>()",
    "uint": "ConsumeIntegral<unsigned>()",
    "bool": "ConsumeBool()",
    "string": "ConsumeRandomLengthString()",
    "bytes": "ConsumeRemainingBytes<uint8_t>()",
}


def _body(spec: HarnessSpec) -> str:
    target = spec.target_function
    if spec.input_adapter == "bytes":
        return f"    {target}(data, size);"
    if spec.input_adapter == "cstring":
        return (
            "    char *input = (char *)malloc(size + 1);\n"
            "    if (input == NULL) return 0;\n"
            "    memcpy(input, data, size);\n"
            "    input[size] = '\\0';\n"
            f"    {target}(input);\n"
            "    free(input);"
        )
    if spec.input_adapter == "file":
        # Both branches create a uniquely named file atomically
        # (GetTempFileNameA / mkstemp), so concurrent runs cannot collide.
        return (
            "#ifdef _WIN32\n"
            "    char directory[MAX_PATH];\n"
            "    char path[MAX_PATH];\n"
            "    DWORD length = GetTempPathA(MAX_PATH, directory);\n"
            "    if (length == 0 || length >= MAX_PATH) return 0;\n"
            '    if (GetTempFileNameA(directory, "twf", 0, path) == 0) return 0;\n'
            '    FILE *file = fopen(path, "wb");\n'
            "    if (file == NULL) { DeleteFileA(path); return 0; }\n"
            "    if (fwrite(data, 1, size, file) != size) { fclose(file); DeleteFileA(path); return 0; }\n"
            "    fclose(file);\n"
            f"    {target}(path);\n"
            "    DeleteFileA(path);\n"
            "#else\n"
            '    char path[] = "/tmp/twilight-fuzz-XXXXXX";\n'
            "    int fd = mkstemp(path);\n"
            "    if (fd < 0) return 0;\n"
            "    if (write(fd, data, size) != (ssize_t)size) { close(fd); unlink(path); return 0; }\n"
            "    close(fd);\n"
            f"    {target}(path);\n"
            "    unlink(path);\n"
            "#endif"
        )
    # fdp
    lines = ["    FuzzedDataProvider provider(data, size);"]
    call_args = []
    for item in spec.fdp_fields:
        lines.append(f"    auto {item.name} = provider.{_FDP_CALLS[item.kind]};")
        call_args.append(item.name)
    lines.append(f"    {target}({', '.join(call_args)});")
    return "\n".join(lines)


def _harness_source(spec: HarnessSpec) -> str:
    entry_qualifier = 'extern "C" ' if spec.language == "cpp" else ""
    return (
        f"{_includes(spec)}\n\n"
        "/* Fuzzing harness generated by Twilight. Replace the target call below\n"
        "   if the real entry point differs. The harness is run once per input. */\n"
        f"{entry_qualifier}int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{\n"
        f"{_body(spec)}\n"
        "    return 0;\n"
        "}\n"
    )


def _compiler(spec: HarnessSpec, engine: str) -> str:
    if engine == "afl++":
        return "afl-clang-fast++" if spec.language == "cpp" else "afl-clang-fast"
    return "clang++" if spec.language == "cpp" else "clang"


def generate_harness(spec: HarnessSpec) -> HarnessArtifacts:
    """Produce a harness and its build/run commands for the given target."""

    _validate(spec)
    filename = "harness.cc" if spec.language == "cpp" else "harness.c"
    source = _harness_source(spec)
    sanitizer_list = ",".join(spec.sanitizers)

    compiler = _compiler(spec, spec.engine)
    if spec.engine == "libfuzzer":
        # libFuzzer links its own driver via -fsanitize=fuzzer.
        instrumentation = f"-fsanitize=fuzzer,{sanitizer_list}" if sanitizer_list else "-fsanitize=fuzzer"
        build = f"{compiler} -g -O1 {instrumentation} {filename} your_target.c -o fuzz_target"
        run = "./fuzz_target -max_len=4096 corpus/"
        engine_notes = (
            "libFuzzer is in-process and coverage-guided; it links its own main().",
            "Point the last build argument at the source/object that defines the target.",
        )
    else:
        # AFL++ drives the same libFuzzer harness through its bundled driver.
        san = f"-fsanitize={sanitizer_list} " if sanitizer_list else ""
        build = (
            f"{compiler} -g -O1 {san}{filename} your_target.c "
            "$(afl-config --libdir 2>/dev/null)/libAFLDriver.a -o fuzz_target"
        )
        run = "afl-fuzz -i corpus/ -o findings/ -- ./fuzz_target"
        engine_notes = (
            "AFL++ reuses this libFuzzer harness via its aflpp driver (libAFLDriver.a).",
            "Set AFL_USE_ASAN=1 before building if you prefer AFL++ to add ASan itself.",
        )

    notes = (
        "Seed corpus: put a few small, valid sample inputs in corpus/ before running.",
        "A good seed and a dictionary (-dict=) reach deep code far faster than empty starts.",
        "Build the target and harness with the SAME sanitizers so crashes are detected.",
        "Run the build and the fuzzer inside an isolated environment you control.",
        *engine_notes,
    )
    return HarnessArtifacts(
        harness_filename=filename,
        harness_source=source,
        build_commands=(build,),
        run_command=run,
        notes=notes,
    )


def parse_fdp_fields(values: list[str] | tuple[str, ...]) -> tuple[FdpField, ...]:
    """Parse ``kind:name`` items (``int:size``) for the ``fdp`` adapter."""

    fields = []
    for value in values:
        kind, separator, name = value.strip().partition(":")
        if not separator:
            raise HarnessError(f"fdp field must look like kind:name, not {value!r}")
        fields.append(FdpField(kind.strip(), name.strip()))
    return tuple(fields)


def build_instructions(artifacts: HarnessArtifacts) -> str:
    """The build/run commands and notes as a plain text file body."""

    lines = ["# Build", *artifacts.build_commands, "", "# Run", artifacts.run_command, "", "# Notes"]
    lines += [f"- {note}" for note in artifacts.notes]
    return "\n".join(lines) + "\n"


def write_harness_files(artifacts: HarnessArtifacts, directory) -> tuple[object, object]:
    """Write the harness and BUILD.txt into ``directory`` without overwriting files."""

    from pathlib import Path

    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    harness = root / artifacts.harness_filename
    instructions = root / "BUILD.txt"
    for path in (harness, instructions):
        if path.exists() or path.is_symlink():
            raise HarnessError(f"{path.name} already exists in the selected folder.")
    with harness.open("x", encoding="utf-8", newline="\n") as output:
        output.write(artifacts.harness_source)
    with instructions.open("x", encoding="utf-8", newline="\n") as output:
        output.write(build_instructions(artifacts))
    return harness, instructions
