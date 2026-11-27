"""Prepare coverage-guided fuzzing of a Windows EXE or DLL without its source.

Two pieces of help, both text only:

* ``find_input_candidates`` ranks functions that open or read files, using the
  static reverse workspace, so the analyst knows where to start reversing.
* ``generate_exe_fuzz_plan`` writes the WinAFL (DynamoRIO) or Jackalope
  (TinyInst) command lines for a chosen target function, plus, for a DLL
  export, a small loader harness in C.

Nothing here starts a process. WinAFL and Jackalope instrument the target at
run time; the analyst runs them in an isolated VM with a target they may test.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

ENGINES = ("winafl", "jackalope")
ARCHITECTURES = ("x64", "x86")
# The default (unset) is cdecl on x86 and ms64 on x64, as in WinAFL and TinyInst.
CALL_CONVENTIONS = ("ms64", "stdcall", "fastcall", "thiscall")
EXPORT_INPUTS = ("path", "buffer")

_OPEN_APIS = frozenset({
    "createfilea", "createfilew", "createfile2", "openfile", "fopen", "_wfopen", "fopen_s",
    "_wfopen_s", "_open", "_wopen", "_sopen_s", "_wsopen_s",
})
_READ_APIS = frozenset({
    "readfile", "readfileex", "fread", "_read", "fgets", "fgetws", "mapviewoffile",
    "mapviewoffileex", "createfilemappinga", "createfilemappingw",
})
_SIZE_APIS = frozenset({"getfilesize", "getfilesizeex", "fseek", "_fseeki64", "ftell", "_ftelli64"})
_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_@?$]{0,255}$")
_MODULE = re.compile(r"^[^\\/:*?\"<>|\r\n]{1,255}\.(?:exe|dll)$", re.IGNORECASE)


class ExeFuzzError(ValueError):
    """A plan or candidate request is invalid."""


@dataclass(frozen=True, slots=True)
class InputCandidate:
    address: int
    rva: int
    name: str
    score: int
    apis: tuple[str, ...]
    callers: int
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _api_name(symbol: str) -> str:
    return symbol.rsplit("!", 1)[-1].casefold()


def find_input_candidates(
    functions: Iterable[Any], *, image_base: int, limit: int = 20,
) -> tuple[InputCandidate, ...]:
    """Rank reverse-workspace functions that call file input APIs directly.

    A function that both opens and reads a file is usually the loader; the
    parser it hands the bytes to is often one of its callees, so the result is
    a starting point for reversing, not a verdict.
    """

    if not 1 <= limit <= 200:
        raise ExeFuzzError("limit must be from 1 to 200")
    candidates = []
    for function in functions:
        apis = sorted({
            _api_name(str(item.get("symbol", "")))
            for item in function.references
            if item.get("resolved") and "!" in str(item.get("symbol", ""))
        })
        opened = [api for api in apis if api in _OPEN_APIS]
        read = [api for api in apis if api in _READ_APIS]
        sized = [api for api in apis if api in _SIZE_APIS]
        if not (opened or read):
            continue
        score = 3 * bool(opened) + 3 * bool(read) + bool(sized) + min(int(function.callers), 3)
        reasons = []
        if opened and read:
            reasons.append("파일을 열고 읽음 (로더 후보)")
        elif read:
            reasons.append("파일·매핑에서 읽음")
        else:
            reasons.append("파일을 엶")
        if sized:
            reasons.append("파일 크기·위치 확인")
        if function.callers:
            reasons.append(f"호출하는 함수 {function.callers}개")
        candidates.append(InputCandidate(
            int(function.address),
            int(function.address) - int(image_base),
            str(function.display_name),
            score,
            tuple(opened + read + sized),
            int(function.callers),
            tuple(reasons),
        ))
    candidates.sort(key=lambda item: (-item.score, item.address))
    return tuple(candidates[:limit])


@dataclass(frozen=True, slots=True)
class ExeFuzzSpec:
    """What to fuzz. Set ``target_offset`` (an RVA) or ``target_method``.

    ``dll`` with ``dll_export`` switches to harness mode: Twilight writes a
    loader EXE whose ``fuzz_target`` function calls the export, and the fuzzer
    instruments the DLL.
    """

    target_module: str
    target_offset: int | None = None
    target_method: str | None = None
    engine: str = "winafl"
    architecture: str = "x64"
    nargs: int = 1
    call_convention: str | None = None
    coverage_modules: tuple[str, ...] = ()
    target_arguments: tuple[str, ...] = ("@@",)
    timeout_ms: int = 10_000
    iterations: int = 5_000
    dll: str | None = None
    dll_export: str | None = None
    export_input: str = "path"


@dataclass(frozen=True, slots=True)
class ExeFuzzPlan:
    engine: str
    mode: str
    harness_filename: str | None
    harness_source: str | None
    harness_build: str | None
    check_command: str
    fuzz_command: str
    notes: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {"schema_version": 1, **asdict(self)}

    def instructions(self) -> str:
        lines = []
        if self.harness_build:
            lines += ["# Build the loader harness (Developer Command Prompt)", self.harness_build, ""]
        lines += [
            "# 1. Check that the target function is reached and returns (run once, inspect the log)",
            self.check_command, "",
            "# 2. Fuzz", self.fuzz_command, "", "# Notes",
        ]
        lines += [f"- {note}" for note in self.notes]
        return "\n".join(lines) + "\n"


def _validate(spec: ExeFuzzSpec) -> None:
    if spec.engine not in ENGINES:
        raise ExeFuzzError(f"engine must be one of {ENGINES}")
    if spec.architecture not in ARCHITECTURES:
        raise ExeFuzzError(f"architecture must be one of {ARCHITECTURES}")
    harness = spec.dll is not None or spec.dll_export is not None
    if harness:
        if not (spec.dll and spec.dll_export):
            raise ExeFuzzError("harness mode needs both a DLL and its export name")
        if not _MODULE.match(spec.dll) or not spec.dll.casefold().endswith(".dll"):
            raise ExeFuzzError(f"invalid DLL name: {spec.dll!r}")
        if not _IDENTIFIER.match(spec.dll_export):
            raise ExeFuzzError(f"invalid export name: {spec.dll_export!r}")
        if spec.export_input not in EXPORT_INPUTS:
            raise ExeFuzzError(f"export_input must be one of {EXPORT_INPUTS}")
        if spec.target_offset is not None or spec.target_method is not None:
            raise ExeFuzzError("harness mode targets the generated fuzz_target; omit offset and method")
    else:
        if (spec.target_offset is None) == (spec.target_method is None):
            raise ExeFuzzError("set exactly one of target_offset (RVA) or target_method")
        if spec.target_offset is not None and not 0 < spec.target_offset < 1 << 32:
            raise ExeFuzzError("target_offset must be a positive RVA below 4 GiB")
        if spec.target_method is not None and not _IDENTIFIER.match(spec.target_method):
            raise ExeFuzzError(f"invalid target method: {spec.target_method!r}")
        if not 1 <= spec.nargs <= 16:
            raise ExeFuzzError("nargs must be from 1 to 16")
    if not _MODULE.match(spec.target_module):
        raise ExeFuzzError(f"target module must be an .exe or .dll file name: {spec.target_module!r}")
    for module in spec.coverage_modules:
        if not _MODULE.match(module):
            raise ExeFuzzError(f"invalid coverage module: {module!r}")
    if spec.call_convention is not None and spec.call_convention not in CALL_CONVENTIONS:
        raise ExeFuzzError(f"call_convention must be one of {CALL_CONVENTIONS}")
    if spec.architecture == "x64" and spec.call_convention not in (None, "ms64"):
        raise ExeFuzzError("x64 targets use the ms64 calling convention")
    if "@@" not in spec.target_arguments:
        raise ExeFuzzError("target arguments must contain @@ where the input file path goes")
    for argument in spec.target_arguments:
        if not argument or any(char in argument for char in '"\r\n'):
            raise ExeFuzzError(f"invalid target argument: {argument!r}")
    if not 100 <= spec.timeout_ms <= 600_000:
        raise ExeFuzzError("timeout_ms must be from 100 to 600000")
    if not 1 <= spec.iterations <= 1_000_000:
        raise ExeFuzzError("iterations must be from 1 to 1000000")


def _quote(argument: str) -> str:
    return f'"{argument}"' if " " in argument else argument


def _harness_source(spec: ExeFuzzSpec) -> str:
    dll, export = spec.dll, spec.dll_export
    if spec.export_input == "path":
        typedef = "typedef int (__cdecl *target_fn)(const char *path);"
        call = "    return target(path);"
        prologue = ""
    else:
        typedef = "typedef int (__cdecl *target_fn)(const unsigned char *data, size_t size);"
        prologue = (
            "    FILE *file = fopen(path, \"rb\");\n"
            "    if (file == NULL) return 0;\n"
            "    unsigned char *data = (unsigned char *)malloc(MAX_INPUT);\n"
            "    if (data == NULL) { fclose(file); return 0; }\n"
            "    size_t size = fread(data, 1, MAX_INPUT, file);\n"
            "    fclose(file);\n"
        )
        call = "    int result = target(data, size);\n    free(data);\n    return result;"
    return (
        "#define _CRT_SECURE_NO_WARNINGS\n"
        "#define WIN32_LEAN_AND_MEAN\n"
        "#include <windows.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n\n"
        "/* Loader harness generated by Twilight. Check the export's real prototype\n"
        "   in your disassembly and fix target_fn before fuzzing. The fuzzer calls\n"
        "   fuzz_target() repeatedly in one process, so it must not leak or exit. */\n"
        f"#define MAX_INPUT (1024 * 1024)\n{typedef}\n\n"
        "static target_fn target;\n\n"
        "__declspec(dllexport) __declspec(noinline) int fuzz_target(const char *path) {\n"
        f"{prologue}{call}\n"
        "}\n\n"
        "int main(int argc, char **argv) {\n"
        "    if (argc < 2) { fprintf(stderr, \"usage: harness.exe <input file>\\n\"); return 2; }\n"
        f"    HMODULE module = LoadLibraryA(\"{dll}\");\n"
        f"    if (module == NULL) {{ fprintf(stderr, \"cannot load {dll}\\n\"); return 1; }}\n"
        f"    target = (target_fn)GetProcAddress(module, \"{export}\");\n"
        f"    if (target == NULL) {{ fprintf(stderr, \"{export} not exported\\n\"); return 1; }}\n"
        "    return fuzz_target(argv[1]);\n"
        "}\n"
    )


def generate_exe_fuzz_plan(spec: ExeFuzzSpec) -> ExeFuzzPlan:
    """Command lines (and a loader harness in harness mode) for the chosen target."""

    _validate(spec)
    harness = spec.dll is not None
    if harness:
        module, method, offset, nargs = "harness.exe", "fuzz_target", None, 1
        coverage = spec.coverage_modules or (spec.dll,)
        convention = None  # fuzz_target is cdecl, the default
        arguments = ("harness.exe", "@@")
    else:
        module, method, offset, nargs = spec.target_module, spec.target_method, spec.target_offset, spec.nargs
        coverage = spec.coverage_modules or (spec.target_module,)
        convention = spec.call_convention
        arguments = (spec.target_module, *spec.target_arguments)
    target = f"-target_method {method}" if method else f"-target_offset 0x{offset:x}"
    convention_option = f" -call_convention {convention}" if convention else ""
    command = " ".join(_quote(item) for item in arguments)
    dynamorio = "DynamoRIO\\bin64" if spec.architecture == "x64" else "DynamoRIO\\bin32"
    if spec.engine == "winafl":
        coverage_options = " ".join(f"-coverage_module {item}" for item in coverage)
        common = f"{coverage_options} -target_module {module} {target} -nargs {nargs}{convention_option}"
        check = (
            f"{dynamorio}\\drrun.exe -c winafl.dll -debug {common} -fuzz_iterations 10 -- "
            + command.replace("@@", "in\\sample.bin")
        )
        fuzz = (
            f"afl-fuzz.exe -i in -o out -D {dynamorio} -t {spec.timeout_ms}+ -- "
            f"{common} -fuzz_iterations {spec.iterations} -- {command}"
        )
        notes = (
            "Put a few small valid sample files in in\\ first; check that the -debug log reaches "
            "the target function and returns before fuzzing.",
            "-fuzz_iterations restarts the process periodically; lower it if state leaks between runs.",
        )
    else:
        coverage_options = " ".join(f"-instrument_module {item}" for item in coverage)
        common = (
            f"{coverage_options} -target_module {module} {target} -nargs {nargs}{convention_option} "
            f"-iterations {spec.iterations} -persist -loop -cmp_coverage"
        )
        # TinyInst's litecov runs the target loop a few times and reports coverage.
        check = (
            f"litecov.exe {coverage_options} -target_module {module} {target} -nargs {nargs}"
            f"{convention_option} -iterations 10 -persist -loop -- "
            + command.replace("@@", "in\\sample.bin")
        )
        fuzz = f"fuzzer.exe -in in -out out -t {spec.timeout_ms} -delivery file {common} -nthreads 1 -- {command}"
        notes = (
            "Put a few small valid sample files in in\\ first; litecov should report new coverage on each run.",
            "-persist -loop keeps the process alive between iterations; drop them if the target "
            "does not return cleanly.",
        )
    notes += (
        "Tool paths are relative; point them at your DynamoRIO, WinAFL or Jackalope install.",
        "Run only against software you are allowed to test, in an isolated VM.",
        "Feed crashes back with Fuzzing Workspace → 리포트 분류 or `twilight fuzz report-triage`.",
    )
    if harness:
        build = "cl /nologo /Zi /O1 harness.c"
        prompt = "x64" if spec.architecture == "x64" else "x86"
        notes = (
            f"Build in the {prompt} Developer Command Prompt so harness.exe matches the DLL's bitness.",
            *notes,
        )
        return ExeFuzzPlan(spec.engine, "dll-harness", "harness.c", _harness_source(spec), build,
                           check, fuzz, notes)
    return ExeFuzzPlan(spec.engine, "direct", None, None, None, check, fuzz, notes)


def write_exe_fuzz_plan(plan: ExeFuzzPlan, directory: Path) -> tuple[Path, ...]:
    """Write FUZZ_PLAN.txt (and harness.c) into ``directory`` without overwriting."""

    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    files = [(root / "FUZZ_PLAN.txt", plan.instructions())]
    if plan.harness_source:
        files.append((root / plan.harness_filename, plan.harness_source))
    for path, _ in files:
        if path.exists() or path.is_symlink():
            raise ExeFuzzError(f"{path.name} already exists in the selected folder.")
    for path, text in files:
        with path.open("x", encoding="utf-8", newline="\n") as output:
            output.write(text)
    return tuple(path for path, _ in files)


def parse_rva(text: str) -> int:
    try:
        return int(text.strip(), 16)  # accepts 1270 and 0x1270
    except ValueError as exc:
        raise ExeFuzzError(f"target offset must be a hexadecimal RVA, not {text!r}") from exc
