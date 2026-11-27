from __future__ import annotations

import ast
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, dataclass
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
from typing import Any, Mapping, Sequence


SOLVER_DRAFT_SCHEMA_VERSION = "1.0"
SOLVER_RESULT_SCHEMA_VERSION = "1.0"
MAX_SOLVER_CODE_CHARS = 32_000
MAX_SOLVER_EXPLANATION_CHARS = 4_000
MAX_SOLVER_TITLE_CHARS = 160
MAX_SOLVER_EVIDENCE_ADDRESSES = 128
MAX_SOLVER_OUTPUT_BYTES = 128 * 1024
MAX_SOLVER_TIMEOUT_SECONDS = 30
DEFAULT_SOLVER_TIMEOUT_SECONDS = 10
SOLVER_MEMORY_LIMIT_BYTES = 512 * 1024 * 1024

_ALLOWED_IMPORTS = frozenset(
    {
        "base64",
        "binascii",
        "collections",
        "functools",
        "hashlib",
        "itertools",
        "math",
        "re",
        "string",
        "struct",
        "z3",
        "zlib",
    }
)
_BLOCKED_CALLS = frozenset(
    {
        "breakpoint",
        "compile",
        "delattr",
        "dir",
        "eval",
        "exec",
        "exit",
        "getattr",
        "globals",
        "help",
        "input",
        "locals",
        "open",
        "quit",
        "setattr",
        "type",
        "vars",
        "__import__",
    }
)
_BLOCKED_ATTRIBUTES = frozenset(
    {
        "append_log",
        "Formatter",
        "format",
        "format_map",
        "get_field",
        "get_value",
        "format_field",
        "vformat",
        "from_file",
        "to_file",
        "open",
        "open_log",
        "parse_smt2_file",
        "parse_smtlib2_file",
        # Module-walk and introspection primitives. An allowed module such as
        # ``re`` transitively exposes other modules (``re.enum.sys.modules``),
        # so blocking ``_``-prefixed attributes is not enough: these concrete
        # public attribute names are the ones that reach ``os``/``sys`` or the
        # class hierarchy. See test_ctf_solver sandbox-escape regressions.
        "base",
        "bases",
        "builtins",
        "ctypes",
        "enum",
        "fdopen",
        "globals",
        "importlib",
        "loader",
        "modules",
        "mro",
        "origin",
        "os",
        "popen",
        "posix",
        "nt",
        "register",
        "spawn",
        "spec",
        "subclasses",
        "subprocess",
        "system",
        "sys",
        "vars",
    }
)
_BLOCKED_NODES = (
    ast.AsyncFunctionDef,
    ast.Await,
    ast.ClassDef,
    ast.Delete,
    ast.Global,
    ast.Nonlocal,
    ast.Yield,
    ast.YieldFrom,
)


@dataclass(frozen=True, slots=True)
class SolverDraft:
    title: str
    code: str
    explanation: str
    evidence_addresses: tuple[str, ...]
    requires_z3: bool
    digest: str

    def to_document(self) -> dict[str, object]:
        return {
            "document_type": "twilight-ctf-solver-draft",
            "schema_version": SOLVER_DRAFT_SCHEMA_VERSION,
            "title": self.title,
            "language": "python",
            "code": self.code,
            "explanation": self.explanation,
            "evidence_addresses": list(self.evidence_addresses),
            "requires_z3": self.requires_z3,
            "digest": self.digest,
            "boundary": {
                "model_generated": True,
                "draft_only": True,
                "executed": False,
                "approval_required_per_run": True,
            },
        }


def solver_tool_definition() -> dict[str, object]:
    return {
        "name": "propose_solver_draft",
        "description": (
            "Propose one review-only Python or Z3 solver draft. This stores code but "
            "never executes it. Use only when the user explicitly asks for a solver."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "title": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_SOLVER_TITLE_CHARS,
                },
                "code": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_SOLVER_CODE_CHARS,
                },
                "explanation": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": MAX_SOLVER_EXPLANATION_CHARS,
                },
                "evidence_addresses": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": MAX_SOLVER_EVIDENCE_ADDRESSES,
                    "items": {
                        "type": "string",
                        "pattern": "^0[xX][0-9a-fA-F]+$",
                    },
                },
                "requires_z3": {"type": "boolean"},
            },
            "required": [
                "title",
                "code",
                "explanation",
                "evidence_addresses",
                "requires_z3",
            ],
            "additionalProperties": False,
        },
    }


class SolverDraftCollector:
    def __init__(self) -> None:
        self.draft: SolverDraft | None = None

    def invoke(self, arguments: Mapping[str, object] | None) -> dict[str, object]:
        if self.draft is not None:
            return _draft_response(
                "draft_already_exists",
                result={"digest": self.draft.digest, "execution_started": False},
                error="only one Solver Draft can be proposed per Copilot session",
            )
        if not isinstance(arguments, Mapping):
            return _draft_response("invalid_request", error="arguments must be an object")
        allowed = {
            "title",
            "code",
            "explanation",
            "evidence_addresses",
            "requires_z3",
        }
        unknown = sorted(str(key) for key in arguments if key not in allowed)
        if unknown:
            return _draft_response(
                "invalid_request",
                error=f"unknown solver draft fields: {', '.join(unknown[:16])}",
            )
        try:
            draft = build_solver_draft(
                title=arguments.get("title"),
                code=arguments.get("code"),
                explanation=arguments.get("explanation"),
                evidence_addresses=arguments.get("evidence_addresses"),
                requires_z3=arguments.get("requires_z3"),
            )
        except (TypeError, ValueError) as exc:
            return _draft_response("invalid_request", error=str(exc))
        self.draft = draft
        return _draft_response(
            "draft_ready",
            result={
                "title": draft.title,
                "digest": draft.digest,
                "code_characters": len(draft.code),
                "evidence_addresses": list(draft.evidence_addresses),
                "requires_z3": draft.requires_z3,
                "execution_started": False,
            },
        )


def build_solver_draft(
    *,
    title: object,
    code: object,
    explanation: object,
    evidence_addresses: object,
    requires_z3: object,
) -> SolverDraft:
    normalized_title = _bounded_text(title, 1, MAX_SOLVER_TITLE_CHARS, "title")
    normalized_code = _bounded_text(code, 1, MAX_SOLVER_CODE_CHARS, "code")
    normalized_explanation = _bounded_text(
        explanation,
        1,
        MAX_SOLVER_EXPLANATION_CHARS,
        "explanation",
    )
    if not isinstance(requires_z3, bool):
        raise TypeError("requires_z3 must be a boolean")
    if not isinstance(evidence_addresses, (list, tuple)):
        raise TypeError("evidence_addresses must be an array")
    if not evidence_addresses:
        raise ValueError("at least one evidence address is required")
    if len(evidence_addresses) > MAX_SOLVER_EVIDENCE_ADDRESSES:
        raise ValueError(
            f"evidence_addresses cannot exceed {MAX_SOLVER_EVIDENCE_ADDRESSES} items"
        )
    normalized_addresses: list[str] = []
    for value in evidence_addresses:
        if not isinstance(value, str) or not value.lower().startswith("0x"):
            raise ValueError("evidence addresses must be 0x-prefixed hexadecimal strings")
        try:
            address = int(value, 16)
        except ValueError as exc:
            raise ValueError("evidence address is not valid hexadecimal") from exc
        rendered = f"0x{address:x}"
        if rendered not in normalized_addresses:
            normalized_addresses.append(rendered)
    issues = validate_solver_code(normalized_code, requires_z3=requires_z3)
    if issues:
        raise ValueError("solver draft rejected: " + "; ".join(issues[:8]))
    payload = {
        "title": normalized_title,
        "language": "python",
        "code": normalized_code,
        "explanation": normalized_explanation,
        "evidence_addresses": normalized_addresses,
        "requires_z3": requires_z3,
    }
    digest = hashlib.sha256(
        json.dumps(
            payload,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    return SolverDraft(
        title=normalized_title,
        code=normalized_code,
        explanation=normalized_explanation,
        evidence_addresses=tuple(normalized_addresses),
        requires_z3=requires_z3,
        digest=digest,
    )


def solver_draft_from_document(document: Mapping[str, object]) -> SolverDraft:
    if document.get("document_type") != "twilight-ctf-solver-draft":
        raise ValueError("solver draft document_type is not recognized")
    if document.get("schema_version") != SOLVER_DRAFT_SCHEMA_VERSION:
        raise ValueError("solver draft schema_version is not supported")
    draft = build_solver_draft(
        title=document.get("title"),
        code=document.get("code"),
        explanation=document.get("explanation"),
        evidence_addresses=document.get("evidence_addresses"),
        requires_z3=document.get("requires_z3"),
    )
    if document.get("digest") != draft.digest:
        raise ValueError("solver draft digest does not match its content")
    return draft


def load_solver_draft(path: str | Path) -> SolverDraft:
    source = Path(path)
    if source.is_symlink() or not source.is_file():
        raise ValueError("solver draft must be a regular file")
    if source.stat().st_size > 256 * 1024:
        raise ValueError("solver draft exceeds the 256 KiB input limit")
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"solver draft cannot be read: {exc}") from exc
    if not isinstance(document, Mapping):
        raise ValueError("solver draft root must be an object")
    return solver_draft_from_document(document)


def validate_solver_code(code: str, *, requires_z3: bool) -> tuple[str, ...]:
    issues: list[str] = []
    if "\x00" in code:
        return ("NUL bytes are not allowed",)
    try:
        tree = ast.parse(code, filename="twilight_solver.py", mode="exec")
    except SyntaxError as exc:
        return (f"Python syntax error at line {exc.lineno}: {exc.msg}",)
    imported_z3 = False
    for node in ast.walk(tree):
        if isinstance(node, _BLOCKED_NODES):
            issues.append(f"{type(node).__name__} is not allowed")
        if isinstance(node, ast.Name) and node.id.startswith("_"):
            issues.append(f"private name is not allowed: {node.id}")
        if isinstance(node, ast.Attribute) and node.attr.startswith("_"):
            issues.append(f"private attribute is not allowed: {node.attr}")
        if isinstance(node, ast.Attribute) and _blocked_solver_attribute(node.attr):
            issues.append(f"blocked attribute: {node.attr}")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in _BLOCKED_CALLS:
                issues.append(f"blocked call: {node.func.id}")
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root not in _ALLOWED_IMPORTS or alias.name != root:
                    issues.append(f"import is not allowed: {alias.name}")
                if alias.asname is not None and alias.asname.startswith("_"):
                    issues.append(f"private name is not allowed: {alias.asname}")
                imported_z3 = imported_z3 or root == "z3"
        if isinstance(node, ast.ImportFrom):
            root = str(node.module or "").split(".", 1)[0]
            if node.level or root not in _ALLOWED_IMPORTS or node.module != root:
                issues.append(f"import is not allowed: {node.module or '(relative)'}")
            for alias in node.names:
                # ``from collections import _sys as s`` smuggles a private
                # module past the ``ast.Name`` private-name check because the
                # imported symbol is not a Name node. Reject it here.
                if alias.name == "*":
                    issues.append("wildcard imports are not allowed")
                elif alias.name.startswith("_"):
                    issues.append(f"private import is not allowed: {alias.name}")
                elif _blocked_solver_attribute(alias.name):
                    issues.append(f"blocked import is not allowed: {alias.name}")
                if alias.asname is not None and alias.asname.startswith("_"):
                    issues.append(f"private name is not allowed: {alias.asname}")
            imported_z3 = imported_z3 or root == "z3"
    if requires_z3 and not imported_z3:
        issues.append("requires_z3 is true but the draft does not import z3")
    if not requires_z3 and imported_z3:
        issues.append("the draft imports z3 but requires_z3 is false")
    return tuple(dict.fromkeys(issues))[:64]


def execute_solver_draft(
    draft: SolverDraft,
    *,
    approved_digest: str,
    apply_process_limits: bool = True,
) -> dict[str, object]:
    if approved_digest != draft.digest:
        return _execution_result(
            draft,
            "approval_required",
            error="the one-time approved digest does not match this solver draft",
        )
    issues = validate_solver_code(draft.code, requires_z3=draft.requires_z3)
    if issues:
        return _execution_result(
            draft,
            "validation_failed",
            error="; ".join(issues[:8]),
        )
    try:
        checked = solver_draft_from_document(draft.to_document())
    except (TypeError, ValueError) as exc:
        return _execution_result(draft, "validation_failed", error=str(exc))
    if checked.digest != approved_digest:
        return _execution_result(draft, "approval_required", error="approved content changed")
    limits = (
        _apply_process_limits()
        if apply_process_limits
        else {
            "memory_bytes": SOLVER_MEMORY_LIMIT_BYTES,
            "cpu_seconds": MAX_SOLVER_TIMEOUT_SECONDS,
            "memory_enforced": False,
            "cpu_enforced": False,
        }
    )
    output = _BoundedTextBuffer(MAX_SOLVER_OUTPUT_BYTES)
    errors = _BoundedTextBuffer(MAX_SOLVER_OUTPUT_BYTES)
    try:
        globals_dict = _solver_globals()
        with redirect_stdout(output), redirect_stderr(errors):
            exec(compile(draft.code, "twilight_solver.py", "exec"), globals_dict, None)
    except _OutputLimitError:
        return _execution_result(
            draft,
            "output_limit",
            stdout=output.getvalue(),
            stderr=errors.getvalue(),
            error=f"solver output exceeded {MAX_SOLVER_OUTPUT_BYTES} bytes",
            limits=limits,
        )
    except BaseException as exc:
        return _execution_result(
            draft,
            "runtime_error",
            stdout=output.getvalue(),
            stderr=errors.getvalue(),
            error=f"{type(exc).__name__}: {str(exc)[:2_000]}",
            limits=limits,
        )
    return _execution_result(
        draft,
        "completed",
        stdout=output.getvalue(),
        stderr=errors.getvalue(),
        limits=limits,
    )


def run_solver_subprocess(
    draft: SolverDraft,
    *,
    timeout_seconds: int = DEFAULT_SOLVER_TIMEOUT_SECONDS,
    command: Sequence[str] | None = None,
) -> dict[str, object]:
    if isinstance(timeout_seconds, bool) or not 1 <= timeout_seconds <= MAX_SOLVER_TIMEOUT_SECONDS:
        raise ValueError(
            f"timeout_seconds must be between 1 and {MAX_SOLVER_TIMEOUT_SECONDS}"
        )
    runner = list(command or solver_runner_command())
    with tempfile.TemporaryDirectory(prefix="twilight-solver-") as directory:
        root = Path(directory)
        draft_path = root / "solver-draft.json"
        draft_path.write_text(
            json.dumps(draft.to_document(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        arguments = [
            *runner,
            "ctf-solver",
            "_run",
            str(draft_path),
            "--approve-digest",
            draft.digest,
            "--json",
        ]
        try:
            completed = subprocess.run(
                arguments,
                cwd=root,
                env=_solver_environment(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return _execution_result(
                draft,
                "timed_out",
                error=f"solver exceeded the {timeout_seconds} second wall-clock limit",
                limits={"wall_clock_seconds": timeout_seconds},
            )
        if len(completed.stdout) > MAX_SOLVER_OUTPUT_BYTES * 2:
            return _execution_result(
                draft,
                "runner_error",
                error="solver runner response exceeded the parent output limit",
            )
        try:
            document = json.loads(completed.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            stderr = completed.stderr.decode("utf-8", errors="replace")[:2_000]
            return _execution_result(
                draft,
                "runner_error",
                stderr=stderr,
                error=f"solver runner returned an invalid response: {exc}",
            )
        if not isinstance(document, dict):
            return _execution_result(
                draft,
                "runner_error",
                error="solver runner response root is not an object",
            )
        return document


def solver_runner_command() -> tuple[str, ...]:
    executable = Path(sys.executable).resolve()
    if getattr(sys, "frozen", False):
        if executable.name.casefold() == "twilightcli.exe":
            return (str(executable),)
        packaged_cli = executable.parent.parent / "TwilightCLI" / "TwilightCLI.exe"
        if packaged_cli.is_file():
            return (str(packaged_cli),)
        raise RuntimeError("packaged TwilightCLI solver runner was not found")
    return (str(executable), "-m", "twilight")


def _solver_globals() -> dict[str, object]:
    safe_builtins: dict[str, object] = {
        "__import__": _safe_import,
        "abs": abs,
        "all": all,
        "any": any,
        "bin": bin,
        "bool": bool,
        "bytearray": bytearray,
        "bytes": bytes,
        "chr": chr,
        "dict": dict,
        "divmod": divmod,
        "enumerate": enumerate,
        "Exception": Exception,
        "filter": filter,
        "float": float,
        "format": format,
        "frozenset": frozenset,
        "hex": hex,
        "int": int,
        "isinstance": isinstance,
        "len": len,
        "list": list,
        "map": map,
        "max": max,
        "min": min,
        "next": next,
        "ord": ord,
        "pow": pow,
        "print": print,
        "range": range,
        "repr": repr,
        "reversed": reversed,
        "round": round,
        "set": set,
        "slice": slice,
        "sorted": sorted,
        "str": str,
        "sum": sum,
        "tuple": tuple,
        "ValueError": ValueError,
        "zip": zip,
    }
    return {"__builtins__": safe_builtins, "__name__": "twilight_solver"}


def _blocked_solver_attribute(name: str) -> bool:
    return name.startswith("_") or name.startswith("Z3_") or name in _BLOCKED_ATTRIBUTES


class _GuardedModule:
    """Read-only view over an allowed module.

    The restricted Python surface is a convenience boundary, not an OS sandbox,
    but it must not be trivially walkable. A real module object lets solver code
    reach any other module (``re.enum.sys.modules["os"]``). This proxy forbids
    attribute access to ``_``-prefixed names and to attributes that are
    themselves modules, which is the chain every such escape relies on. Values
    that are plain functions, classes and constants (the actual solver surface)
    pass through unchanged. This guard complements validation; it is not a
    kernel-enforced sandbox and does not establish isolation from a hostile
    native extension.
    """

    __slots__ = ("_tw_module", "_tw_name")

    def __init__(self, module: types.ModuleType, name: str) -> None:
        object.__setattr__(self, "_tw_module", module)
        object.__setattr__(self, "_tw_name", name)

    def __getattribute__(self, attr: str) -> object:
        if _blocked_solver_attribute(attr):
            raise AttributeError(
                f"solver access to private attribute is blocked: {attr}"
            )
        value = getattr(object.__getattribute__(self, "_tw_module"), attr)
        if isinstance(value, types.ModuleType):
            name = object.__getattribute__(self, "_tw_name")
            raise AttributeError(
                f"solver access to module attribute is blocked: {name}.{attr}"
            )
        return value

    def __setattr__(self, attr: str, value: object) -> None:
        raise AttributeError("solver modules are read-only")

    def __repr__(self) -> str:
        return f"<guarded module {object.__getattribute__(self, '_tw_name')!r}>"


def _safe_import(
    name: str,
    globals: object = None,
    locals: object = None,
    fromlist: object = (),
    level: int = 0,
) -> object:
    del globals, locals
    root = str(name).split(".", 1)[0]
    if level or root not in _ALLOWED_IMPORTS or name != root:
        raise ImportError(f"solver import is not allowed: {name}")
    if any(not isinstance(symbol, str) or _blocked_solver_attribute(symbol) or symbol == "*"
           for symbol in (fromlist or ())):
        raise ImportError("solver import contains a blocked symbol")
    importlib.import_module(name)
    # ``import a.b`` binds the top-level package ``a`` in the caller's globals,
    # so the guard that the solver actually sees must wrap the root module.
    return _GuardedModule(importlib.import_module(root), root)


def _apply_process_limits() -> dict[str, object]:
    limits: dict[str, object] = {
        "memory_bytes": SOLVER_MEMORY_LIMIT_BYTES,
        "cpu_seconds": MAX_SOLVER_TIMEOUT_SECONDS,
        "memory_enforced": False,
        "cpu_enforced": False,
    }
    if os.name == "posix":
        try:
            import resource

            resource.setrlimit(
                resource.RLIMIT_AS,
                (SOLVER_MEMORY_LIMIT_BYTES, SOLVER_MEMORY_LIMIT_BYTES),
            )
            resource.setrlimit(
                resource.RLIMIT_CPU,
                (MAX_SOLVER_TIMEOUT_SECONDS, MAX_SOLVER_TIMEOUT_SECONDS),
            )
            limits["memory_enforced"] = True
            limits["cpu_enforced"] = True
        except (ImportError, OSError, ValueError):
            pass
    elif os.name == "nt":
        try:
            _apply_windows_job_limits()
            limits["memory_enforced"] = True
            limits["cpu_enforced"] = True
        except OSError:
            pass
    return limits


_WINDOWS_JOB_HANDLE: object | None = None


def _apply_windows_job_limits() -> None:
    global _WINDOWS_JOB_HANDLE
    import ctypes
    from ctypes import wintypes

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class BASIC_LIMITS(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class EXTENDED_LIMITS(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BASIC_LIMITS),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = (
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    )
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")
    information = EXTENDED_LIMITS()
    information.BasicLimitInformation.PerProcessUserTimeLimit = (
        MAX_SOLVER_TIMEOUT_SECONDS * 10_000_000
    )
    information.BasicLimitInformation.LimitFlags = 0x00000100 | 0x00002000 | 0x00000002
    information.ProcessMemoryLimit = SOLVER_MEMORY_LIMIT_BYTES
    if not kernel32.SetInformationJobObject(
        job,
        9,
        ctypes.byref(information),
        ctypes.sizeof(information),
    ):
        error = ctypes.get_last_error()
        kernel32.CloseHandle(job)
        raise OSError(error, "SetInformationJobObject failed")
    if not kernel32.AssignProcessToJobObject(job, kernel32.GetCurrentProcess()):
        error = ctypes.get_last_error()
        kernel32.CloseHandle(job)
        raise OSError(error, "AssignProcessToJobObject failed")
    _WINDOWS_JOB_HANDLE = job


def _solver_environment() -> dict[str, str]:
    allowed = {"SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR"}
    output = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    output.update(
        {
            "PYTHONIOENCODING": "utf-8",
            "PYTHONUTF8": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "TWILIGHT_SOLVER_CHILD": "1",
        }
    )
    return output


class _OutputLimitError(RuntimeError):
    pass


class _BoundedTextBuffer(io.StringIO):
    def __init__(self, maximum_bytes: int) -> None:
        super().__init__()
        self.maximum_bytes = maximum_bytes
        self.byte_count = 0

    def write(self, value: str) -> int:
        encoded = str(value).encode("utf-8", errors="replace")
        remaining = self.maximum_bytes - self.byte_count
        if remaining <= 0:
            raise _OutputLimitError
        if len(encoded) > remaining:
            clipped = encoded[:remaining].decode("utf-8", errors="ignore")
            super().write(clipped)
            self.byte_count = self.maximum_bytes
            raise _OutputLimitError
        self.byte_count += len(encoded)
        return super().write(str(value))


def _draft_response(
    status: str,
    *,
    result: object | None = None,
    error: str | None = None,
) -> dict[str, object]:
    return {
        "document_type": "twilight-ctf-solver-draft-result",
        "schema_version": SOLVER_DRAFT_SCHEMA_VERSION,
        "tool": "propose_solver_draft",
        "status": status,
        "result": result,
        "error": error,
        "boundary": {
            "read_only_evidence": True,
            "draft_only": True,
            "solver_executed": False,
            "workspace_modified": False,
            "approval_required_per_run": True,
        },
    }


def _execution_result(
    draft: SolverDraft,
    status: str,
    *,
    stdout: str = "",
    stderr: str = "",
    error: str | None = None,
    limits: Mapping[str, object] | None = None,
) -> dict[str, object]:
    return {
        "document_type": "twilight-ctf-solver-execution",
        "schema_version": SOLVER_RESULT_SCHEMA_VERSION,
        "status": status,
        "draft_digest": draft.digest,
        "stdout": stdout,
        "stderr": stderr,
        "error": error,
        "limits": dict(limits or {}),
        "boundary": {
            "separate_process": True,
            "temporary_working_directory": True,
            "stdin_disabled": True,
            "shell_used": False,
            "environment_allowlisted": True,
            "imports_allowlisted": True,
            "filesystem_api_exposed": False,
            "network_api_exposed": False,
            "process_api_exposed": False,
            "approval_digest_verified": status not in {"approval_required"},
        },
    }


def _bounded_text(value: object, minimum: int, maximum: int, name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    normalized = value.strip() if name != "code" else value.rstrip() + "\n"
    if not minimum <= len(normalized) <= maximum:
        raise ValueError(f"{name} must contain {minimum} to {maximum} characters")
    return normalized
