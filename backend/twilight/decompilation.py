from __future__ import annotations

import json
import os
import signal
import subprocess
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from twilight.control import CancelCheck, PauseCheckpoint, check_cancel, checkpoint
from twilight.tool_discovery import discover_ghidra_headless, read_ghidra_version


_EXPORT_SCRIPT_NAME = "TwilightExportDecompilation.java"
_MAX_OUTPUT_BYTES = 256 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class GhidraDecompilationResult:
    schema_version: str
    backend: str
    status: str
    message: str
    run_id: str
    target: str
    executable: str | None
    backend_version: str | None
    program_name: str
    executable_format: str
    language_id: str
    compiler_spec_id: str
    image_base: int
    minimum_address: int
    maximum_address: int
    started_at: str
    finished_at: str
    duration_seconds: float
    command: tuple[str, ...]
    exit_code: int | None
    run_directory: str | None
    stdout_path: str | None
    stderr_path: str | None
    function_count: int
    decompiled_count: int
    failed_count: int
    rich_truncated_count: int
    truncated: bool
    functions: tuple[dict[str, Any], ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def run_ghidra_decompilation(
    target: str | os.PathLike[str],
    workspace: str | os.PathLike[str],
    *,
    max_functions: int = 2500,
    function_timeout_seconds: int = 30,
    analysis_timeout_seconds: int = 1800,
    executable: str | None = None,
    cancelled: CancelCheck | None = None,
    paused: PauseCheckpoint | None = None,
) -> GhidraDecompilationResult:
    """Run Ghidra's headless static analyzer and collect function pseudocode.

    The target is imported as data into a disposable Ghidra project. TWILIGHT never
    launches the target. All process arguments are passed as an array with shell=False.
    """

    if not 1 <= max_functions <= 10_000:
        raise ValueError("max_functions must be from 1 to 10000")
    if not 1 <= function_timeout_seconds <= 300:
        raise ValueError("function_timeout_seconds must be from 1 to 300")
    if not 30 <= analysis_timeout_seconds <= 7200:
        raise ValueError("analysis_timeout_seconds must be from 30 to 7200")

    target_path = Path(target).expanduser().resolve()
    if not target_path.is_file():
        raise FileNotFoundError(f"decompilation target is not a file: {target_path}")

    run_id = str(uuid.uuid4())
    started_at = _utc_now()
    start_clock = time.monotonic()
    resolved = executable or discover_ghidra_headless()
    if resolved is None:
        return _early_result(
            run_id,
            target_path,
            started_at,
            start_clock,
            "unavailable",
            "Ghidra Headless Analyzer를 찾지 못해 실제 디컴파일을 실행하지 않았습니다.",
        )

    executable_path = str(Path(resolved).expanduser().resolve())

    checkpoint(paused, cancelled)
    workspace_path = Path(workspace).expanduser().resolve()
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_directory = workspace_path / "runs" / f"{timestamp}-ghidra-{run_id[:8]}"
    script_directory = run_directory / "scripts"
    project_directory = run_directory / "project"
    run_directory.mkdir(parents=True, exist_ok=False)
    script_directory.mkdir()
    project_directory.mkdir()
    script_path = script_directory / _EXPORT_SCRIPT_NAME
    output_path = run_directory / "decompilation.json"
    stdout_path = run_directory / "stdout.log"
    stderr_path = run_directory / "stderr.log"
    script_path.write_text(_GHIDRA_EXPORT_SCRIPT, encoding="utf-8", newline="\n")

    command = build_ghidra_command(
        executable_path,
        target_path,
        project_directory,
        script_directory,
        output_path,
        project_name=f"twilight_{run_id.replace('-', '')[:16]}",
        max_functions=max_functions,
        function_timeout_seconds=function_timeout_seconds,
    )
    popen_command: str | list[str] = command
    popen_environment: dict[str, str] | None = None
    status = "failed"
    message = "Ghidra Headless 분석을 완료하지 못했습니다."
    exit_code: int | None = None
    process: subprocess.Popen[bytes] | None = None
    creationflags = 0
    popen_options: dict[str, Any] = {}
    if os.name == "nt":
        creationflags = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
        if Path(executable_path).suffix.casefold() in {".bat", ".cmd"}:
            popen_command, popen_environment = build_windows_batch_invocation(command)
    else:
        popen_options["start_new_session"] = True

    with stdout_path.open("wb") as stdout_file, stderr_path.open("wb") as stderr_file:
        try:
            process = subprocess.Popen(
                popen_command,
                cwd=run_directory,
                env=popen_environment,
                stdin=subprocess.DEVNULL,
                stdout=stdout_file,
                stderr=stderr_file,
                shell=False,
                creationflags=creationflags,
                **popen_options,
            )
            deadline = time.monotonic() + analysis_timeout_seconds
            while process.poll() is None:
                if cancelled is not None and cancelled():
                    _terminate_process_tree(process)
                    status = "cancelled"
                    message = "사용자가 Ghidra 디컴파일 취소를 요청했습니다."
                    break
                if time.monotonic() >= deadline:
                    _terminate_process_tree(process)
                    status = "timed_out"
                    message = (
                        f"Ghidra 분석이 전체 제한 {analysis_timeout_seconds}초를 초과했습니다."
                    )
                    break
                try:
                    process.wait(timeout=0.2)
                except subprocess.TimeoutExpired:
                    continue
            exit_code = process.poll()
            if status not in {"cancelled", "timed_out"}:
                status = "completed" if exit_code == 0 else "failed"
                message = (
                    "Ghidra Headless 분석과 디컴파일 내보내기를 완료했습니다."
                    if exit_code == 0
                    else f"Ghidra Headless Analyzer가 종료 코드 {exit_code}를 반환했습니다."
                )
        except OSError as exc:
            status = "failed"
            message = f"Ghidra Headless Analyzer를 시작하지 못했습니다: {exc}"

    document: dict[str, Any] = {}
    functions: tuple[dict[str, Any], ...] = ()
    if status == "completed":
        try:
            exported = load_ghidra_output(output_path)
            rows = exported["functions"]
            if len(rows) > max_functions:
                raise ValueError(f"Ghidra result exceeds the {max_functions}-function limit")
            functions = tuple(_normalize_function(item) for item in rows)
            document = exported
        except RecursionError:
            status = "failed"
            message = "Ghidra 디컴파일 결과 JSON의 중첩 깊이가 너무 큽니다."
        except (OSError, ValueError) as exc:
            status = "failed"
            message = f"Ghidra 디컴파일 결과 JSON을 읽지 못했습니다: {exc}"

    function_count = len(functions)
    decompiled_count = sum(item["status"] == "success" for item in functions)
    failed_count = function_count - decompiled_count
    rich_truncated_count = sum(
        bool(item.get("rich_truncated")) for item in functions
    )
    truncated = bool(document.get("truncated"))
    program_name = str(document.get("program") or "")
    executable_format = str(document.get("executable_format") or "")
    language_id = str(document.get("language_id") or "")
    compiler_spec_id = str(document.get("compiler_spec_id") or "")
    image_base = _parse_address(document.get("image_base"))
    minimum_address = _parse_address(document.get("minimum_address"))
    maximum_address = _parse_address(document.get("maximum_address"))
    if status == "completed":
        status = (
            "partial"
            if failed_count or truncated or rich_truncated_count
            else "success"
        )
        message = (
            f"Ghidra가 함수 {function_count}개를 식별하고 {decompiled_count}개의 실제 C 의사코드를 생성했습니다."
        )
        if failed_count:
            message += f" 함수별 실패 {failed_count}개는 원인과 함께 보존했습니다."
        if truncated:
            message += f" 설정된 최대 {max_functions}개 함수에서 내보내기를 중단했습니다."
        if rich_truncated_count:
            message += (
                f" 함수 {rich_truncated_count}개의 Rich Evidence가 "
                "함수별 또는 전체 Export 상한에 도달했습니다."
            )

    result = GhidraDecompilationResult(
        schema_version="2.0",
        backend="ghidra-headless",
        status=status,
        message=message,
        run_id=run_id,
        target=str(target_path),
        executable=executable_path,
        backend_version=read_ghidra_version(executable_path),
        program_name=program_name,
        executable_format=executable_format,
        language_id=language_id,
        compiler_spec_id=compiler_spec_id,
        image_base=image_base,
        minimum_address=minimum_address,
        maximum_address=maximum_address,
        started_at=started_at,
        finished_at=_utc_now(),
        duration_seconds=round(time.monotonic() - start_clock, 6),
        command=tuple(command),
        exit_code=exit_code,
        run_directory=str(run_directory),
        stdout_path=str(stdout_path),
        stderr_path=str(stderr_path),
        function_count=function_count,
        decompiled_count=decompiled_count,
        failed_count=failed_count,
        rich_truncated_count=rich_truncated_count,
        truncated=truncated,
        functions=functions,
        limitations=(
            "Ghidra 결과도 타입·변수명·간접 흐름을 잘못 복원할 수 있어 Assembly 검증이 필요합니다.",
            "P-code·Decompiler token·Stack 변수는 자동 복원 모델이며 원본 소스 의미를 확정하지 않습니다.",
            "대상 파일은 실행하지 않았지만 Ghidra의 Loader와 Analyzer가 파일 내용을 파싱했습니다.",
            "전체 로그와 함수별 실패 원인은 작업공간의 Ghidra run 폴더에 보존됩니다.",
        ),
    )
    (run_directory / "run.json").write_text(
        json.dumps(result.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    if status == "cancelled":
        check_cancel(cancelled)
    return result


def build_ghidra_command(
    executable: str,
    target: Path,
    project_directory: Path,
    script_directory: Path,
    output_path: Path,
    *,
    project_name: str,
    max_functions: int,
    function_timeout_seconds: int,
) -> list[str]:
    return [
        executable,
        str(project_directory),
        project_name,
        "-import",
        str(target),
        "-analysisTimeoutPerFile",
        "900",
        "-scriptPath",
        str(script_directory),
        "-postScript",
        _EXPORT_SCRIPT_NAME,
        str(output_path),
        str(max_functions),
        str(function_timeout_seconds),
        "-deleteProject",
    ]


def build_windows_batch_invocation(
    command: Sequence[str],
    *,
    environment: dict[str, str] | None = None,
) -> tuple[str, dict[str, str]]:
    """Build a cmd invocation without embedding user-controlled paths in its command text.

    Windows executes ``.bat`` and ``.cmd`` files through ``cmd.exe`` even when Python
    requests ``shell=False``. Every logical argument is transported in a dedicated
    environment variable, expanded once inside double quotes with delayed expansion
    disabled. Characters such as ``&``, ``!``, ``%`` and parentheses stay path data
    instead of being interpreted as command syntax.
    """

    logical_command = tuple(str(value) for value in command)
    if not logical_command:
        raise ValueError("Windows batch command must not be empty")
    _validate_windows_batch_arguments(logical_command)

    child_environment = dict(os.environ if environment is None else environment)
    comspec = child_environment.get("COMSPEC")
    if not comspec:
        system_root = child_environment.get("SystemRoot", r"C:\Windows")
        comspec = str(Path(system_root) / "System32" / "cmd.exe")

    variable_names: list[str] = []
    for index, value in enumerate(logical_command):
        name = f"TWILIGHT_GHIDRA_ARG_{index}"
        child_environment[name] = value
        variable_names.append(name)

    references = [f"%{name}%" for name in variable_names]
    command_text = (
        f'""{references[0]}"'
        + "".join(f' "{reference}"' for reference in references[1:])
        + '"'
    )
    cmd_prefix = subprocess.list2cmdline(
        [comspec, "/d", "/v:off", "/s", "/c"]
    )
    return f"{cmd_prefix} {command_text}", child_environment


def load_ghidra_output(path: str | os.PathLike[str]) -> dict[str, Any]:
    with Path(path).open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if size > _MAX_OUTPUT_BYTES:
            raise ValueError(f"Ghidra result exceeds {_MAX_OUTPUT_BYTES} bytes: {size}")
        raw = stream.read(size + 1)
    if len(raw) != size:
        raise ValueError("Ghidra result size changed while reading")
    document = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(document, dict):
        raise ValueError("Ghidra result root must be an object")
    functions = document.get("functions")
    if not isinstance(functions, list) or not all(isinstance(item, dict) for item in functions):
        raise ValueError("Ghidra result functions must be an array of objects")
    decompiled_count = 0
    for item in functions:
        status = item.get("status", "failed")
        code = item.get("code", "")
        if status not in ("success", "failed") or not isinstance(code, str):
            raise ValueError("Ghidra result has an invalid function status or code")
        if status == "success":
            if not code.strip():
                raise ValueError("Ghidra result has a successful function without C code")
            decompiled_count += 1
    for key, expected in (
        ("function_count", len(functions)),
        ("decompiled_count", decompiled_count),
        ("failed_count", len(functions) - decompiled_count),
    ):
        reported = document.get(key, expected)
        if type(reported) is not int or reported != expected:
            raise ValueError(f"Ghidra result {key} does not match exported functions")
    if "truncated" in document and not isinstance(document["truncated"], bool):
        raise ValueError("Ghidra result truncated flag must be a boolean")
    return document


def _normalize_function(item: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(item)
    normalized["address"] = _parse_address(item.get("address"))
    normalized["end"] = _parse_address(item.get("end"))
    normalized["name"] = str(item.get("name", ""))
    normalized["signature"] = str(item.get("signature", ""))
    normalized["calling_convention"] = str(item.get("calling_convention", ""))
    normalized["status"] = str(item.get("status", "failed"))
    normalized["code"] = str(item.get("code", ""))
    normalized["error"] = str(item.get("error", ""))
    # Schema 2.0 keeps Ghidra's rich reverse-engineering model next to the C
    # output.  Recursively normalize every explicitly address-bearing field so
    # callers never need to special-case JSON hexadecimal strings.
    for field in (
        "parameters",
        "locals",
        "stack_frame",
        "instructions",
        "references",
        "callers",
        "callees",
        "pcode",
        "decompiler_lines",
        "jump_tables",
    ):
        value = item.get(field, [] if field != "stack_frame" else {})
        normalized[field] = _normalize_rich_value(value)
    normalized["rich_truncated"] = bool(item.get("rich_truncated", False))
    return normalized


_RICH_ADDRESS_KEYS = frozenset(
    {
        "address",
        "end",
        "entry",
        "fallthrough",
        "function_address",
        "max_address",
        "min_address",
        "source",
        "target",
        "target_address",
        "to_address",
    }
)
_RICH_ADDRESS_SEQUENCE_KEYS = frozenset({"flows", "cases"})


def _normalize_rich_value(value: object, key: str = "") -> object:
    if isinstance(value, dict):
        return {
            str(child_key): _normalize_rich_value(child_value, str(child_key))
            for child_key, child_value in value.items()
        }
    if isinstance(value, list):
        if key in _RICH_ADDRESS_SEQUENCE_KEYS:
            return [
                _parse_address(item) if isinstance(item, (int, str)) else item
                for item in value
            ]
        return [_normalize_rich_value(item, key) for item in value]
    if key in _RICH_ADDRESS_KEYS and isinstance(value, (int, str)):
        return _parse_address(value)
    return value


def _parse_address(value: object) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return 0
    return 0


def _early_result(
    run_id: str,
    target: Path,
    started_at: str,
    start_clock: float,
    status: str,
    message: str,
) -> GhidraDecompilationResult:
    return GhidraDecompilationResult(
        schema_version="2.0",
        backend="ghidra-headless",
        status=status,
        message=message,
        run_id=run_id,
        target=str(target),
        executable=None,
        backend_version=None,
        program_name="",
        executable_format="",
        language_id="",
        compiler_spec_id="",
        image_base=0,
        minimum_address=0,
        maximum_address=0,
        started_at=started_at,
        finished_at=_utc_now(),
        duration_seconds=round(time.monotonic() - start_clock, 6),
        command=(),
        exit_code=None,
        run_directory=None,
        stdout_path=None,
        stderr_path=None,
        function_count=0,
        decompiled_count=0,
        failed_count=0,
        rich_truncated_count=0,
        truncated=False,
        functions=(),
        limitations=(
            "Ghidra가 없거나 실행 준비가 되지 않아 내장 정적 의사코드 근사를 사용합니다.",
        ),
    )


def _validate_windows_batch_arguments(arguments: Sequence[str]) -> None:
    forbidden = '\x00\r\n"'
    for value in arguments:
        if any(character in value for character in forbidden):
            raise ValueError(
                "Ghidra Windows batch 인수에 NUL, 줄바꿈 또는 큰따옴표가 포함돼 있습니다."
            )


def _terminate_process_tree(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
                shell=False,
            )
        else:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        try:
            process.kill()
        except OSError:
            pass
    try:
        process.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


_GHIDRA_EXPORT_SCRIPT = r'''// Export bounded Ghidra decompilation results for TWILIGHT.
//@author TWILIGHT
//@category TWILIGHT
//@keybinding
//@menupath
//@toolbar

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangTokenGroup;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.PrettyPrinter;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.StackFrame;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.pcode.VarnodeAST;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.RefType;

public class TwilightExportDecompilation extends GhidraScript {
    private static final int MAX_INSTRUCTIONS_PER_FUNCTION = 20000;
    private static final int MAX_REFERENCES_PER_FUNCTION = 20000;
    private static final int MAX_PCODE_PER_FUNCTION = 50000;
    private static final int MAX_TOKENS_PER_FUNCTION = 50000;
    private static final int MAX_LINES_PER_FUNCTION = 50000;
    private static final int MAX_VARIABLES_PER_FUNCTION = 4096;
    private static final int MAX_JUMP_TABLES_PER_FUNCTION = 4096;
    private static final int MAX_JUMP_CASES_PER_FUNCTION = 65536;
    private static final int MAX_FUNCTION_LINKS_PER_FUNCTION = 20000;
    private static final int MAX_CODE_CHARS_PER_FUNCTION = 1000000;
    private static final int MAX_TOTAL_INSTRUCTIONS = 50000;
    private static final int MAX_TOTAL_REFERENCES = 100000;
    private static final int MAX_TOTAL_PCODE = 120000;
    private static final int MAX_TOTAL_TOKENS = 120000;
    private static final int MAX_TOTAL_LINES = 120000;
    private static final int MAX_TOTAL_VARIABLES = 50000;
    private static final int MAX_TOTAL_JUMP_TABLES = 10000;
    private static final int MAX_TOTAL_JUMP_CASES = 100000;
    private static final int MAX_TOTAL_FUNCTION_LINKS = 100000;
    private static final int MAX_TOTAL_CODE_CHARS = 16000000;

    private static String json(String value) {
        if (value == null) return "null";
        StringBuilder out = new StringBuilder(value.length() + 32);
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"': out.append("\\\""); break;
                case '\\': out.append("\\\\"); break;
                case '\b': out.append("\\b"); break;
                case '\f': out.append("\\f"); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20) out.append(String.format(Locale.ROOT, "\\u%04x", (int)c));
                    else out.append(c);
            }
        }
        return out.append('"').toString();
    }

    private Address[] loadedImageBounds() {
        Address imageBase = currentProgram.getImageBase();
        Address minimum = null;
        Address maximum = null;
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            Address start = block.getStart();
            Address end = block.getEnd();
            if (!block.isLoaded() || block.isExternalBlock() ||
                    !start.getAddressSpace().equals(imageBase.getAddressSpace())) {
                continue;
            }
            if (minimum == null || start.compareTo(minimum) < 0) {
                minimum = start;
            }
            if (maximum == null || end.compareTo(maximum) > 0) {
                maximum = end;
            }
        }
        if (minimum == null || maximum == null) {
            return new Address[] {imageBase, imageBase};
        }
        return new Address[] {minimum, maximum};
    }

    private static String hex(long value) {
        return String.format(Locale.ROOT, "0x%x", value);
    }

    private static String address(Address value) {
        return value == null ? "null" : json(hex(value.getOffset()));
    }

    private static String byteHex(byte[] values) {
        StringBuilder out = new StringBuilder(values.length * 2);
        for (byte value : values) {
            out.append(String.format(Locale.ROOT, "%02x", value & 0xff));
        }
        return out.toString();
    }

    private static String variable(Variable value, boolean parameter) {
        StringBuilder out = new StringBuilder();
        out.append("{\"name\":").append(json(value.getName()));
        out.append(",\"type\":").append(json(value.getDataType().getDisplayName()));
        out.append(",\"length\":").append(value.getLength());
        out.append(",\"storage\":").append(json(value.getVariableStorage().toString()));
        out.append(",\"first_use\":").append(value.getFirstUseOffset());
        out.append(",\"parameter\":").append(parameter);
        out.append(",\"stack\":").append(value.isStackVariable());
        if (value.isStackVariable()) {
            out.append(",\"stack_offset\":").append(value.getStackOffset());
        }
        if (value.isRegisterVariable() && value.getRegister() != null) {
            out.append(",\"register\":").append(json(value.getRegister().getName()));
        }
        if (value instanceof Parameter) {
            Parameter param = (Parameter)value;
            out.append(",\"ordinal\":").append(param.getOrdinal());
            out.append(",\"auto_parameter\":").append(param.isAutoParameter());
        }
        return out.append('}').toString();
    }

    private static String variableArray(
            Variable[] values, boolean parameter, boolean[] truncated,
            int[] functionRemaining, int[] remaining) {
        StringBuilder out = new StringBuilder("[");
        for (int i = 0; i < values.length; i++) {
            if (functionRemaining[0] <= 0 || remaining[0] <= 0) {
                truncated[0] = true;
                break;
            }
            functionRemaining[0]--;
            remaining[0]--;
            if (out.length() > 1) out.append(',');
            out.append(variable(values[i], parameter));
        }
        return out.append(']').toString();
    }

    private static String stackFrame(Function function) {
        StackFrame frame = function.getStackFrame();
        StringBuilder out = new StringBuilder();
        out.append("{\"frame_size\":").append(frame.getFrameSize());
        out.append(",\"local_size\":").append(frame.getLocalSize());
        out.append(",\"parameter_size\":").append(frame.getParameterSize());
        out.append(",\"return_address_offset\":").append(frame.getReturnAddressOffset());
        out.append(",\"grows_negative\":").append(frame.growsNegative());
        out.append(",\"purge_size\":").append(function.getStackPurgeSize());
        return out.append('}').toString();
    }

    private static String functionArray(
            Set<Function> values, boolean[] truncated, int[] remaining) {
        if (remaining[0] <= 0) {
            truncated[0] = true;
            return "[]";
        }
        StringBuilder out = new StringBuilder("[");
        boolean first = true;
        int count = 0;
        List<Function> ordered = new ArrayList<Function>(values);
        ordered.sort((left, right) ->
            left.getEntryPoint().compareTo(right.getEntryPoint()));
        for (Function value : ordered) {
            if (count >= MAX_FUNCTION_LINKS_PER_FUNCTION || remaining[0] <= 0) {
                truncated[0] = true;
                break;
            }
            count++;
            remaining[0]--;
            if (!first) out.append(',');
            first = false;
            out.append("{\"address\":").append(address(value.getEntryPoint()));
            out.append(",\"name\":").append(json(value.getName())).append('}');
        }
        return out.append(']').toString();
    }

    private static String operandText(Instruction instruction) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < instruction.getNumOperands(); i++) {
            if (i != 0) out.append(", ");
            out.append(instruction.getDefaultOperandRepresentation(i));
        }
        return out.toString();
    }

    private static String instructionFlow(FlowType flow) {
        if (flow.isCall()) return "call";
        if (flow.isJump() && flow.isConditional()) return "branch";
        if (flow.isJump()) return "jump";
        if (flow.isTerminal()) return "return";
        return "";
    }

    private String instructions(
            Function function, boolean[] truncated, int[] remaining) {
        if (remaining[0] <= 0) {
            truncated[0] = true;
            return "[]";
        }
        StringBuilder out = new StringBuilder("[");
        InstructionIterator iterator =
            currentProgram.getListing().getInstructions(function.getBody(), true);
        int count = 0;
        while (iterator.hasNext()) {
            if (count >= MAX_INSTRUCTIONS_PER_FUNCTION || remaining[0] <= 0) {
                truncated[0] = true;
                break;
            }
            remaining[0]--;
            Instruction instruction = iterator.next();
            if (count++ != 0) out.append(',');
            FlowType flow = instruction.getFlowType();
            Address[] flows = instruction.getFlows();
            byte[] rawBytes;
            try {
                rawBytes = instruction.getBytes();
            } catch (Exception exc) {
                rawBytes = new byte[0];
                truncated[0] = true;
            }
            out.append("{\"address\":").append(address(instruction.getAddress()));
            out.append(",\"size\":").append(instruction.getLength());
            out.append(",\"bytes_hex\":").append(json(byteHex(rawBytes)));
            out.append(",\"mnemonic\":").append(json(instruction.getMnemonicString()));
            out.append(",\"operands\":").append(json(operandText(instruction)));
            out.append(",\"flow\":").append(json(instructionFlow(flow)));
            out.append(",\"conditional\":").append(flow.isConditional());
            out.append(",\"computed\":").append(flow.isComputed());
            out.append(",\"fallthrough\":").append(address(instruction.getFallThrough()));
            out.append(",\"flows\":[");
            if (flows != null) {
                for (int i = 0; i < flows.length; i++) {
                    if (i != 0) out.append(',');
                    out.append(address(flows[i]));
                }
            }
            out.append(']');
            if (flows != null && flows.length > 0) {
                out.append(",\"target_address\":").append(address(flows[0]));
                out.append(",\"target_kind\":")
                    .append(json(flow.isComputed() ? "indirect" : "direct"));
            }
            out.append('}');
        }
        return out.append(']').toString();
    }

    private String references(
            Function function, boolean[] truncated, int[] remaining) {
        if (remaining[0] <= 0) {
            truncated[0] = true;
            return "[]";
        }
        StringBuilder out = new StringBuilder("[");
        InstructionIterator iterator =
            currentProgram.getListing().getInstructions(function.getBody(), true);
        int count = 0;
        boolean first = true;
        while (iterator.hasNext()) {
            Instruction instruction = iterator.next();
            for (Reference reference :
                    currentProgram.getReferenceManager().getReferencesFrom(instruction.getAddress())) {
                if (count++ >= MAX_REFERENCES_PER_FUNCTION || remaining[0] <= 0) {
                    truncated[0] = true;
                    return out.append(']').toString();
                }
                remaining[0]--;
                if (!first) out.append(',');
                first = false;
                RefType type = reference.getReferenceType();
                out.append("{\"source\":").append(address(reference.getFromAddress()));
                out.append(",\"target\":").append(address(reference.getToAddress()));
                out.append(",\"type\":").append(json(type.getName()));
                out.append(",\"operand_index\":").append(reference.getOperandIndex());
                out.append(",\"primary\":").append(reference.isPrimary());
                out.append(",\"call\":").append(type.isCall());
                out.append(",\"jump\":").append(type.isJump());
                out.append(",\"data\":").append(type.isData());
                out.append(",\"read\":").append(type.isRead());
                out.append(",\"write\":").append(type.isWrite());
                out.append(",\"computed\":").append(type.isComputed()).append('}');
            }
        }
        return out.append(']').toString();
    }

    private static String varnode(Varnode value) {
        if (value == null) return "null";
        StringBuilder out = new StringBuilder();
        String storageId = value.toString();
        String valueId = value instanceof VarnodeAST
            ? "ssa:" + ((VarnodeAST)value).getUniqueId() : storageId;
        out.append("{\"id\":").append(json(valueId));
        out.append(",\"storage_id\":").append(json(storageId));
        PcodeOp definition = value.getDef();
        out.append(",\"defining_op\":").append(
            definition == null ? "null" : json(definition.getSeqnum().toString()));
        out.append(",\"space\":").append(json(value.getAddress().getAddressSpace().getName()));
        out.append(",\"offset\":").append(json(hex(value.getOffset())));
        out.append(",\"size\":").append(value.getSize());
        out.append(",\"constant\":").append(value.isConstant());
        out.append(",\"register\":").append(value.isRegister());
        out.append(",\"unique\":").append(value.isUnique());
        out.append(",\"input\":").append(value.isInput());
        out.append(",\"address_tied\":").append(value.isAddrTied());
        HighVariable high = value.getHigh();
        if (high != null) {
            out.append(",\"name\":").append(json(high.getName()));
            out.append(",\"type\":").append(json(high.getDataType().getDisplayName()));
        }
        return out.append('}').toString();
    }

    private static String pcode(
            HighFunction high, boolean[] truncated, int[] remaining) {
        if (high == null) return "[]";
        if (remaining[0] <= 0) {
            truncated[0] = true;
            return "[]";
        }
        StringBuilder out = new StringBuilder("[");
        Iterator<PcodeOpAST> iterator = high.getPcodeOps();
        int count = 0;
        while (iterator.hasNext()) {
            if (count >= MAX_PCODE_PER_FUNCTION || remaining[0] <= 0) {
                truncated[0] = true;
                break;
            }
            remaining[0]--;
            PcodeOp op = iterator.next();
            if (count++ != 0) out.append(',');
            out.append("{\"id\":").append(json(op.getSeqnum().toString()));
            out.append(",\"address\":").append(address(op.getSeqnum().getTarget()));
            out.append(",\"order\":").append(op.getSeqnum().getOrder());
            out.append(",\"mnemonic\":").append(json(op.getMnemonic()));
            out.append(",\"output\":").append(varnode(op.getOutput()));
            out.append(",\"inputs\":[");
            for (int i = 0; i < op.getNumInputs(); i++) {
                if (i != 0) out.append(',');
                out.append(varnode(op.getInput(i)));
            }
            out.append("]}");
        }
        return out.append(']').toString();
    }

    private static String decompilerLines(
            ClangTokenGroup markup, boolean[] truncated, int[] remainingTokens,
            int[] remainingLines) {
        if (markup == null) return "[]";
        if (remainingTokens[0] <= 0 || remainingLines[0] <= 0) {
            truncated[0] = true;
            return "[]";
        }
        List<ClangLine> lines = DecompilerUtils.toLines(markup);
        StringBuilder out = new StringBuilder("[");
        int tokenCount = 0;
        int lineCount = 0;
        boolean firstLine = true;
        for (ClangLine line : lines) {
            if (lineCount >= MAX_LINES_PER_FUNCTION || remainingLines[0] <= 0 ||
                    tokenCount >= MAX_TOKENS_PER_FUNCTION || remainingTokens[0] <= 0) {
                truncated[0] = true;
                break;
            }
            lineCount++;
            remainingLines[0]--;
            if (!firstLine) out.append(',');
            firstLine = false;
            Address min = null;
            Address max = null;
            for (ClangToken token : line.getAllTokens()) {
                if (token.getMinAddress() != null &&
                        (min == null || token.getMinAddress().compareTo(min) < 0)) {
                    min = token.getMinAddress();
                }
                if (token.getMaxAddress() != null &&
                        (max == null || token.getMaxAddress().compareTo(max) > 0)) {
                    max = token.getMaxAddress();
                }
            }
            out.append("{\"line\":").append(line.getLineNumber());
            out.append(",\"indent\":").append(line.getIndent());
            out.append(",\"text\":").append(json(PrettyPrinter.getText(line)));
            out.append(",\"min_address\":").append(address(min));
            out.append(",\"max_address\":").append(address(max));
            out.append(",\"tokens\":[");
            boolean firstToken = true;
            for (ClangToken token : line.getAllTokens()) {
                if (tokenCount++ >= MAX_TOKENS_PER_FUNCTION || remainingTokens[0] <= 0) {
                    truncated[0] = true;
                    break;
                }
                remainingTokens[0]--;
                if (!firstToken) out.append(',');
                firstToken = false;
                out.append("{\"text\":").append(json(token.getText()));
                out.append(",\"syntax\":").append(token.getSyntaxType());
                out.append(",\"min_address\":").append(address(token.getMinAddress()));
                out.append(",\"max_address\":").append(address(token.getMaxAddress()));
                HighVariable high = token.getHighVariable();
                if (high != null) {
                    out.append(",\"variable\":").append(json(high.getName()));
                    out.append(",\"type\":").append(json(high.getDataType().getDisplayName()));
                }
                PcodeOp op = token.getPcodeOp();
                if (op != null) {
                    out.append(",\"pcode\":").append(json(op.getMnemonic()));
                }
                out.append('}');
            }
            out.append("]}");
        }
        return out.append(']').toString();
    }

    private static String jumpTables(
            HighFunction high, boolean[] truncated, int[] remainingTables,
            int[] remainingCases) {
        if (high == null) return "[]";
        if (remainingTables[0] <= 0 || remainingCases[0] <= 0) {
            truncated[0] = true;
            return "[]";
        }
        StringBuilder out = new StringBuilder("[");
        JumpTable[] tables = high.getJumpTables();
        int tableCount = 0;
        int caseCount = 0;
        for (int i = 0; i < tables.length; i++) {
            if (tableCount >= MAX_JUMP_TABLES_PER_FUNCTION ||
                    remainingTables[0] <= 0 || remainingCases[0] <= 0) {
                truncated[0] = true;
                break;
            }
            tableCount++;
            remainingTables[0]--;
            if (out.length() > 1) out.append(',');
            JumpTable table = tables[i];
            out.append("{\"address\":").append(address(table.getSwitchAddress()));
            out.append(",\"cases\":[");
            Address[] cases = table.getCases();
            for (int j = 0; j < cases.length; j++) {
                if (caseCount >= MAX_JUMP_CASES_PER_FUNCTION ||
                        remainingCases[0] <= 0) {
                    truncated[0] = true;
                    break;
                }
                caseCount++;
                remainingCases[0]--;
                if (j != 0) out.append(',');
                out.append(address(cases[j]));
            }
            out.append("]}");
            if (caseCount >= MAX_JUMP_CASES_PER_FUNCTION ||
                    remainingCases[0] <= 0) {
                if (i + 1 < tables.length) truncated[0] = true;
                break;
            }
        }
        return out.append(']').toString();
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 3) throw new IllegalArgumentException("output, maxFunctions and timeout are required");
        File output = new File(args[0]);
        int maxFunctions = Integer.parseInt(args[1]);
        int timeoutSeconds = Integer.parseInt(args[2]);

        DecompInterface decompiler = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        decompiler.setOptions(options);
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(true);
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("Ghidra decompiler could not open the imported program");
        }

        int functionCount = 0;
        int decompiledCount = 0;
        int failedCount = 0;
        boolean truncated = false;
        int[] instructionBudget = new int[] {MAX_TOTAL_INSTRUCTIONS};
        int[] referenceBudget = new int[] {MAX_TOTAL_REFERENCES};
        int[] pcodeBudget = new int[] {MAX_TOTAL_PCODE};
        int[] tokenBudget = new int[] {MAX_TOTAL_TOKENS};
        int[] lineBudget = new int[] {MAX_TOTAL_LINES};
        int[] variableBudget = new int[] {MAX_TOTAL_VARIABLES};
        int[] jumpTableBudget = new int[] {MAX_TOTAL_JUMP_TABLES};
        int[] jumpCaseBudget = new int[] {MAX_TOTAL_JUMP_CASES};
        int[] functionLinkBudget = new int[] {MAX_TOTAL_FUNCTION_LINKS};
        int remainingCodeChars = MAX_TOTAL_CODE_CHARS;
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        Address[] programBounds = loadedImageBounds();
        try (BufferedWriter writer = new BufferedWriter(new OutputStreamWriter(
                new FileOutputStream(output), StandardCharsets.UTF_8))) {
            writer.write("{\"schema_version\":\"2.0\",\"backend\":\"ghidra\",");
            writer.write("\"program\":" + json(currentProgram.getName()));
            writer.write(",\"executable_format\":" + json(currentProgram.getExecutableFormat()));
            writer.write(",\"language_id\":" + json(currentProgram.getLanguageID().toString()));
            writer.write(",\"compiler_spec_id\":" + json(
                currentProgram.getCompilerSpec().getCompilerSpecID().toString()));
            writer.write(",\"image_base\":" + address(currentProgram.getImageBase()));
            writer.write(",\"minimum_address\":" + address(programBounds[0]));
            writer.write(",\"maximum_address\":" + address(programBounds[1]));
            writer.write(",\"functions\":[");
            boolean first = true;
            while (functions.hasNext()) {
                if (monitor.isCancelled()) break;
                if (functionCount >= maxFunctions) {
                    truncated = true;
                    break;
                }
                Function function = functions.next();
                functionCount++;
                String status = "failed";
                String code = "";
                String signature = function.getPrototypeString(false, true);
                String error = "";
                HighFunction high = null;
                ClangTokenGroup markup = null;
                boolean[] richTruncated = new boolean[] {false};
                int[] functionVariableBudget = new int[] {MAX_VARIABLES_PER_FUNCTION};
                try {
                    DecompileResults result = decompiler.decompileFunction(function, timeoutSeconds, monitor);
                    if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                        String rendered = result.getDecompiledFunction().getC();
                        if (rendered == null || rendered.isBlank()) {
                            error = "Ghidra did not produce C code";
                        } else {
                            signature = result.getDecompiledFunction().getSignature();
                            high = result.getHighFunction();
                            markup = result.getCCodeMarkup();
                            code = rendered;
                            status = "success";
                        }
                    } else {
                        error = result.getErrorMessage();
                    }
                } catch (Exception exc) {
                    error = exc.toString();
                    high = null;
                    markup = null;
                }
                if ("success".equals(status)) {
                    decompiledCount++;
                } else {
                    failedCount++;
                }
                int codeLimit = Math.min(MAX_CODE_CHARS_PER_FUNCTION, remainingCodeChars);
                if (code.length() > codeLimit) {
                    code = code.substring(0, codeLimit) + "\n/* TWILIGHT: decompiler output truncated */\n";
                    richTruncated[0] = true;
                }
                remainingCodeChars = Math.max(0, remainingCodeChars - Math.min(code.length(), codeLimit));
                if (!first) writer.write(',');
                first = false;
                writer.write("{\"address\":" + json(hex(function.getEntryPoint().getOffset())));
                writer.write(",\"end\":" + json(hex(function.getBody().getMaxAddress().getOffset() + 1)));
                writer.write(",\"name\":" + json(function.getName()));
                writer.write(",\"signature\":" + json(signature));
                writer.write(",\"calling_convention\":" + json(function.getCallingConventionName()));
                writer.write(",\"status\":" + json(status));
                writer.write(",\"code\":" + json(code));
                writer.write(",\"error\":" + json(error));
                writer.write(",\"parameters\":" + variableArray(
                    function.getParameters(), true, richTruncated,
                    functionVariableBudget, variableBudget));
                writer.write(",\"locals\":" + variableArray(
                    function.getLocalVariables(), false, richTruncated,
                    functionVariableBudget, variableBudget));
                writer.write(",\"stack_frame\":" + stackFrame(function));
                writer.write(",\"instructions\":" + instructions(function, richTruncated, instructionBudget));
                writer.write(",\"references\":" + references(function, richTruncated, referenceBudget));
                if (functionLinkBudget[0] > 0) {
                    writer.write(",\"callers\":" + functionArray(
                        function.getCallingFunctions(monitor), richTruncated,
                        functionLinkBudget));
                } else {
                    richTruncated[0] = true;
                    writer.write(",\"callers\":[]");
                }
                if (functionLinkBudget[0] > 0) {
                    writer.write(",\"callees\":" + functionArray(
                        function.getCalledFunctions(monitor), richTruncated,
                        functionLinkBudget));
                } else {
                    richTruncated[0] = true;
                    writer.write(",\"callees\":[]");
                }
                writer.write(",\"pcode\":" + pcode(high, richTruncated, pcodeBudget));
                writer.write(",\"decompiler_lines\":" + decompilerLines(
                    markup, richTruncated, tokenBudget, lineBudget));
                writer.write(",\"jump_tables\":" + jumpTables(
                    high, richTruncated, jumpTableBudget, jumpCaseBudget));
                writer.write(",\"rich_truncated\":" + richTruncated[0] + "}");
            }
            writer.write("],\"function_count\":" + functionCount);
            writer.write(",\"decompiled_count\":" + decompiledCount);
            writer.write(",\"failed_count\":" + failedCount);
            writer.write(",\"truncated\":" + truncated + "}");
        } finally {
            decompiler.dispose();
        }
    }
}
'''
