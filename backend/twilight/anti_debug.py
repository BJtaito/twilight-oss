from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

from twilight.pe_imports import PeImport


@dataclass(frozen=True, slots=True)
class AntiDebugIndicator:
    id: str
    category: str
    technique: str
    confidence: str
    evidence: tuple[str, ...]
    interpretation: str


@dataclass(frozen=True, slots=True)
class AntiDebugResult:
    assessment: str
    indicator_count: int
    indicators: tuple[AntiDebugIndicator, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_API_RULES = {
    "debugger-presence": (
        "Debugger presence API",
        "medium",
        {"isdebuggerpresent", "checkremotedebuggerpresent"},
    ),
    "native-process-query": (
        "Native process debug information query",
        "low",
        {"ntqueryinformationprocess", "zwqueryinformationprocess"},
    ),
    "thread-hiding-context": (
        "Thread hiding or debug-register context access",
        "low",
        {
            "ntsetinformationthread", "zwsetinformationthread", "getthreadcontext",
            "setthreadcontext", "wow64getthreadcontext", "wow64setthreadcontext",
        },
    ),
    "debug-output-exception": (
        "Debugger output or exception behavior",
        "low",
        {
            "outputdebugstringa", "outputdebugstringw", "addvectoredexceptionhandler",
            "setunhandledexceptionfilter", "raiseexception", "debugbreak",
        },
    ),
    "timing": (
        "Timing-based environment check API",
        "low",
        {"queryperformancecounter", "gettickcount", "gettickcount64", "timegettime"},
    ),
    "environment-enumeration": (
        "Debugger window or process enumeration API",
        "low",
        {
            "findwindowa", "findwindoww", "findwindowexa", "findwindowexw",
            "createtoolhelp32snapshot", "process32first", "process32firstw",
            "process32next", "process32nextw",
        },
    ),
}

_DEBUGGER_NAMES = (
    "x64dbg", "x32dbg", "ollydbg", "windbg", "idaq", "ida64", "ida.exe",
    "cheat engine", "frida", "immunity debugger", "process hacker",
)


def analyze_anti_debug(
    path: str | Path,
    imports: Iterable[PeImport],
    disassembly: dict[str, Any] | None,
    tls_callbacks: Iterable[int] = (),
) -> AntiDebugResult:
    indicators: list[AntiDebugIndicator] = []
    names = {item.name.lower(): item for item in imports if item.name}
    for rule_id, (technique, confidence, api_names) in _API_RULES.items():
        matched = sorted(api for api in api_names if api in names)
        if matched:
            evidence = tuple(
                f"{names[api].dll}!{names[api].name} (IAT RVA 0x{names[api].iat_rva:x})"
                for api in matched
            )
            indicators.append(
                AntiDebugIndicator(
                    f"import-{rule_id}", "import", technique, confidence, evidence,
                    "관련 API가 Import Table에 존재합니다. 실제 호출 여부는 Call XREF가 추가로 필요합니다.",
                )
            )

    instructions = disassembly.get("instructions", []) if isinstance(disassembly, dict) else []
    image_base = disassembly.get("image_base", 0) if isinstance(disassembly, dict) else 0
    anti_api_names = set().union(*(rule[2] for rule in _API_RULES.values()))
    iat_targets = {
        image_base + item.iat_rva: item
        for item in imports
        if item.name and item.name.lower() in anti_api_names
    }
    xrefs = []
    for item in instructions:
        target = item.get("target_address")
        imported = iat_targets.get(target)
        if imported is not None:
            xrefs.append(
                f"0x{item.get('address', 0):x} -> {imported.dll}!{imported.name} "
                f"(IAT 0x{target:x})"
            )
    if xrefs:
        indicators.append(
            AntiDebugIndicator(
                "xref-anti-debug-api", "xref", "Confirmed IAT reference to anti-debug API",
                "high", tuple(xrefs[:32]),
                "디스어셈블된 Call·Jump의 RIP-relative 대상이 관련 API의 IAT Slot과 일치합니다.",
            )
        )

    resolver_names = {
        "getprocaddress", "loadlibrarya", "loadlibraryw", "loadlibraryexa",
        "loadlibraryexw", "ldrgetprocedureaddress", "ldrloaddll",
    }
    resolver_imports = sorted(name for name in resolver_names if name in names)
    if resolver_imports:
        indicators.append(
            AntiDebugIndicator(
                "dynamic-api-resolution", "import", "Dynamic API resolution capability", "low",
                tuple(f"{names[name].dll}!{names[name].name}" for name in resolver_imports),
                "런타임 API 해석이 가능하지만 정상 Plugin·Loader 코드에서도 일반적으로 사용됩니다.",
            )
        )

    rotate_addresses = _instruction_addresses(instructions, {"ror", "rol"})
    arithmetic_addresses = _instruction_addresses(instructions, {"imul", "crc32"})
    if resolver_imports and rotate_addresses and arithmetic_addresses:
        indicators.append(
            AntiDebugIndicator(
                "api-hashing-candidate", "instruction", "API hashing loop candidate", "medium",
                tuple((list(rotate_addresses) + list(arithmetic_addresses))[:16]),
                "동적 API 해석과 Rotate·Hash 연산이 함께 보이지만 실제 Hash Algorithm과 대상 API는 아직 복원하지 않았습니다.",
            )
        )

    syscalls = _direct_syscall_addresses(instructions)
    if syscalls:
        indicators.append(
            AntiDebugIndicator(
                "direct-syscall", "instruction", "Direct system-call instruction", "medium",
                syscalls,
                "직접 System Call은 User-mode Hook 우회에 쓰일 수 있지만 Runtime·보안 제품 코드에서도 사용됩니다.",
            )
        )

    callbacks = tuple(int(value) for value in tls_callbacks)
    if callbacks:
        callback_evidence = tuple(f"TLS callback VA 0x{value:x}" for value in callbacks[:32])
        indicators.append(
            AntiDebugIndicator(
                "tls-callbacks", "metadata", "Pre-entry TLS callback execution", "low",
                callback_evidence,
                "TLS Callback은 Entry Point 이전에 실행되지만 그 존재만으로 안티 디버깅을 의미하지 않습니다.",
            )
        )
        anti_mnemonics = {"rdtsc", "rdtscp", "int3", "icebp", "syscall", "sysenter"}
        nearby = []
        for item in instructions:
            address = int(item.get("address", 0))
            if any(callback <= address < callback + 0x100 for callback in callbacks):
                if str(item.get("mnemonic", "")).lower() in anti_mnemonics:
                    nearby.append(
                        f"TLS+0x{address - max(c for c in callbacks if c <= address):x}: "
                        f"0x{address:x} {item.get('mnemonic', '')} {item.get('operands', '')}".rstrip()
                    )
        if nearby:
            indicators.append(
                AntiDebugIndicator(
                    "tls-early-check", "xref", "Anti-analysis instruction near TLS callback",
                    "high", tuple(nearby[:16]),
                    "Entry Point 이전 TLS Callback 범위에서 안티 분석 관련 명령 후보가 확인됐습니다.",
                )
            )
    timing = _instruction_addresses(instructions, {"rdtsc", "rdtscp"})
    if timing:
        indicators.append(
            AntiDebugIndicator(
                "instruction-timing", "instruction", "CPU timestamp counter check",
                "medium" if len(timing) > 1 else "low", timing,
                "Timestamp counter는 실행 시간 차이를 검사할 수 있지만 성능 측정 코드에서도 사용됩니다.",
            )
        )
    breakpoints = _breakpoint_addresses(instructions)
    if breakpoints:
        indicators.append(
            AntiDebugIndicator(
                "instruction-exception", "instruction", "Breakpoint or exception instruction",
                "low", breakpoints,
                "INT3·INT2D·ICEBP는 예외 기반 탐지에 사용될 수 있으나 Padding이나 정상 Debug Break일 수도 있습니다.",
            )
        )
    peb = _operand_addresses(instructions, ("fs:[0x30]", "fs:[30h]", "gs:[0x60]", "gs:[60h]"))
    if peb:
        indicators.append(
            AntiDebugIndicator(
                "instruction-peb", "instruction", "Direct PEB access candidate", "medium", peb,
                "PEB 접근은 BeingDebugged·NtGlobalFlag 확인에 사용될 수 있지만 Loader 정보 접근일 수도 있습니다.",
            )
        )
    debug_registers = _operand_addresses(
        instructions, tuple(f"dr{index}" for index in range(8))
    )
    if debug_registers:
        indicators.append(
            AntiDebugIndicator(
                "instruction-debug-register", "instruction", "Hardware debug register access",
                "medium", debug_registers,
                "DR0~DR7 접근은 Hardware Breakpoint 확인 후보입니다.",
            )
        )

    strings = _debugger_strings(Path(path))
    if strings:
        indicators.append(
            AntiDebugIndicator(
                "string-debugger-tools", "string", "Debugger tool name strings", "low",
                tuple(strings),
                "도구 이름 문자열만으로 비교·실행 경로나 안티 디버깅 동작을 확정할 수 없습니다.",
            )
        )

    medium_categories = {item.category for item in indicators if item.confidence == "medium"}
    if any(item.confidence == "high" for item in indicators):
        assessment = "strong-candidate"
    elif len(medium_categories) >= 2 or sum(item.confidence == "medium" for item in indicators) >= 3:
        assessment = "strong-candidate"
    elif any(item.confidence == "medium" for item in indicators):
        assessment = "moderate-candidate"
    elif indicators:
        assessment = "weak-candidate"
    else:
        assessment = "no-static-indicator"
    return AntiDebugResult(
        assessment,
        len(indicators),
        tuple(indicators),
        (
            "Import 존재는 실제 API 호출을 의미하지 않으며 현재 Call XREF는 확정하지 않습니다.",
            "API Hashing은 현재 Rotate·Hash Loop 후보까지만 식별하며 Hash Algorithm과 API 이름을 완전히 복원하지 않습니다.",
            "Dynamic Resolution과 Direct Syscall 지표는 기능 존재를 뜻하며 실제 안티 디버깅 목적은 추가 Control Flow 검증이 필요합니다.",
            "런타임 복호화, 자기 수정 코드와 실행 중 생성되는 TLS·Exception 동작은 정적으로 놓칠 수 있습니다.",
            "정적 지표가 없다는 결과는 안티 디버깅 기법이 없음을 보장하지 않습니다.",
        ),
    )


def _instruction_addresses(instructions: list[dict[str, Any]], names: set[str]) -> tuple[str, ...]:
    return tuple(
        f"0x{item.get('address', 0):x}: {item.get('mnemonic', '')} {item.get('operands', '')}".rstrip()
        for item in instructions if str(item.get("mnemonic", "")).lower() in names
    )[:16]


def _breakpoint_addresses(instructions: list[dict[str, Any]]) -> tuple[str, ...]:
    matches = []
    for item in instructions:
        mnemonic = str(item.get("mnemonic", "")).lower()
        operands = str(item.get("operands", "")).lower()
        if mnemonic in {"int3", "icebp"} or (mnemonic == "int" and operands in {"0x2d", "2dh"}):
            matches.append(f"0x{item.get('address', 0):x}: {mnemonic} {operands}".rstrip())
    return tuple(matches[:16])


def _operand_addresses(instructions: list[dict[str, Any]], needles: tuple[str, ...]) -> tuple[str, ...]:
    matches = []
    normalized = tuple(value.lower() for value in needles)
    for item in instructions:
        operands = str(item.get("operands", "")).lower().replace(" ", "")
        if any(needle.replace(" ", "") in operands for needle in normalized):
            matches.append(
                f"0x{item.get('address', 0):x}: {item.get('mnemonic', '')} {item.get('operands', '')}".rstrip()
            )
    return tuple(matches[:16])


def _debugger_strings(path: Path) -> list[str]:
    with path.open("rb") as stream:
        payload = stream.read(64 * 1024 * 1024)
    ascii_text = payload.decode("latin-1", "ignore").lower()
    utf16_text = payload.decode("utf-16le", "ignore").lower()
    found = []
    for name in _DEBUGGER_NAMES:
        if re.search(re.escape(name), ascii_text) or re.search(re.escape(name), utf16_text):
            found.append(name)
    return found


def _direct_syscall_addresses(instructions: list[dict[str, Any]]) -> tuple[str, ...]:
    matches = []
    for item in instructions:
        mnemonic = str(item.get("mnemonic", "")).lower()
        operands = str(item.get("operands", "")).lower()
        if mnemonic in {"syscall", "sysenter"} or (
            mnemonic == "int" and operands in {"0x2e", "2eh"}
        ):
            matches.append(
                f"0x{item.get('address', 0):x}: {mnemonic} {operands}".rstrip()
            )
    return tuple(matches[:32])
