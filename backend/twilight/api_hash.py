from __future__ import annotations

from bisect import bisect_right
from dataclasses import asdict, dataclass
import hashlib
import json
import re
import zlib
from typing import Any, Callable, Iterable


API_HASH_MODEL_VERSION = "1.0"
MAX_DICTIONARY_CANDIDATES = 16
_HEX_IMMEDIATE = re.compile(r"(?<![\w])0x([0-9a-fA-F]{1,16})(?![\w])")
_DECIMAL_IMMEDIATE = re.compile(r"(?<![\w])-?[0-9]{6,10}(?![\w])")
_CONSTANT_MNEMONICS = {
    "add", "and", "cmp", "lea", "mov", "movabs", "or", "push", "sub", "test",
    "xor",
}
_RESOLVER_NAMES = {
    "getprocaddress",
    "ldrgetprocedureaddress",
    "ldrloaddll",
    "loadlibrarya",
    "loadlibraryexa",
    "loadlibraryexw",
    "loadlibraryw",
}


@dataclass(frozen=True, slots=True)
class ApiHashMatch:
    address: int
    function_address: int
    immediate: int
    immediate_hex: str
    instruction: str
    algorithm: str
    candidates: tuple[str, ...]
    candidate_count: int
    candidates_truncated: bool
    confidence: str
    evidence: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ApiHashAnalysisResult:
    model_version: str
    dictionary: dict[str, Any]
    observed_constant_count: int
    match_count: int
    functions_with_matches: tuple[int, ...]
    matches: tuple[ApiHashMatch, ...]
    truncated: bool
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_version": self.model_version,
            "dictionary": dict(self.dictionary),
            "observed_constant_count": self.observed_constant_count,
            "match_count": self.match_count,
            "functions_with_matches": list(self.functions_with_matches),
            "matches": [asdict(item) for item in self.matches],
            "truncated": self.truncated,
            "limitations": list(self.limitations),
        }


_API_DICTIONARY = (
    ("kernel32.dll", "AddVectoredExceptionHandler"),
    ("kernel32.dll", "CloseHandle"),
    ("kernel32.dll", "CopyFileA"),
    ("kernel32.dll", "CopyFileW"),
    ("kernel32.dll", "CreateFileA"),
    ("kernel32.dll", "CreateFileW"),
    ("kernel32.dll", "CreateProcessA"),
    ("kernel32.dll", "CreateProcessW"),
    ("kernel32.dll", "CreateRemoteThread"),
    ("kernel32.dll", "CreateThread"),
    ("kernel32.dll", "DeleteFileA"),
    ("kernel32.dll", "DeleteFileW"),
    ("kernel32.dll", "ExitProcess"),
    ("kernel32.dll", "FindFirstFileA"),
    ("kernel32.dll", "FindFirstFileW"),
    ("kernel32.dll", "FindNextFileA"),
    ("kernel32.dll", "FindNextFileW"),
    ("kernel32.dll", "FreeLibrary"),
    ("kernel32.dll", "GetCurrentProcess"),
    ("kernel32.dll", "GetCurrentProcessId"),
    ("kernel32.dll", "GetCurrentThread"),
    ("kernel32.dll", "GetCurrentThreadId"),
    ("kernel32.dll", "GetLastError"),
    ("kernel32.dll", "GetModuleFileNameA"),
    ("kernel32.dll", "GetModuleFileNameW"),
    ("kernel32.dll", "GetModuleHandleA"),
    ("kernel32.dll", "GetModuleHandleW"),
    ("kernel32.dll", "GetProcAddress"),
    ("kernel32.dll", "GetSystemDirectoryA"),
    ("kernel32.dll", "GetSystemDirectoryW"),
    ("kernel32.dll", "GetTempPathA"),
    ("kernel32.dll", "GetTempPathW"),
    ("kernel32.dll", "GetTickCount"),
    ("kernel32.dll", "GetTickCount64"),
    ("kernel32.dll", "IsDebuggerPresent"),
    ("kernel32.dll", "LoadLibraryA"),
    ("kernel32.dll", "LoadLibraryExA"),
    ("kernel32.dll", "LoadLibraryExW"),
    ("kernel32.dll", "LoadLibraryW"),
    ("kernel32.dll", "MoveFileA"),
    ("kernel32.dll", "MoveFileW"),
    ("kernel32.dll", "OpenProcess"),
    ("kernel32.dll", "QueryPerformanceCounter"),
    ("kernel32.dll", "ReadFile"),
    ("kernel32.dll", "SetFileAttributesA"),
    ("kernel32.dll", "SetFileAttributesW"),
    ("kernel32.dll", "Sleep"),
    ("kernel32.dll", "TerminateProcess"),
    ("kernel32.dll", "VirtualAlloc"),
    ("kernel32.dll", "VirtualAllocEx"),
    ("kernel32.dll", "VirtualFree"),
    ("kernel32.dll", "VirtualProtect"),
    ("kernel32.dll", "VirtualProtectEx"),
    ("kernel32.dll", "WaitForSingleObject"),
    ("kernel32.dll", "WriteFile"),
    ("kernel32.dll", "WriteProcessMemory"),
    ("ntdll.dll", "LdrGetProcedureAddress"),
    ("ntdll.dll", "LdrLoadDll"),
    ("ntdll.dll", "NtAllocateVirtualMemory"),
    ("ntdll.dll", "NtClose"),
    ("ntdll.dll", "NtCreateFile"),
    ("ntdll.dll", "NtCreateSection"),
    ("ntdll.dll", "NtCreateThreadEx"),
    ("ntdll.dll", "NtDelayExecution"),
    ("ntdll.dll", "NtMapViewOfSection"),
    ("ntdll.dll", "NtOpenProcess"),
    ("ntdll.dll", "NtProtectVirtualMemory"),
    ("ntdll.dll", "NtQueryInformationProcess"),
    ("ntdll.dll", "NtReadVirtualMemory"),
    ("ntdll.dll", "NtSetInformationThread"),
    ("ntdll.dll", "NtUnmapViewOfSection"),
    ("ntdll.dll", "NtWriteVirtualMemory"),
    ("ntdll.dll", "RtlAllocateHeap"),
    ("ntdll.dll", "RtlCreateUserThread"),
    ("ntdll.dll", "RtlFreeHeap"),
    ("ntdll.dll", "RtlInitUnicodeString"),
    ("ntdll.dll", "ZwAllocateVirtualMemory"),
    ("ntdll.dll", "ZwProtectVirtualMemory"),
    ("ntdll.dll", "ZwQueryInformationProcess"),
    ("advapi32.dll", "AdjustTokenPrivileges"),
    ("advapi32.dll", "CryptAcquireContextA"),
    ("advapi32.dll", "CryptAcquireContextW"),
    ("advapi32.dll", "OpenProcessToken"),
    ("advapi32.dll", "RegCloseKey"),
    ("advapi32.dll", "RegCreateKeyExA"),
    ("advapi32.dll", "RegCreateKeyExW"),
    ("advapi32.dll", "RegDeleteKeyA"),
    ("advapi32.dll", "RegDeleteKeyW"),
    ("advapi32.dll", "RegOpenKeyExA"),
    ("advapi32.dll", "RegOpenKeyExW"),
    ("advapi32.dll", "RegQueryValueExA"),
    ("advapi32.dll", "RegQueryValueExW"),
    ("advapi32.dll", "RegSetValueExA"),
    ("advapi32.dll", "RegSetValueExW"),
    ("advapi32.dll", "SetTokenInformation"),
    ("user32.dll", "CallWindowProcA"),
    ("user32.dll", "CallWindowProcW"),
    ("user32.dll", "EnumWindows"),
    ("user32.dll", "FindWindowA"),
    ("user32.dll", "FindWindowW"),
    ("user32.dll", "GetAsyncKeyState"),
    ("user32.dll", "GetForegroundWindow"),
    ("user32.dll", "GetWindowTextA"),
    ("user32.dll", "GetWindowTextW"),
    ("user32.dll", "MessageBoxA"),
    ("user32.dll", "MessageBoxW"),
    ("user32.dll", "SetWindowsHookExA"),
    ("user32.dll", "SetWindowsHookExW"),
    ("ws2_32.dll", "WSAStartup"),
    ("ws2_32.dll", "accept"),
    ("ws2_32.dll", "bind"),
    ("ws2_32.dll", "closesocket"),
    ("ws2_32.dll", "connect"),
    ("ws2_32.dll", "getaddrinfo"),
    ("ws2_32.dll", "gethostbyname"),
    ("ws2_32.dll", "listen"),
    ("ws2_32.dll", "recv"),
    ("ws2_32.dll", "send"),
    ("ws2_32.dll", "socket"),
    ("wininet.dll", "HttpOpenRequestA"),
    ("wininet.dll", "HttpOpenRequestW"),
    ("wininet.dll", "HttpSendRequestA"),
    ("wininet.dll", "HttpSendRequestW"),
    ("wininet.dll", "InternetConnectA"),
    ("wininet.dll", "InternetConnectW"),
    ("wininet.dll", "InternetOpenA"),
    ("wininet.dll", "InternetOpenUrlA"),
    ("wininet.dll", "InternetOpenUrlW"),
    ("wininet.dll", "InternetOpenW"),
    ("wininet.dll", "InternetReadFile"),
    ("winhttp.dll", "WinHttpConnect"),
    ("winhttp.dll", "WinHttpOpen"),
    ("winhttp.dll", "WinHttpOpenRequest"),
    ("winhttp.dll", "WinHttpReadData"),
    ("winhttp.dll", "WinHttpReceiveResponse"),
    ("winhttp.dll", "WinHttpSendRequest"),
    ("urlmon.dll", "URLDownloadToFileA"),
    ("urlmon.dll", "URLDownloadToFileW"),
    ("crypt32.dll", "CertOpenStore"),
    ("crypt32.dll", "CryptBinaryToStringA"),
    ("crypt32.dll", "CryptBinaryToStringW"),
    ("crypt32.dll", "CryptStringToBinaryA"),
    ("crypt32.dll", "CryptStringToBinaryW"),
    ("bcrypt.dll", "BCryptDecrypt"),
    ("bcrypt.dll", "BCryptEncrypt"),
    ("bcrypt.dll", "BCryptGenRandom"),
    ("bcrypt.dll", "BCryptHashData"),
    ("bcrypt.dll", "BCryptOpenAlgorithmProvider"),
    ("shell32.dll", "ShellExecuteA"),
    ("shell32.dll", "ShellExecuteExA"),
    ("shell32.dll", "ShellExecuteExW"),
    ("shell32.dll", "ShellExecuteW"),
)


def _ror32(value: int, count: int) -> int:
    count &= 31
    if count == 0:
        return value & 0xFFFFFFFF
    return ((value >> count) | (value << (32 - count))) & 0xFFFFFFFF


def _ror13_add(value: str) -> int:
    result = 0
    for byte in value.encode("ascii"):
        result = (_ror32(result, 13) + byte) & 0xFFFFFFFF
    return result


def _djb2(value: str) -> int:
    result = 5381
    for byte in value.encode("ascii"):
        result = ((result * 33) + byte) & 0xFFFFFFFF
    return result


def _fnv1a32(value: str) -> int:
    result = 0x811C9DC5
    for byte in value.encode("ascii"):
        result ^= byte
        result = (result * 0x01000193) & 0xFFFFFFFF
    return result


def _sdbm(value: str) -> int:
    result = 0
    for byte in value.encode("ascii"):
        result = (byte + (result << 6) + (result << 16) - result) & 0xFFFFFFFF
    return result


def _jenkins_oaat(value: str) -> int:
    result = 0
    for byte in value.encode("ascii"):
        result = (result + byte) & 0xFFFFFFFF
        result = (result + (result << 10)) & 0xFFFFFFFF
        result ^= result >> 6
    result = (result + (result << 3)) & 0xFFFFFFFF
    result ^= result >> 11
    return (result + (result << 15)) & 0xFFFFFFFF


_ALGORITHMS: tuple[tuple[str, Callable[[str], int]], ...] = (
    ("ror13-add-ascii", _ror13_add),
    ("ror13-add-uppercase-ascii", lambda value: _ror13_add(value.upper())),
    ("djb2-ascii", _djb2),
    ("fnv1a32-ascii", _fnv1a32),
    ("crc32-ascii", lambda value: zlib.crc32(value.encode("ascii")) & 0xFFFFFFFF),
    ("sdbm-ascii", _sdbm),
    ("jenkins-oaat-ascii", _jenkins_oaat),
)
_ALGORITHM_BY_NAME = dict(_ALGORITHMS)


def hash_api_name(name: str, algorithm: str) -> int:
    function = _ALGORITHM_BY_NAME.get(algorithm)
    if function is None:
        raise ValueError(f"unsupported API hash algorithm: {algorithm}")
    try:
        return function(name)
    except UnicodeEncodeError as exc:
        raise ValueError("API hash names must be ASCII") from exc


def analyze_api_hashes(
    disassembly: dict[str, Any] | None,
    control_flow: dict[str, Any] | None,
    cross_references: dict[str, Any] | None,
    *,
    max_matches: int = 5_000,
    max_constants: int = 100_000,
) -> ApiHashAnalysisResult:
    if not 1 <= max_matches <= 50_000:
        raise ValueError("max_matches must be from 1 to 50000")
    if not 1 <= max_constants <= 200_000:
        raise ValueError("max_constants must be from 1 to 200000")
    instructions = _mapping_rows(disassembly, "instructions", 200_000)
    block_rows = _mapping_rows(control_flow, "basic_blocks", 200_000)
    starts, ranges = _block_ranges(block_rows)
    signals: dict[int, set[str]] = {}
    for row in instructions:
        address = _integer(row.get("address"))
        if address is None:
            continue
        function = _owner(address, starts, ranges)
        if function is None:
            continue
        mnemonic = str(row.get("mnemonic", "")).casefold()
        values = signals.setdefault(function, set())
        if mnemonic in {"ror", "rol"}:
            values.add("rotate")
        if mnemonic in {"crc32", "imul"}:
            values.add("hash-arithmetic")
        target = row.get("target_address")
        if (
            str(row.get("flow", "")) in {"branch", "jump"}
            and isinstance(target, int)
            and not isinstance(target, bool)
            and target < address
        ):
            values.add("backward-branch")
    for row in _mapping_rows(cross_references, "records", 100_000):
        if row.get("kind") != "import":
            continue
        name = str(row.get("symbol", "")).rsplit("!", 1)[-1].casefold()
        if name not in _RESOLVER_NAMES:
            continue
        source = _integer(row.get("source"))
        if source is None:
            continue
        function = _owner(source, starts, ranges)
        if function is not None:
            signals.setdefault(function, set()).add("resolver-xref")

    lookup = _dictionary_lookup()
    matches: list[ApiHashMatch] = []
    observed: set[tuple[int, int]] = set()
    functions: set[int] = set()
    truncated = False
    for row in instructions:
        address = _integer(row.get("address"))
        if address is None:
            continue
        function = _owner(address, starts, ranges)
        if function is None:
            continue
        function_signals = signals.get(function, set())
        confidence = _confidence(function_signals)
        if confidence is None:
            continue
        mnemonic = str(row.get("mnemonic", "")).casefold()
        if mnemonic not in _CONSTANT_MNEMONICS:
            continue
        instruction = (
            f"{row.get('mnemonic', '')} {row.get('operands', '')}".strip()
        )
        for immediate in _immediates(str(row.get("operands", ""))):
            observed.add((address, immediate))
            if len(observed) > max_constants:
                truncated = True
                break
            for algorithm, candidates in lookup.get(immediate, ()):
                all_candidates = tuple(candidates)
                matches.append(
                    ApiHashMatch(
                        address=address,
                        function_address=function,
                        immediate=immediate,
                        immediate_hex=f"0x{immediate:08x}",
                        instruction=instruction,
                        algorithm=algorithm,
                        candidates=all_candidates[:MAX_DICTIONARY_CANDIDATES],
                        candidate_count=len(all_candidates),
                        candidates_truncated=(
                            len(all_candidates) > MAX_DICTIONARY_CANDIDATES
                        ),
                        confidence=confidence,
                        evidence=tuple(sorted(function_signals)),
                    )
                )
                functions.add(function)
                if len(matches) >= max_matches:
                    truncated = True
                    break
            if truncated and (
                len(observed) > max_constants
                or len(matches) >= max_matches
            ):
                break
        if truncated and (
            len(observed) > max_constants
            or len(matches) >= max_matches
        ):
            break
    matches.sort(
        key=lambda item: (
            item.address,
            item.immediate,
            item.algorithm,
            item.candidates,
        )
    )
    return ApiHashAnalysisResult(
        model_version=API_HASH_MODEL_VERSION,
        dictionary=_dictionary_metadata(),
        observed_constant_count=min(len(observed), max_constants),
        match_count=len(matches),
        functions_with_matches=tuple(sorted(functions)),
        matches=tuple(matches),
        truncated=truncated,
        limitations=_LIMITATIONS,
    )


def _dictionary_lookup() -> dict[int, tuple[tuple[str, tuple[str, ...]], ...]]:
    by_value: dict[int, dict[str, set[str]]] = {}
    for dll, name in _API_DICTIONARY:
        label = f"{dll}!{name}"
        for algorithm, function in _ALGORITHMS:
            value = function(name)
            by_value.setdefault(value, {}).setdefault(algorithm, set()).add(label)
    return {
        value: tuple(
            (algorithm, tuple(sorted(candidates)))
            for algorithm, candidates in sorted(algorithms.items())
        )
        for value, algorithms in by_value.items()
    }


def _dictionary_metadata() -> dict[str, Any]:
    payload = {
        "version": "1.0",
        "input": "ASCII export name only",
        "algorithms": [name for name, _function in _ALGORITHMS],
        "entries": [
            {"dll": dll, "name": name}
            for dll, name in _API_DICTIONARY
        ],
    }
    encoded = json.dumps(
        payload,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    return {
        "version": payload["version"],
        "input": payload["input"],
        "algorithm_count": len(_ALGORITHMS),
        "api_name_count": len(_API_DICTIONARY),
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "algorithms": payload["algorithms"],
    }


def _block_ranges(
    rows: Iterable[dict[str, Any]],
) -> tuple[list[int], list[tuple[int, int, int]]]:
    values = []
    for row in rows:
        start = _integer(row.get("start"))
        end = _integer(row.get("end"))
        function = _integer(row.get("function_address"))
        if (
            start is None
            or end is None
            or function is None
            or end <= start
        ):
            continue
        values.append((start, end, function))
    values.sort()
    return [start for start, _end, _function in values], values


def _mapping_rows(
    document: dict[str, Any] | None,
    key: str,
    limit: int,
) -> list[dict[str, Any]]:
    if not isinstance(document, dict):
        return []
    rows = document.get(key)
    if not isinstance(rows, (list, tuple)):
        return []
    return [row for row in rows[:limit] if isinstance(row, dict)]


def _integer(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _owner(
    address: int,
    starts: list[int],
    ranges: list[tuple[int, int, int]],
) -> int | None:
    index = bisect_right(starts, address) - 1
    if index < 0:
        return None
    start, end, function = ranges[index]
    return function if start <= address < end else None


def _confidence(signals: set[str]) -> str | None:
    has_hash = bool({"rotate", "hash-arithmetic"} & signals)
    has_loop = "backward-branch" in signals
    has_resolver = "resolver-xref" in signals
    if has_hash and has_loop and has_resolver:
        return "high"
    if has_hash and has_loop:
        return "medium"
    if has_hash and has_resolver:
        return "medium"
    return None


def _immediates(operands: str) -> tuple[int, ...]:
    values: set[int] = set()
    for match in _HEX_IMMEDIATE.finditer(operands):
        value = int(match.group(1), 16)
        if value <= 0xFFFFFFFF:
            values.add(value)
        elif value >> 32 == 0xFFFFFFFF:
            values.add(value & 0xFFFFFFFF)
    for match in _DECIMAL_IMMEDIATE.finditer(operands):
        value = int(match.group(0), 10)
        if -0x80000000 <= value <= 0xFFFFFFFF:
            values.add(value & 0xFFFFFFFF)
    return tuple(sorted(values))


_LIMITATIONS = (
    "Hash 일치는 내장 Windows API Export 이름 사전과 명시된 32-bit Algorithm의 정적 후보이며 원래 API를 확정하지 않습니다.",
    "Hash 충돌, 대소문자·DLL 이름 결합·Seed·Salt·변형 Algorithm 때문에 오탐·누락될 수 있습니다.",
    "함수 범위의 Rotate·Hash 연산, 역방향 분기와 Resolver XREF를 근거로 제한하며 실제 Loop 실행이나 API 호출을 증명하지 않습니다.",
    "패킹·런타임 복호화·동적 생성 상수와 Indirect Control Flow는 이 오프라인 단계에서 복원하지 않습니다.",
)
