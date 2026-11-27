"""Flag a PE's risky imported APIs to focus manual reverse engineering.

When opening an unfamiliar binary the first question is where to look. The
imported API set answers a lot of it: a program that imports ``strcpy`` and
``system`` has a different attack surface than one that does not. Twilight
already parses the import table, so this classifies the imports that commonly
sit next to memory-safety, command-execution, library-loading and
process-injection bugs, and points the analyst at them first.

Importing an API is not a vulnerability — it is a lead. Each match carries the
weakness class it relates to and a note, never a verdict.
"""

from __future__ import annotations

from dataclasses import dataclass

from twilight.pe_imports import PeImport

# Exact API names (lowercased) that are worth a second look, mapped to
# (category, risk, CWE, note). A/W/Ex variants are listed explicitly.
_DANGEROUS_APIS: dict[str, tuple[str, str, str, str]] = {}


def _register(names: str, category: str, risk: str, cwe: str, note: str) -> None:
    for name in names.split():
        _DANGEROUS_APIS[name.lower()] = (category, risk, cwe, note)


_register(
    "strcpy strcpya lstrcpy lstrcpya lstrcpyw strcat strcata lstrcat lstrcatw "
    "gets getws strncpy strncat memcpy memmove copymemory rtlcopymemory "
    "stpcpy wcscpy wcscat sprintf _sprintf vsprintf wsprintfa wsprintfw swprintf",
    "memory-unsafe", "high", "CWE-120",
    "Unbounded or easily misused buffer write; check the destination size.",
)
_register(
    "printf fprintf vprintf vfprintf syslog",
    "format-string", "medium", "CWE-134",
    "Format-string sink; a vulnerability if the format comes from input.",
)
_register(
    "scanf sscanf swscanf fscanf vscanf",
    "input-parse", "medium", "CWE-120",
    "Unbounded field conversion; %s without a width can overflow.",
)
_register(
    "system _system _wsystem popen _popen winexec "
    "shellexecutea shellexecutew shellexecuteexa shellexecuteexw "
    "createprocessa createprocessw createprocessasusera createprocessasuserw "
    "execl execlp execle execv execvp execvpe "
    "_spawnl _spawnv _wspawnl",
    "command-exec", "high", "CWE-78",
    "Launches a process or shell; trace how the command line is built.",
)
_register(
    "loadlibrarya loadlibraryw loadlibraryexa loadlibraryexw ldrloaddll "
    "dlopen getprocaddress dlsym",
    "library-load", "medium", "CWE-114",
    "Dynamic module/symbol resolution; a search-order or path lead.",
)
_register(
    "virtualallocex writeprocessmemory createremotethread ntcreatethreadex "
    "queueuserapc setwindowshookexa setwindowshookexw rtlcreateuserthread "
    "mapviewoffile ntmapviewofsection",
    "process-inject", "high", "CWE-94",
    "Primitive used to run code in another process; review the data path.",
)
_register(
    "rand srand random mt19937 md5init md5update",
    "weak-primitive", "low", "CWE-338",
    "Weak randomness or hashing if used for security decisions.",
)

_RISK_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass(frozen=True, slots=True)
class SurfaceMatch:
    api: str
    dll: str
    category: str
    risk: str
    cwe: str
    note: str


@dataclass(frozen=True, slots=True)
class AttackSurface:
    matches: tuple[SurfaceMatch, ...]

    @property
    def categories(self) -> tuple[str, ...]:
        seen: list[str] = []
        for match in self.matches:
            if match.category not in seen:
                seen.append(match.category)
        return tuple(seen)

    def by_category(self) -> dict[str, tuple[SurfaceMatch, ...]]:
        grouped: dict[str, list[SurfaceMatch]] = {}
        for match in self.matches:
            grouped.setdefault(match.category, []).append(match)
        return {key: tuple(value) for key, value in grouped.items()}

    def highest_risk(self) -> str | None:
        if not self.matches:
            return None
        return min((m.risk for m in self.matches), key=lambda r: _RISK_ORDER[r])


def analyze_attack_surface(imports: tuple[PeImport, ...]) -> AttackSurface:
    """Classify the dangerous APIs in a parsed import table, highest risk first.

    Each distinct (api, dll) pair is reported once, ordered by risk then name so
    an analyst sees the strongest leads at the top.
    """

    matches: list[SurfaceMatch] = []
    seen: set[tuple[str, str]] = set()
    for item in imports:
        if item.name is None:
            continue
        info = _DANGEROUS_APIS.get(item.name.lower())
        if info is None:
            continue
        key = (item.name, item.dll)
        if key in seen:
            continue
        seen.add(key)
        category, risk, cwe, note = info
        matches.append(
            SurfaceMatch(item.name, item.dll, category, risk, cwe, note)
        )
    matches.sort(key=lambda m: (_RISK_ORDER[m.risk], m.category, m.api.lower()))
    return AttackSurface(tuple(matches))
