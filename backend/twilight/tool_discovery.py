from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Callable, Mapping

from twilight.tool_connections import ToolConnectionStore


Which = Callable[[str], str | None]


_WINDOWS_LOCATIONS: dict[str, tuple[tuple[str, str], ...]] = {
    "capa": (
        ("ProgramFiles", "capa/capa.exe"),
        ("LOCALAPPDATA", "Programs/capa/capa.exe"),
        ("LOCALAPPDATA", "Microsoft/WinGet/Links/capa.exe"),
        ("APPDATA", "Python/Python*/Scripts/capa.exe"),
        ("LOCALAPPDATA", "Programs/Python/Python*/Scripts/capa.exe"),
    ),
    "floss": (
        ("ProgramFiles", "FLOSS/floss.exe"),
        ("LOCALAPPDATA", "Programs/FLOSS/floss.exe"),
        ("LOCALAPPDATA", "Microsoft/WinGet/Links/floss.exe"),
        ("APPDATA", "Python/Python*/Scripts/floss.exe"),
        ("LOCALAPPDATA", "Programs/Python/Python*/Scripts/floss.exe"),
    ),
    "nuclei": (
        ("ProgramFiles", "Nuclei/nuclei.exe"),
        ("LOCALAPPDATA", "Programs/Nuclei/nuclei.exe"),
        ("LOCALAPPDATA", "Microsoft/WinGet/Links/nuclei.exe"),
        ("USERPROFILE", "go/bin/nuclei.exe"),
    ),
    "tshark": (
        ("WIRESHARK_HOME", "tshark.exe"),
        ("ProgramFiles", "Wireshark/tshark.exe"),
        ("ProgramFiles(x86)", "Wireshark/tshark.exe"),
        ("LOCALAPPDATA", "Programs/Wireshark/tshark.exe"),
    ),
    "zeek": (
        ("ProgramFiles", "Zeek/bin/zeek.exe"),
        ("ProgramFiles", "Zeek/zeek.exe"),
    ),
    "suricata": (
        ("ProgramFiles", "Suricata/suricata.exe"),
        ("ProgramFiles(x86)", "Suricata/suricata.exe"),
    ),
    "analyzeheadless": (
        ("GHIDRA_HOME", "support/analyzeHeadless.bat"),
        ("GHIDRA_HOME", "support/analyzeHeadless"),
        ("ProgramFiles", "Ghidra*/support/analyzeHeadless.bat"),
        ("ProgramFiles", "ghidra*/support/analyzeHeadless.bat"),
        ("LOCALAPPDATA", "Programs/Ghidra*/support/analyzeHeadless.bat"),
        ("USERPROFILE", "tools/ghidra*/support/analyzeHeadless.bat"),
        ("USERPROFILE", "ghidra*/support/analyzeHeadless.bat"),
        ("HOME", "tools/ghidra*/support/analyzeHeadless"),
        ("HOME", "ghidra*/support/analyzeHeadless"),
    ),
}


def discover_executable(
    command: str,
    *,
    environment: Mapping[str, str] | None = None,
    which: Which = shutil.which,
) -> str | None:
    """Resolve a host command through explicit, PATH, App Paths and known locations."""

    env = os.environ if environment is None else environment
    path = Path(command).expanduser()
    if path.is_absolute() or path.parent != Path("."):
        resolved = path.resolve()
        return str(resolved) if resolved.is_file() else None

    manual = ToolConnectionStore(environment=env).resolve(command)
    if manual is not None:
        return manual

    names = tuple(dict.fromkeys((command, Path(command).stem, f"{Path(command).stem}.exe")))
    for name in names:
        resolved = which(name)
        if resolved:
            candidate = Path(resolved).expanduser()
            if candidate.is_file():
                return str(candidate.resolve())

    registry = _windows_app_path(names)
    if registry is not None:
        return registry

    stem = Path(command).stem.casefold()
    for variable, relative in _WINDOWS_LOCATIONS.get(stem, ()):
        base = env.get(variable)
        if not base:
            continue
        root = Path(base).expanduser()
        matches = sorted(root.glob(relative), reverse=True) if "*" in relative else [root / relative]
        for candidate in matches:
            if candidate.is_file():
                return str(candidate.resolve())
    return None


def discover_ghidra_headless(
    *,
    environment: Mapping[str, str] | None = None,
    which: Which = shutil.which,
) -> str | None:
    """Find Ghidra's supported headless entrypoint without launching a target."""

    env = os.environ if environment is None else environment
    for command in ("analyzeHeadless.bat", "analyzeHeadless"):
        resolved = discover_executable(command, environment=env, which=which)
        if resolved:
            return resolved
    tool_root = env.get("TWILIGHT_TOOL_ROOT")
    if tool_root:
        roots = [Path(tool_root).expanduser()]
    elif os.name == "nt" and env.get("LOCALAPPDATA"):
        roots = [Path(env["LOCALAPPDATA"]) / "TWILIGHT" / "tools"]
    else:
        roots = [Path(env.get("HOME", str(Path.home()))) / ".twilight" / "tools"]
    patterns = (
        "nsa.ghidra-headless/*/*/**/support/analyzeHeadless.bat",
        "nsa.ghidra-headless/*/*/**/support/analyzeHeadless",
    )
    for root in roots:
        for pattern in patterns:
            for candidate in sorted(root.glob(pattern), reverse=True):
                if candidate.is_file():
                    return str(candidate.resolve())
    return None


def read_ghidra_version(executable: str | os.PathLike[str]) -> str | None:
    """Read Ghidra's local application.properties instead of guessing a version."""

    path = Path(executable).expanduser().resolve()
    candidates = (
        path.parent.parent / "Ghidra" / "application.properties",
        path.parent / "Ghidra" / "application.properties",
    )
    for candidate in candidates:
        try:
            lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        values: dict[str, str] = {}
        for line in lines:
            key, separator, value = line.partition("=")
            if separator:
                values[key.strip()] = value.strip()
        version = values.get("application.version")
        release = values.get("application.release.name")
        if version:
            return f"Ghidra {version}{f' {release}' if release else ''}".strip()
    return None


def _windows_app_path(names: tuple[str, ...]) -> str | None:
    if os.name != "nt":
        return None
    try:
        import winreg
    except ImportError:
        return None
    roots = (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE)
    for name in names:
        executable = name if name.casefold().endswith(".exe") else f"{name}.exe"
        key_name = rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{executable}"
        for root in roots:
            try:
                with winreg.OpenKey(root, key_name) as key:
                    value, _kind = winreg.QueryValueEx(key, None)
            except OSError:
                continue
            candidate = Path(str(value)).expanduser()
            if candidate.is_file():
                return str(candidate.resolve())
    return None
