"""Persistent, user-selected host tool connections.

Connections only record an absolute executable path.  They never download,
launch, copy, or modify the selected external tool.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Mapping


_SCHEMA_VERSION = "1.0"
_MAX_DOCUMENT_BYTES = 1024 * 1024
_MAX_CONNECTIONS = 128
_COMMAND_KEY = re.compile(r"[a-z0-9_.-]{1,128}")


class ToolConnectionError(ValueError):
    """Raised when a manual connection document or selection is invalid."""


def default_tool_connection_path(
    environment: Mapping[str, str] | None = None,
) -> Path:
    env = os.environ if environment is None else environment
    explicit = env.get("TWILIGHT_TOOL_CONNECTIONS")
    if explicit:
        return Path(explicit).expanduser().resolve()
    if os.name == "nt" and env.get("LOCALAPPDATA"):
        return (
            Path(env["LOCALAPPDATA"]) / "TWILIGHT" / "config" / "tool-connections.json"
        ).resolve()
    home = Path(env.get("HOME", str(Path.home()))).expanduser()
    return (home / ".twilight" / "tool-connections.json").resolve()


def _command_key(command: str) -> str:
    key = Path(str(command)).stem.casefold()
    if not _COMMAND_KEY.fullmatch(key):
        raise ToolConnectionError("도구 실행 파일 이름이 안전한 형식이 아닙니다.")
    return key


def resolve_tool_selection(command: str, selection: str | os.PathLike[str]) -> str:
    """Resolve a selected executable or install directory to the required CLI."""

    key = _command_key(command)
    try:
        selected = Path(selection).expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ToolConnectionError(f"선택한 경로를 열 수 없습니다: {exc}") from exc

    candidates: list[Path] = []

    def add(candidate: Path) -> None:
        if candidate not in candidates:
            candidates.append(candidate)

    roots: list[Path] = []
    if selected.is_file():
        add(selected)
        roots.append(selected.parent)
    elif selected.is_dir():
        roots.append(selected)
    else:
        raise ToolConnectionError("일반 실행 파일 또는 설치 폴더를 선택하세요.")

    names = (command, f"{key}.exe", f"{key}.bat", f"{key}.cmd", key)
    for root in roots:
        for name in names:
            add(root / name)
            add(root / "bin" / name)
            add(root / "support" / name)

    if key == "analyzeheadless":
        for root in roots:
            add(root / "support" / "analyzeHeadless.bat")
            add(root / "support" / "analyzeHeadless")
            for child in sorted(root.glob("ghidra*"), reverse=True):
                add(child / "support" / "analyzeHeadless.bat")
                add(child / "support" / "analyzeHeadless")
    elif key == "tshark":
        for root in roots:
            add(root / "tshark.exe")
            add(root / "tshark")

    for candidate in candidates:
        try:
            resolved = candidate.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if resolved.is_file() and resolved.stem.casefold() == key:
            return str(resolved)

    if key == "analyzeheadless":
        expected = "Ghidra 폴더, ghidraRun.bat 또는 support/analyzeHeadless.bat"
    elif key == "tshark":
        expected = "Wireshark 폴더, Wireshark.exe 또는 tshark.exe"
    else:
        expected = f"{Path(command).name} 실행 파일 또는 이를 포함한 폴더"
    raise ToolConnectionError(f"필요한 실행 엔진을 찾지 못했습니다. 선택 대상: {expected}")


class ToolConnectionStore:
    def __init__(
        self,
        path: str | os.PathLike[str] | None = None,
        *,
        environment: Mapping[str, str] | None = None,
    ) -> None:
        self.path = (
            Path(path).expanduser().resolve()
            if path is not None
            else default_tool_connection_path(environment)
        )

    def configured_path(self, command: str) -> str | None:
        try:
            return self._read().get(_command_key(command))
        except (OSError, ToolConnectionError):
            return None

    def resolve(self, command: str) -> str | None:
        configured = self.configured_path(command)
        if not configured:
            return None
        try:
            path = Path(configured).expanduser().resolve(strict=True)
        except (OSError, RuntimeError):
            return None
        if not path.is_file() or path.stem.casefold() != _command_key(command):
            return None
        return str(path)

    def connect(self, command: str, selection: str | os.PathLike[str]) -> str:
        resolved = resolve_tool_selection(command, selection)
        connections = self._read()
        connections[_command_key(command)] = resolved
        self._write(connections)
        return resolved

    def disconnect(self, command: str) -> bool:
        connections = self._read()
        removed = connections.pop(_command_key(command), None) is not None
        if removed:
            self._write(connections)
        return removed

    def _read(self) -> dict[str, str]:
        if not self.path.exists():
            return {}
        if self.path.is_symlink() or not self.path.is_file():
            raise ToolConnectionError("도구 연결 설정은 일반 파일이어야 합니다.")
        try:
            if self.path.stat().st_size > _MAX_DOCUMENT_BYTES:
                raise ToolConnectionError("도구 연결 설정 파일이 허용 크기를 넘었습니다.")
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ToolConnectionError(f"도구 연결 설정을 읽을 수 없습니다: {exc}") from exc
        if not isinstance(document, dict) or document.get("schema_version") != _SCHEMA_VERSION:
            raise ToolConnectionError("도구 연결 설정 Schema가 올바르지 않습니다.")
        values = document.get("connections")
        if not isinstance(values, dict) or len(values) > _MAX_CONNECTIONS:
            raise ToolConnectionError("도구 연결 목록이 올바르지 않습니다.")
        connections: dict[str, str] = {}
        for key, value in values.items():
            if not isinstance(key, str) or not _COMMAND_KEY.fullmatch(key):
                raise ToolConnectionError("도구 연결 이름이 올바르지 않습니다.")
            if not isinstance(value, str) or not value or len(value) > 32767:
                raise ToolConnectionError("도구 연결 경로가 올바르지 않습니다.")
            connections[key] = value
        return connections

    def _write(self, connections: Mapping[str, str]) -> None:
        if len(connections) > _MAX_CONNECTIONS:
            raise ToolConnectionError("도구 연결은 최대 128개까지 저장할 수 있습니다.")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        document = {
            "schema_version": _SCHEMA_VERSION,
            "connections": dict(sorted(connections.items())),
        }
        temporary: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=".tool-connections-",
                suffix=".tmp",
                delete=False,
            ) as stream:
                json.dump(document, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
                temporary = Path(stream.name)
            os.replace(temporary, self.path)
        except OSError as exc:
            raise ToolConnectionError(f"도구 연결 설정을 저장할 수 없습니다: {exc}") from exc
        finally:
            if temporary is not None and temporary.exists():
                try:
                    temporary.unlink()
                except OSError:
                    pass
