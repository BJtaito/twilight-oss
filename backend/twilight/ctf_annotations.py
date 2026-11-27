from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


DOCUMENT_TYPE = "twilight-ctf-annotations"
SCHEMA_VERSION = "1.0"
MAX_ALIASES = 4096
MAX_MARKERS = 16384
MAX_ALIAS_LENGTH = 128

MARKER_COLORS: dict[str, tuple[str, str]] = {
    "yellow": ("노랑", "#fff2a8"),
    "green": ("연두", "#c9f7c5"),
    "cyan": ("하늘", "#bdeef8"),
    "pink": ("분홍", "#ffd0df"),
}

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_ADDRESS_PATTERN = re.compile(r"^0x[0-9a-f]{1,16}$")


@dataclass(frozen=True, slots=True)
class CtfAnnotations:
    function_aliases: dict[int, str]
    markers: dict[int, str]


def sample_sha256(primary: object) -> str | None:
    """Return the analyzed file digest without inspecting the target again."""

    evidence = getattr(primary, "evidence", ()) or ()
    for entry in evidence:
        evidence_id = (
            entry.get("id") if isinstance(entry, dict) else getattr(entry, "id", None)
        )
        if evidence_id != "file.sha256":
            continue
        value = (
            entry.get("value")
            if isinstance(entry, dict)
            else getattr(entry, "value", None)
        )
        if isinstance(value, str) and _SHA256_PATTERN.fullmatch(value.casefold()):
            return value.casefold()
    return None


def annotation_path(workspace: str | os.PathLike[str], sha256: str) -> Path:
    digest = _validate_sha256(sha256)
    return Path(workspace).expanduser().resolve() / "annotations" / f"{digest}.json"


def load_ctf_annotations(
    workspace: str | os.PathLike[str], sha256: str
) -> CtfAnnotations:
    path = annotation_path(workspace, sha256)
    if path.is_symlink():
        raise ValueError("CTF annotation path must not be a symbolic link")
    if not path.exists():
        return CtfAnnotations({}, {})
    if not path.is_file():
        raise ValueError("CTF annotation path must be a regular file")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid CTF annotation file: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError("CTF annotation document must be an object")
    if document.get("document_type") != DOCUMENT_TYPE:
        raise ValueError("unsupported CTF annotation document type")
    if document.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("unsupported CTF annotation schema version")
    if document.get("sample_sha256") != _validate_sha256(sha256):
        raise ValueError("CTF annotation digest does not match the analyzed file")
    return CtfAnnotations(
        _parse_aliases(document.get("function_aliases", {})),
        _parse_markers(document.get("markers", {})),
    )


def save_ctf_annotations(
    workspace: str | os.PathLike[str],
    sha256: str,
    *,
    function_aliases: Mapping[int, str],
    markers: Mapping[int, str],
) -> Path:
    path = annotation_path(workspace, sha256)
    aliases = _normalize_aliases(function_aliases)
    normalized_markers = _normalize_markers(markers)
    directory = path.parent
    directory.mkdir(parents=True, exist_ok=True)
    if directory.is_symlink():
        raise ValueError("CTF annotation directory must not be a symbolic link")
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError("CTF annotation path must be a regular file")

    document = {
        "document_type": DOCUMENT_TYPE,
        "schema_version": SCHEMA_VERSION,
        "sample_sha256": _validate_sha256(sha256),
        "function_aliases": {
            _address_key(address): value for address, value in sorted(aliases.items())
        },
        "markers": {
            _address_key(address): value
            for address, value in sorted(normalized_markers.items())
        },
    }
    payload = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=directory,
            prefix=f".{path.stem}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary_name = handle.name
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, path)
    finally:
        if temporary_name:
            try:
                Path(temporary_name).unlink(missing_ok=True)
            except OSError:
                pass
    return path


def _validate_sha256(value: str) -> str:
    normalized = str(value).casefold()
    if not _SHA256_PATTERN.fullmatch(normalized):
        raise ValueError("sample SHA-256 must contain exactly 64 hexadecimal characters")
    return normalized


def _address_key(address: int) -> str:
    if not isinstance(address, int) or isinstance(address, bool):
        raise ValueError("annotation address must be an integer")
    if not 0 <= address <= 0xFFFFFFFFFFFFFFFF:
        raise ValueError("annotation address is outside the 64-bit range")
    return f"0x{address:x}"


def _parse_address(value: object) -> int:
    if not isinstance(value, str) or not _ADDRESS_PATTERN.fullmatch(value):
        raise ValueError("annotation address must be a canonical lowercase hexadecimal key")
    return int(value, 16)


def _normalize_alias(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("function alias must be text")
    alias = value.strip()
    if not alias or len(alias) > MAX_ALIAS_LENGTH:
        raise ValueError(f"function alias must contain 1-{MAX_ALIAS_LENGTH} characters")
    if any(ord(character) < 32 or ord(character) == 127 for character in alias):
        raise ValueError("function alias must not contain control characters")
    return alias


def _parse_aliases(value: object) -> dict[int, str]:
    if not isinstance(value, dict) or len(value) > MAX_ALIASES:
        raise ValueError("function_aliases must be a bounded object")
    return {_parse_address(key): _normalize_alias(alias) for key, alias in value.items()}


def _parse_markers(value: object) -> dict[int, str]:
    if not isinstance(value, dict) or len(value) > MAX_MARKERS:
        raise ValueError("markers must be a bounded object")
    markers: dict[int, str] = {}
    for key, color in value.items():
        if color not in MARKER_COLORS:
            raise ValueError(f"unsupported marker color: {color}")
        markers[_parse_address(key)] = str(color)
    return markers


def _normalize_aliases(value: Mapping[int, str]) -> dict[int, str]:
    if len(value) > MAX_ALIASES:
        raise ValueError("too many function aliases")
    aliases: dict[int, str] = {}
    for address, alias in value.items():
        _address_key(address)
        aliases[int(address)] = _normalize_alias(alias)
    return aliases


def _normalize_markers(value: Mapping[int, str]) -> dict[int, str]:
    if len(value) > MAX_MARKERS:
        raise ValueError("too many markers")
    markers: dict[int, str] = {}
    for address, color in value.items():
        _address_key(address)
        if color not in MARKER_COLORS:
            raise ValueError(f"unsupported marker color: {color}")
        markers[int(address)] = str(color)
    return markers
