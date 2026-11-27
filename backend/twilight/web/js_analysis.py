"""Passive review of JavaScript for bug bounty reconnaissance.

Reads saved .js files or the JavaScript responses inside a HAR export and lists
API paths and URLs, strings that look like credentials, and source map
references. Nothing is fetched: links found here are leads to check by hand,
within the program's scope. Credential-like values are never shown in full.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from twilight.local_file import LocalFileError, read_local_file
from twilight.web.har_common import HarFormatError, har_entries, redacted_path as _redacted_path
from twilight.web.scope import BountyScope

MAX_JS_BYTES = 16 * 1024 * 1024
MAX_HAR_BYTES = 64 * 1024 * 1024
MAX_INPUT_FILES = 64
MAX_ENDPOINTS = 2_000
MAX_SECRETS = 500

_STATIC = re.compile(
    r"\.(?:png|jpe?g|gif|svg|webp|ico|bmp|css|woff2?|ttf|eot|otf|mp4|webm|mp3|wav|map)(?:\?|$)",
    re.IGNORECASE,
)
_QUOTED_PATH = re.compile(r"""["'`](/[A-Za-z0-9_\-.~%/:@!$&()*+,;=]{1,200}(?:\?[^"'`\s<>]{0,200})?)["'`]""")
_URL = re.compile(r"""https?://[A-Za-z0-9.\-:\[\]]{1,255}(?:/[^\s"'`<>\\)]{0,400})?""")
_SOURCE_MAP = re.compile(r"""[#@]\s*sourceMappingURL=([^\s"'`*]{1,400})""")
_SECRET_PATTERNS = (
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "AWS 액세스 키 ID"),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
     "Google API 키 (지도 등 공개용으로 쓰는 키일 수 있음)"),
    ("stripe-live-key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b"), "Stripe 비밀 키"),
    ("slack-token", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b"), "Slack 토큰"),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "GitHub 토큰"),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "개인 키 블록"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"), "JWT"),
    ("assigned-secret",
     re.compile(r"""(?i)\b(?:api[_-]?key|secret|access[_-]?token|auth[_-]?token|password|client[_-]?secret)\b["']?\s*[:=]\s*["']([A-Za-z0-9_\-/+=.]{16,200})["']"""),
     "비밀 값으로 보이는 대입"),
)


class JsAnalysisError(ValueError):
    """An input could not be read as JavaScript or HAR."""


@dataclass(frozen=True, slots=True)
class JsSource:
    name: str
    text: str
    base_url: str | None = None  # where the script was served from, if known


@dataclass(frozen=True, slots=True)
class Endpoint:
    value: str
    source: str
    absolute: str | None
    in_scope: bool | None


@dataclass(frozen=True, slots=True)
class SecretCandidate:
    kind: str
    description: str
    masked: str
    fingerprint: str
    source: str


@dataclass(frozen=True, slots=True)
class JsAnalysis:
    sources: tuple[str, ...]
    endpoints: tuple[Endpoint, ...]
    secrets: tuple[SecretCandidate, ...]
    source_maps: tuple[str, ...]
    truncated: bool = False
    notes: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {"schema_version": 1, **asdict(self)}

    def display_text(self) -> str:
        lines = [f"Sources: {len(self.sources)}  Endpoints: {len(self.endpoints)}  "
                 f"Secret candidates: {len(self.secrets)}  Source maps: {len(self.source_maps)}"]
        if self.secrets:
            lines.append("")
            lines.append("Secret candidates (values masked):")
            lines += [f"  {item.kind}: {item.masked} sha256:{item.fingerprint}  [{item.source}]  {item.description}"
                      for item in self.secrets]
        if self.source_maps:
            lines.append("")
            lines.append("Source maps:")
            lines += [f"  {item}" for item in self.source_maps]
        if self.endpoints:
            lines.append("")
            lines.append("Endpoints:")
            for item in self.endpoints:
                scope = "" if item.in_scope is None else (" [in scope]" if item.in_scope else " [OUT OF SCOPE]")
                lines.append(f"  {item.absolute or item.value}{scope}  [{item.source}]")
        lines += ["", *[f"Note: {note}" for note in self.notes]]
        return "\n".join(lines).rstrip() + "\n"


def _redact_url(value: str) -> str:
    """Hide query values, fragments and user info; keep parameter names as leads."""
    try:
        parts = urlsplit(value)
    except ValueError:
        return value.split("?", 1)[0]
    netloc = parts.netloc.rsplit("@", 1)[-1]
    # Token-like path segments (long hex, base64ish, UUIDs) are hidden as in HAR analysis.
    path = _redacted_path(parts.path) if parts.path else ""
    query = "&".join(
        f"{name}=<redacted>" if item else name
        for name, item in parse_qsl(parts.query, keep_blank_values=True)
    ) if parts.query else ""
    if parts.query and not query:
        query = "<redacted>"
    return urlunsplit((parts.scheme, netloc, path, query, ""))


def _mask(value: str) -> tuple[str, str]:
    fingerprint = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    shown = value[:4] if len(value) > 12 else value[:2]
    return f"{shown}…({len(value)} chars)", fingerprint


def analyze_js_sources(sources: Iterable[JsSource], *, scope: BountyScope | None = None) -> JsAnalysis:
    names: list[str] = []
    endpoints: dict[str, Endpoint] = {}
    secrets: dict[tuple[str, str], SecretCandidate] = {}
    maps: dict[str, None] = {}
    truncated = False
    for source in sources:
        names.append(source.name)
        text = source.text
        for match in _secret_matches(text):
            kind, description, value = match
            masked, fingerprint = _mask(value)
            key = (kind, fingerprint)
            if key not in secrets:
                if len(secrets) >= MAX_SECRETS:
                    truncated = True
                    continue
                secrets[key] = SecretCandidate(kind, description, masked, fingerprint, source.name)
        for match in _SOURCE_MAP.finditer(text):
            reference = match.group(1)
            if reference.startswith("data:"):
                reference = "data: URI (inline source map)"
            else:
                reference = _redact_url(urljoin(source.base_url, reference) if source.base_url else reference)
            maps.setdefault(reference, None)
        found = [match.group(1) for match in _QUOTED_PATH.finditer(text)]
        found += [match.group(0) for match in _URL.finditer(text)]
        for value in found:
            if _STATIC.search(value) or value.startswith("//"):
                continue
            absolute = value if value.startswith(("http://", "https://")) else (
                urljoin(source.base_url, value) if source.base_url else None
            )
            # The same relative path under different hosts stays separate.
            key = absolute or f"{source.name}\0{value}"
            if key in endpoints:
                continue
            if len(endpoints) >= MAX_ENDPOINTS:
                truncated = True
                break
            in_scope = scope.check(absolute).allowed if scope is not None and absolute else None
            endpoints[key] = Endpoint(
                _redact_url(value), source.name, _redact_url(absolute) if absolute else None, in_scope,
            )
    notes = [
        "Leads only: confirm by hand, within the program scope, before reporting.",
        "Credential-like values and URL query values are masked; open the source to see them.",
    ]
    if truncated:
        notes.append("Result limits were reached; narrow the input for a complete list.")
    ordered = sorted(endpoints.values(), key=lambda item: (item.in_scope is False, item.absolute or item.value))
    return JsAnalysis(tuple(names), tuple(ordered), tuple(secrets.values()), tuple(maps), truncated, tuple(notes))


def _secret_matches(text: str):
    for kind, pattern, description in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            yield kind, description, match.group(1) if pattern.groups else match.group(0)


def _decode(data: bytes, name: str) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def load_js_sources(paths: Iterable[Path]) -> list[JsSource]:
    """Read .js files and the JavaScript responses inside .har files."""

    paths = list(paths)
    if not 1 <= len(paths) <= MAX_INPUT_FILES:
        raise JsAnalysisError(f"Select from 1 to {MAX_INPUT_FILES} files.")
    sources: list[JsSource] = []
    for path in paths:
        path = Path(path)
        try:
            if path.suffix.lower() == ".har":
                sources.extend(_har_sources(read_local_file(path, MAX_HAR_BYTES, "HAR file"), path.name))
            else:
                sources.append(JsSource(path.name, _decode(read_local_file(path, MAX_JS_BYTES, "JavaScript file"), path.name)))
        except LocalFileError as exc:
            raise JsAnalysisError(str(exc)) from exc
    return sources


def _har_sources(raw: bytes, name: str) -> list[JsSource]:
    entries = _har_entries(raw, name)
    sources = []
    for entry in entries:
        try:
            url = str(entry["request"]["url"])
            content = entry["response"]["content"]
            mime = str(content.get("mimeType", "")).lower()
            text = content.get("text")
        except (KeyError, TypeError, AttributeError):
            continue
        if not isinstance(text, str) or not text:
            continue
        if "javascript" not in mime and "ecmascript" not in mime and not urlsplit(url).path.endswith((".js", ".mjs")):
            continue
        if content.get("encoding") == "base64":
            try:
                text = _decode(base64.b64decode(text, validate=True), url)
            except (binascii.Error, ValueError):
                continue
        sources.append(JsSource(f"{name}:{_redacted_path(urlsplit(url).path or '/')}", text, url))
    return sources


def _har_entries(raw: bytes, name: str) -> list:
    try:
        return har_entries(raw, name)
    except HarFormatError as exc:
        raise JsAnalysisError(str(exc)) from exc


def har_scope_report(path: Path, scope: BountyScope) -> dict[str, Any]:
    """Count the HAR's requests per host and flag those outside the scope."""

    raw = read_local_file(Path(path), MAX_HAR_BYTES, "HAR file")
    entries = _har_entries(raw, Path(path).name)
    hosts: dict[tuple[str, bool], int] = {}
    for number, entry in enumerate(entries, 1):
        try:
            url = entry["request"]["url"]
        except (KeyError, TypeError):
            url = None
        if not isinstance(url, str) or not url:
            # An unreadable request could be anything; never count it as in scope.
            raise JsAnalysisError(f"{Path(path).name}: entry {number} has no request URL.")
        allowed = scope.check(url).allowed
        host = urlsplit(url).hostname or "?"
        hosts[(host, allowed)] = hosts.get((host, allowed), 0) + 1
    rows = [{"host": host, "in_scope": allowed, "requests": count} for (host, allowed), count in hosts.items()]
    rows.sort(key=lambda row: (row["in_scope"], -row["requests"], row["host"]))
    return {
        "schema_version": 1,
        "file": Path(path).name,
        "requests": sum(row["requests"] for row in rows),
        "out_of_scope_requests": sum(row["requests"] for row in rows if not row["in_scope"]),
        "hosts": rows,
    }
