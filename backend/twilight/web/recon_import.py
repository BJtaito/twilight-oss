"""Turn locally saved recon output into a de-identified asset inventory.

The user runs subfinder, httpx, naabu or similar tools themselves and gives
Twilight the saved output: JSON lines or plain text with one host, URL or
``host:port`` per line. Each value is read only to normalize it, decide its
type and, when a scope is enforced, whether it is in scope. It is then
dropped. The result holds new ``asset#N`` labels and counts only; no table
mapping labels back to hosts is kept anywhere.

The written inventory uses the b51 format, so it opens unchanged in the
"자산 목록" view and in ``twilight web asset-inventory``.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

from twilight.local_file import LocalFileError, read_local_file
from twilight.web.asset_inventory import AssetInventory, InventoryAsset
from twilight.web.scope import BountyScope, ScopeError, _host

MAX_RECON_FILES = 20
MAX_RECON_FILE_BYTES = 8 * 1024 * 1024
MAX_RECON_LINES = 50_000
MAX_RECON_LINE_CHARS = 16 * 1024

_HOST_PORT = re.compile(r"^(\[[^\]\s]+\]|[^\[\]:/\s]+):([0-9]{1,5})$")
_API_LABEL = re.compile(r"^api(?:[0-9-]|$)")
_API_PATH = re.compile(r"^/(?:api|graphql|v[0-9]+)(?:/|$)", re.IGNORECASE)
_STORAGE_HOST = re.compile(
    r"(?:^|\.)(?:s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|s3\.amazonaws\.com"
    r"|(?:blob|dfs|file)\.core\.windows\.net|storage\.googleapis\.com"
    r"|firebasestorage\.googleapis\.com|r2\.cloudflarestorage\.com|digitaloceanspaces\.com)$"
)
_DEFAULT_PORTS = {"http": 80, "https": 443}


class ReconImportError(ValueError):
    """Invalid recon input. Messages name file and line numbers, never values or paths."""


@dataclass(frozen=True, slots=True)
class ReconConversion:
    files: int
    lines_read: int
    blank_lines: int
    out_of_scope: int
    scope_enforced: bool
    labels: tuple[tuple[str, str], ...]
    inventory: AssetInventory

    def inventory_document(self) -> dict[str, object]:
        """The b51 inventory: one row per converted input line."""
        return {
            "schema_version": 1,
            "assets": [{"id": label, "type": kind} for label, kind in self.labels],
        }

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "files": self.files,
            "lines_read": self.lines_read,
            "blank_lines": self.blank_lines,
            "out_of_scope": self.out_of_scope,
            "scope_enforced": self.scope_enforced,
            "converted_rows": len(self.labels),
            "inventory": self.inventory.to_dict(),
        }

    def summary_text(self) -> str:
        scope = (
            f", {self.out_of_scope} out of scope (dropped)" if self.scope_enforced else ", scope not enforced"
        )
        return (
            f"Recon import: {self.files} files, {self.lines_read} lines, {len(self.labels)} converted, "
            f"{self.blank_lines} blank or comment{scope}."
        )

    def display_text(self) -> str:
        return self.summary_text() + "\n" + self.inventory.display_text()


def _bracket(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _normal_host(value: object, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ReconImportError(f"{context}: the host is empty or not text.")
    try:
        return _host(value)
    except ScopeError:
        raise ReconImportError(f"{context}: invalid host name.") from None


def _port(value: object, context: str) -> int:
    if isinstance(value, str) and value.isascii() and value.isdigit():
        value = int(value)
    if type(value) is not int or not 1 <= value <= 65_535:
        raise ReconImportError(f"{context}: the port must be a number from 1 to 65535.")
    return value


def _host_asset(host: str) -> tuple[str, tuple]:
    kind = "storage" if _STORAGE_HOST.search(host) else "host"
    return kind, (host,)


def _url_asset(text: str, context: str) -> tuple[str, tuple, str]:
    try:
        parts = urlsplit(text.strip())
        scheme = parts.scheme.lower()
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        raise ReconImportError(f"{context}: the URL cannot be parsed.") from None
    if scheme not in _DEFAULT_PORTS:
        raise ReconImportError(f"{context}: only http and https URLs are supported.")
    host = _normal_host(hostname or "", context)
    if port == _DEFAULT_PORTS[scheme]:
        port = None
    path = unquote(parts.path or "/")
    if _STORAGE_HOST.search(host):
        kind = "storage"
    elif _API_LABEL.match(host.split(".", 1)[0]) or _API_PATH.match(path):
        kind = "api"
    else:
        kind = "web"
    authority = _bracket(host) + (f":{port}" if port is not None else "")
    return kind, (scheme, host, port), f"{scheme}://{authority}{parts.path or '/'}"


def _text_asset(line: str, context: str) -> tuple[str, tuple, str]:
    if "://" in line:
        return _url_asset(line, context)
    host_port = _HOST_PORT.match(line)
    if host_port is None:
        host = _normal_host(line, context)
        return (*_host_asset(host), f"https://{_bracket(host)}/")
    host = _normal_host(host_port.group(1), context)
    port = _port(host_port.group(2), context)
    return "service", (host, port), f"https://{_bracket(host)}/"


def _json_asset(line: str, context: str) -> tuple[str, tuple, str]:
    try:
        document = json.loads(line)
    except (json.JSONDecodeError, RecursionError):
        raise ReconImportError(f"{context}: the line is not valid JSON.") from None
    if not isinstance(document, dict):
        raise ReconImportError(f"{context}: a JSON line must be an object.")
    url = document.get("url")
    if url is not None:
        if not isinstance(url, str):
            raise ReconImportError(f"{context}: url must be text.")
        return _url_asset(url, context)
    raw_host = document.get("host") or document.get("ip")
    if "port" in document:
        host = _normal_host(raw_host, context)
        return "service", (host, _port(document["port"], context)), f"https://{_bracket(host)}/"
    if raw_host is not None:
        host = _normal_host(raw_host, context)
        return (*_host_asset(host), f"https://{_bracket(host)}/")
    raise ReconImportError(f"{context}: expected a url, host, ip or port field.")


def convert_recon_files(paths: list[Path], *, scope: BountyScope | None = None) -> ReconConversion:
    if not paths:
        raise ReconImportError("Choose at least one recon output file.")
    if len(paths) > MAX_RECON_FILES:
        raise ReconImportError(f"At most {MAX_RECON_FILES} recon files can be converted at once.")
    numbers: dict[tuple, int] = {}
    kinds: list[str] = []
    counts: list[int] = []
    labels: list[tuple[str, str]] = []
    lines_read = blank = out_of_scope = 0
    for file_number, path in enumerate(paths, 1):
        try:
            raw = read_local_file(Path(path), MAX_RECON_FILE_BYTES, f"Recon file {file_number}")
        except LocalFileError as exc:
            raise ReconImportError(str(exc)) from None
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ReconImportError(f"file {file_number}: recon output must be UTF-8 text.") from None
        del raw
        for line_number, line in enumerate(text.splitlines(), 1):
            lines_read += 1
            if lines_read > MAX_RECON_LINES:
                raise ReconImportError(f"Recon input exceeds the {MAX_RECON_LINES:,}-line limit.")
            context = f"file {file_number}, line {line_number}"
            if len(line) > MAX_RECON_LINE_CHARS:
                raise ReconImportError(f"{context}: the line is longer than {MAX_RECON_LINE_CHARS:,} characters.")
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                blank += 1
                continue
            if stripped.startswith("{"):
                kind, identity, scope_url = _json_asset(stripped, context)
            else:
                kind, identity, scope_url = _text_asset(stripped, context)
            if scope is not None and not scope.check(scope_url).allowed:
                out_of_scope += 1
                continue
            key = (kind, *identity)
            index = numbers.get(key)
            if index is None:
                index = numbers[key] = len(kinds)
                kinds.append(kind)
                counts.append(0)
            counts[index] += 1
            labels.append((f"asset#{index + 1}", kind))
        del text
    numbers.clear()
    return ReconConversion(
        files=len(paths),
        lines_read=lines_read,
        blank_lines=blank,
        out_of_scope=out_of_scope,
        scope_enforced=scope is not None,
        labels=tuple(labels),
        inventory=AssetInventory(
            input_rows=len(labels),
            assets=tuple(
                InventoryAsset(f"asset#{index + 1}", kind, count)
                for index, (kind, count) in enumerate(zip(kinds, counts))
            ),
        ),
    )


def write_recon_inventory(conversion: ReconConversion, path: Path) -> None:
    """Write the b51 inventory without replacing an existing file."""
    try:
        with Path(path).open("x", encoding="utf-8", newline="\n") as output:
            json.dump(conversion.inventory_document(), output, ensure_ascii=True, indent=2)
            output.write("\n")
    except FileExistsError:
        raise ReconImportError("The output file already exists; choose a new file name.") from None
    except OSError:
        raise ReconImportError("The inventory file could not be written.") from None
