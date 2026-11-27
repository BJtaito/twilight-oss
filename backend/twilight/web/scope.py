"""Bug bounty program scope: which URLs Twilight may send requests to.

A scope file lists one rule per line::

    # comments and blank lines are ignored
    example.com              the host itself
    *.example.com            any subdomain (not the apex)
    api.example.com/v2/      only paths under /v2/ on that host
    !admin.example.com       out of scope, with its subdomains; exclusions win

Rules match host names and an optional path prefix. Schemes, ports and user
info are not supported and are rejected rather than ignored, so a rule never
allows more than it says. Only http and https URLs can ever be in scope.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

from twilight.local_file import read_local_file

MAX_SCOPE_BYTES = 256 * 1024
MAX_SCOPE_RULES = 2_000
_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


class ScopeError(ValueError):
    """A scope rule or file is invalid."""


def _host(value: str) -> str:
    host = value.strip().rstrip(".").lower()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"invalid host name: {value!r}") from exc
    if not host or len(host) > 253 or not all(_LABEL.match(label) for label in host.split(".")):
        raise ScopeError(f"invalid host name: {value!r}")
    return host


@dataclass(frozen=True, slots=True)
class ScopeRule:
    text: str
    host: str
    wildcard: bool
    path_prefix: str
    exclude: bool

    @classmethod
    def parse(cls, line: str) -> ScopeRule:
        text = line.strip()
        exclude = text.startswith("!")
        body = text[1:].strip() if exclude else text
        if "://" in body:
            raise ScopeError(f"write the host without a scheme (http/https are both checked): {line!r}")
        host_part, slash, path = body.partition("/")
        if "@" in host_part:
            raise ScopeError(f"user info is not allowed in a scope rule: {line!r}")
        if ":" in host_part.strip("[]") and not host_part.startswith("["):
            raise ScopeError(f"port-specific rules are not supported; remove the port: {line!r}")
        if host_part.startswith("[") and not host_part.endswith("]"):
            raise ScopeError(f"port-specific rules are not supported; remove the port: {line!r}")
        wildcard = host_part.startswith("*.")
        if "*" in (host_part[2:] if wildcard else host_part):
            raise ScopeError(f"only a leading *. wildcard is supported: {line!r}")
        host = _host(host_part[2:] if wildcard else host_part)
        # Compare decoded paths on both sides, so /%EA%B0%80/ and /가/ match.
        prefix = unquote("/" + path) if slash else ""
        if any(char in prefix for char in "*?#"):
            raise ScopeError(f"path prefixes cannot contain *, ? or #: {line!r}")
        if "/../" in prefix + "/" or "/./" in prefix + "/":
            raise ScopeError(f"path prefixes cannot contain . or .. segments: {line!r}")
        return cls(text, host, wildcard, prefix, exclude)

    def matches(self, host: str, path: str) -> bool:
        if self.wildcard:
            host_matches = host.endswith("." + self.host)
        elif self.exclude:
            # Erring towards "out of scope": an excluded host takes its subdomains.
            host_matches = host == self.host or host.endswith("." + self.host)
        else:
            host_matches = host == self.host
        return host_matches and (not self.path_prefix or path.startswith(self.path_prefix))


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    allowed: bool
    reason: str
    rule: str | None = None


@dataclass(frozen=True, slots=True)
class BountyScope:
    rules: tuple[ScopeRule, ...]

    @classmethod
    def from_text(cls, text: str) -> BountyScope:
        rules = []
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            try:
                rules.append(ScopeRule.parse(line))
            except ScopeError as exc:
                raise ScopeError(f"line {number}: {exc}") from exc
            if len(rules) > MAX_SCOPE_RULES:
                raise ScopeError(f"a scope can have at most {MAX_SCOPE_RULES} rules")
        if not any(not rule.exclude for rule in rules):
            raise ScopeError("the scope has no in-scope rule")
        return cls(tuple(rules))

    @classmethod
    def load(cls, path: Path) -> BountyScope:
        raw = read_local_file(Path(path), MAX_SCOPE_BYTES, "Scope file")
        try:
            return cls.from_text(raw.decode("utf-8-sig"))
        except UnicodeDecodeError as exc:
            raise ScopeError("the scope file must be UTF-8 text") from exc

    def check(self, url: str) -> ScopeDecision:
        try:
            parts = urlsplit(url.strip())
            host = _host(parts.hostname or "")
        except (ValueError, ScopeError):
            return ScopeDecision(False, "URL을 해석할 수 없습니다.")
        if parts.scheme.lower() not in ("http", "https"):
            return ScopeDecision(False, "http·https URL만 범위에 들어갈 수 있습니다.")
        path = unquote(parts.path or "/")
        if "/../" in path + "/" or "/./" in path + "/":
            return ScopeDecision(False, "경로에 . 또는 .. 구간이 있어 범위를 판단할 수 없습니다.")
        for rule in self.rules:
            if rule.exclude and rule.matches(host, path):
                return ScopeDecision(False, "범위 제외 규칙에 해당합니다.", rule.text)
        for rule in self.rules:
            if not rule.exclude and rule.matches(host, path):
                return ScopeDecision(True, "범위 안입니다.", rule.text)
        return ScopeDecision(False, "어떤 범위 규칙에도 해당하지 않습니다.")

    def require(self, url: str) -> None:
        decision = self.check(url)
        if not decision.allowed:
            raise ScopeError(f"범위 밖 URL이라 요청하지 않았습니다: {url} ({decision.reason})")
