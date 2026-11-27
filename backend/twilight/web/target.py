from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit, urlunsplit


class WebScopeError(ValueError):
    """Raised when a URL is outside the approved web analysis boundary."""


@dataclass(frozen=True, slots=True)
class ResolvedWebTarget:
    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    request_target: str
    addresses: tuple[str, ...]

    @property
    def origin(self) -> tuple[str, str, int]:
        return self.scheme, self.hostname, self.port


def is_http_url(value: str) -> bool:
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    return parsed.scheme.lower() in {"http", "https"} and bool(parsed.netloc)


def normalize_url(value: str) -> str:
    parsed = _parse_url(value)
    hostname = _normalize_hostname(parsed.hostname)
    port = _port(parsed)
    netloc = _netloc(hostname, port, parsed.scheme.lower())
    path = parsed.path or "/"
    return urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, ""))


def resolve_web_target(
    value: str,
    *,
    allow_private: bool = False,
) -> ResolvedWebTarget:
    parsed = _parse_url(value)
    scheme = parsed.scheme.lower()
    hostname = _normalize_hostname(parsed.hostname)
    port = _port(parsed)
    normalized = normalize_url(value)
    request_target = parsed.path or "/"
    if parsed.query:
        request_target = f"{request_target}?{parsed.query}"

    try:
        records = socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
        )
    except socket.gaierror as exc:
        raise WebScopeError(f"대상 Hostname을 확인할 수 없습니다: {hostname}: {exc}") from exc

    addresses: list[str] = []
    for record in records:
        address = record[4][0]
        canonical = str(ipaddress.ip_address(address))
        if canonical not in addresses:
            addresses.append(canonical)
    if not addresses:
        raise WebScopeError(f"대상 Hostname에 연결 가능한 주소가 없습니다: {hostname}")

    if not allow_private:
        blocked = [address for address in addresses if not ipaddress.ip_address(address).is_global]
        if blocked:
            raise WebScopeError(
                "사설·Loopback·Link-local·예약 주소는 기본 Web Scope에서 차단됩니다: "
                + ", ".join(blocked)
                + ". 소유한 내부 대상이라면 --allow-private-target을 명시하세요."
            )

    return ResolvedWebTarget(
        original_url=value,
        normalized_url=normalized,
        scheme=scheme,
        hostname=hostname,
        port=port,
        request_target=request_target,
        addresses=tuple(addresses),
    )


def same_origin(left: ResolvedWebTarget, right: ResolvedWebTarget) -> bool:
    return left.origin == right.origin


def _parse_url(value: str) -> SplitResult:
    if not isinstance(value, str) or not value.strip():
        raise WebScopeError("URL은 비어 있을 수 없습니다.")
    try:
        parsed = urlsplit(value.strip())
    except ValueError as exc:
        raise WebScopeError(f"올바르지 않은 URL입니다: {exc}") from exc
    if parsed.scheme.lower() not in {"http", "https"}:
        raise WebScopeError("Web Quick Triage는 http와 https URL만 허용합니다.")
    if not parsed.netloc or parsed.hostname is None:
        raise WebScopeError("URL에 Hostname이 필요합니다.")
    if parsed.username is not None or parsed.password is not None:
        raise WebScopeError("URL 안의 사용자 이름과 비밀번호는 허용하지 않습니다.")
    _port(parsed)
    return parsed


def _normalize_hostname(hostname: str | None) -> str:
    if hostname is None:
        raise WebScopeError("URL에 Hostname이 필요합니다.")
    value = hostname.rstrip(".").lower()
    if not value:
        raise WebScopeError("URL에 Hostname이 필요합니다.")
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise WebScopeError(f"Hostname IDNA 변환에 실패했습니다: {exc}") from exc


def _port(parsed: SplitResult) -> int:
    try:
        port = parsed.port
    except ValueError as exc:
        raise WebScopeError(f"올바르지 않은 Port입니다: {exc}") from exc
    return port if port is not None else (443 if parsed.scheme.lower() == "https" else 80)


def _netloc(hostname: str, port: int, scheme: str) -> str:
    display_host = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    return display_host if port == default_port else f"{display_host}:{port}"
