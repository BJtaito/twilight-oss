from __future__ import annotations

import hashlib
import http.client
import socket
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urljoin

from twilight.web.target import ResolvedWebTarget, WebScopeError, resolve_web_target, same_origin
from twilight.web.scope import BountyScope


class WebFetchError(OSError):
    """Raised when a scoped HTTP request cannot be completed."""


@dataclass(frozen=True, slots=True)
class TlsInfo:
    verified: bool
    verification_error: str | None
    protocol: str | None
    cipher: str | None
    peer_certificate_sha256: str | None
    subject: str | None
    issuer: str | None
    not_after: str | None


@dataclass(frozen=True, slots=True)
class WebHop:
    url: str
    status: int
    reason: str
    headers: tuple[tuple[str, str], ...]
    elapsed_seconds: float
    connected_address: str
    body: bytes
    body_truncated: bool
    tls: TlsInfo | None = None

    def header(self, name: str) -> str | None:
        wanted = name.lower()
        for key, value in reversed(self.headers):
            if key.lower() == wanted:
                return value
        return None

    def headers_all(self, name: str) -> tuple[str, ...]:
        wanted = name.lower()
        return tuple(value for key, value in self.headers if key.lower() == wanted)


@dataclass(frozen=True, slots=True)
class WebFetchResult:
    initial_target: ResolvedWebTarget
    hops: tuple[WebHop, ...]
    final_url: str
    redirect_blocked: str | None = None

    @property
    def final_hop(self) -> WebHop:
        if not self.hops:
            raise WebFetchError("HTTP 응답이 없습니다.")
        return self.hops[-1]


class WebClient:
    """Small, unauthenticated HTTP client with DNS pinning and redirect scope checks."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 10.0,
        max_body_bytes: int = 64 * 1024,
        user_agent: str = "TWILIGHT-Web-Triage/0.1",
        scope: BountyScope | None = None,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if max_body_bytes < 0:
            raise ValueError("max_body_bytes cannot be negative")
        self.timeout_seconds = timeout_seconds
        self.max_body_bytes = max_body_bytes
        self.user_agent = user_agent
        # A bug bounty scope, when set, is checked before every request,
        # including each redirect hop.
        self.scope = scope

    def fetch(
        self,
        url: str,
        *,
        allow_private: bool = False,
        max_redirects: int = 3,
    ) -> WebFetchResult:
        if not 0 <= max_redirects <= 10:
            raise ValueError("max_redirects must be from 0 to 10")

        self._require_scope(url)
        initial = resolve_web_target(url, allow_private=allow_private)
        current = initial
        hops: list[WebHop] = []
        redirect_blocked: str | None = None

        for redirect_count in range(max_redirects + 1):
            hop = self._request(current)
            hops.append(hop)
            location = hop.header("location")
            if hop.status not in {301, 302, 303, 307, 308} or not location:
                break
            if redirect_count >= max_redirects:
                redirect_blocked = f"Redirect 한도({max_redirects})에 도달했습니다."
                break

            next_url = urljoin(current.normalized_url, location)
            if self.scope is not None and not self.scope.check(next_url).allowed:
                redirect_blocked = f"범위 밖으로 향하는 Redirect를 차단했습니다: {next_url}"
                break
            next_target = resolve_web_target(next_url, allow_private=allow_private)
            if not same_origin(initial, next_target):
                redirect_blocked = (
                    "다른 Origin으로 향하는 Redirect를 차단했습니다: "
                    f"{next_target.normalized_url}"
                )
                break
            current = next_target

        return WebFetchResult(
            initial_target=initial,
            hops=tuple(hops),
            final_url=hops[-1].url,
            redirect_blocked=redirect_blocked,
        )

    def _require_scope(self, url: str) -> None:
        if self.scope is None:
            return
        decision = self.scope.check(url)
        if not decision.allowed:
            raise WebFetchError(f"범위 밖 URL이라 요청하지 않았습니다: {url} ({decision.reason})")

    def _request(self, target: ResolvedWebTarget) -> WebHop:
        errors: list[str] = []
        for address in target.addresses:
            try:
                return self._request_address(target, address, verify_tls=True)
            except ssl.SSLCertVerificationError as exc:
                try:
                    return self._request_address(
                        target,
                        address,
                        verify_tls=False,
                        verification_error=str(exc),
                    )
                except (OSError, http.client.HTTPException) as retry_exc:
                    errors.append(f"{address}: TLS 검증 실패 후 재시도 실패: {retry_exc}")
            except (OSError, http.client.HTTPException) as exc:
                errors.append(f"{address}: {exc}")
        raise WebFetchError("대상에 연결하지 못했습니다. " + "; ".join(errors))

    def _request_address(
        self,
        target: ResolvedWebTarget,
        address: str,
        *,
        verify_tls: bool,
        verification_error: str | None = None,
    ) -> WebHop:
        started = time.monotonic()
        if target.scheme == "https":
            context = (
                ssl.create_default_context()
                if verify_tls
                else ssl._create_unverified_context()  # noqa: SLF001 - explicit observation mode
            )
            connection: http.client.HTTPConnection = _PinnedHTTPSConnection(
                target.hostname,
                target.port,
                address,
                timeout=self.timeout_seconds,
                context=context,
            )
        else:
            connection = _PinnedHTTPConnection(
                target.hostname,
                target.port,
                address,
                timeout=self.timeout_seconds,
            )

        try:
            connection.request(
                "GET",
                target.request_target,
                headers={
                    "User-Agent": self.user_agent,
                    "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.5",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            tls = _tls_info(connection, verify_tls, verification_error)
            body = response.read(self.max_body_bytes + 1)
            truncated = len(body) > self.max_body_bytes
            if truncated:
                body = body[: self.max_body_bytes]
            return WebHop(
                url=target.normalized_url,
                status=response.status,
                reason=response.reason or "",
                headers=tuple(response.getheaders()),
                elapsed_seconds=round(time.monotonic() - started, 6),
                connected_address=address,
                body=body,
                body_truncated=truncated,
                tls=tls,
            )
        finally:
            connection.close()


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, address: str, **kwargs: object) -> None:
        super().__init__(host, port, **kwargs)
        self._twilight_address = address

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._twilight_address, self.port),
            self.timeout,
            self.source_address,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, address: str, **kwargs: object) -> None:
        super().__init__(host, port, **kwargs)
        self._twilight_address = address

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._twilight_address, self.port),
            self.timeout,
            self.source_address,
        )
        try:
            self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)
        except BaseException:
            raw_socket.close()
            raise


def _tls_info(
    connection: http.client.HTTPConnection,
    verified: bool,
    verification_error: str | None,
) -> TlsInfo | None:
    sock = connection.sock
    if not isinstance(sock, ssl.SSLSocket):
        return None
    certificate = sock.getpeercert() if verified else {}
    binary_certificate = sock.getpeercert(binary_form=True)
    cipher = sock.cipher()
    return TlsInfo(
        verified=verified,
        verification_error=verification_error,
        protocol=sock.version(),
        cipher=cipher[0] if cipher else None,
        peer_certificate_sha256=(
            hashlib.sha256(binary_certificate).hexdigest() if binary_certificate else None
        ),
        subject=_certificate_name(certificate.get("subject")),
        issuer=_certificate_name(certificate.get("issuer")),
        not_after=certificate.get("notAfter"),
    )


def _certificate_name(value: object) -> str | None:
    if not isinstance(value, tuple):
        return None
    parts: list[str] = []
    for group in value:
        if not isinstance(group, tuple):
            continue
        for item in group:
            if (
                isinstance(item, tuple)
                and len(item) == 2
                and isinstance(item[0], str)
                and isinstance(item[1], str)
            ):
                parts.append(f"{item[0]}={item[1]}")
    return ", ".join(parts) or None
