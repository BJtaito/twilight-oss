from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any, Mapping
from urllib.parse import parse_qsl, quote, unquote, urljoin, urlsplit, urlunsplit


MAX_HAR_BYTES = 64 * 1024 * 1024
MAX_HAR_ENTRIES = 10_000
MAX_LIST_ITEMS = 256
MAX_TEXT = 2_048

_SENSITIVE_QUERY_NAME = re.compile(
    r"(?:^|[-_.])(?:auth|authorization|code|credential|jwt|key|"
    r"pass(?:word)?|secret|session|signature|token)(?:$|[-_.])",
    re.IGNORECASE,
)
_SENSITIVE_COMPACT_QUERY_NAMES = {
    "accesstoken",
    "apikey",
    "authcode",
    "authtoken",
    "clientsecret",
    "csrftoken",
    "idtoken",
    "password",
    "passwd",
    "refreshtoken",
    "sessionid",
    "sessionkey",
    "sessiontoken",
    "xsrf",
    "xsrftoken",
}
_TOKENISH_SEGMENT = re.compile(
    r"^(?:[A-Fa-f0-9]{24,}|[A-Za-z0-9_-]{32,}|"
    r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,})$"
)
_CREDENTIAL_HEADERS = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
}
_SECURITY_HEADERS = {
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
}


class HarAnalysisError(ValueError):
    """Raised when an input cannot be handled as a bounded HAR document."""


@dataclass(frozen=True, slots=True)
class HarEntryObservation:
    index: int
    started_at: str
    duration_ms: float | None
    method: str
    url: str
    origin: str
    host: str
    path: str
    query_names: tuple[str, ...]
    sensitive_query_names: tuple[str, ...]
    request_header_names: tuple[str, ...]
    response_header_names: tuple[str, ...]
    request_cookie_names: tuple[str, ...]
    response_cookie_names: tuple[str, ...]
    sensitive_request_markers: tuple[str, ...]
    response_security_markers: tuple[str, ...]
    status: int | None
    mime_type: str
    request_body_bytes: int | None
    response_body_bytes: int | None
    redirect_url: str
    cross_origin_redirect: bool
    security_headers: tuple[str, ...]
    missing_security_headers: tuple[str, ...]
    response_cookie_issues: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class HarRedirect:
    source_index: int
    target_index: int | None
    status: int | None
    source_url: str
    target_url: str
    cross_origin: bool


@dataclass(frozen=True, slots=True)
class HarReviewCandidate:
    id: str
    title: str
    severity: str
    confidence: str
    fact: str
    interpretation: str
    uncertainty: str
    entry_indexes: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class HarAnalysisResult:
    schema_version: str
    source_sha256: str
    source_size: int
    entry_count: int
    malformed_entry_count: int
    truncated: bool
    counts: dict[str, int]
    entries: tuple[HarEntryObservation, ...]
    redirects: tuple[HarRedirect, ...]
    review_candidates: tuple[HarReviewCandidate, ...]
    redaction: dict[str, object]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def analyze_har(
    path: str | Path,
    *,
    max_entries: int = 5_000,
) -> HarAnalysisResult:
    """Analyze a HAR file without replaying requests or retaining secret values."""

    if not 1 <= max_entries <= MAX_HAR_ENTRIES:
        raise ValueError(f"max_entries must be from 1 to {MAX_HAR_ENTRIES}")
    target = Path(path)
    try:
        source_size = target.stat().st_size
    except OSError as exc:
        raise HarAnalysisError(f"HAR 파일을 읽을 수 없습니다: {exc}") from exc
    if source_size > MAX_HAR_BYTES:
        raise HarAnalysisError(
            f"HAR 파일이 {MAX_HAR_BYTES // (1024 * 1024)} MiB 분석 한도를 넘습니다."
        )
    try:
        with target.open("rb") as stream:
            raw = stream.read(MAX_HAR_BYTES + 1)
        if len(raw) > MAX_HAR_BYTES:
            raise HarAnalysisError(
                f"HAR 파일이 {MAX_HAR_BYTES // (1024 * 1024)} MiB 분석 한도를 넘습니다."
            )
        document = json.loads(raw.decode("utf-8-sig"))
    except HarAnalysisError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise HarAnalysisError(f"유효한 UTF-8 HAR JSON이 아닙니다: {exc}") from exc
    source_size = len(raw)

    log = document.get("log") if isinstance(document, Mapping) else None
    source_entries = log.get("entries") if isinstance(log, Mapping) else None
    if not isinstance(source_entries, list):
        raise HarAnalysisError("HAR log.entries 배열이 없습니다.")

    entries: list[HarEntryObservation] = []
    malformed = 0
    selected = source_entries[:max_entries]
    for source_index, row in enumerate(selected):
        try:
            observation = _entry(source_index, row)
        except (TypeError, ValueError):
            malformed += 1
            continue
        if observation is None:
            malformed += 1
            continue
        entries.append(observation)

    url_indexes: dict[str, int] = {}
    for item in entries:
        url_indexes.setdefault(item.url, item.index)
    redirects = tuple(
        HarRedirect(
            source_index=item.index,
            target_index=url_indexes.get(item.redirect_url),
            status=item.status,
            source_url=item.url,
            target_url=item.redirect_url,
            cross_origin=item.cross_origin_redirect,
        )
        for item in entries
        if item.redirect_url
    )
    candidates = _review_candidates(entries)
    counts = {
        "http": sum(item.url.startswith("http://") for item in entries),
        "https": sum(item.url.startswith("https://") for item in entries),
        "redirects": len(redirects),
        "cross_origin_redirects": sum(item.cross_origin for item in redirects),
        "authorization_headers": sum(
            "authorization-header" in item.sensitive_request_markers
            or "proxy-authorization-header" in item.sensitive_request_markers
            for item in entries
        ),
        "cookie_requests": sum(
            "cookie-header" in item.sensitive_request_markers
            or bool(item.request_cookie_names)
            for item in entries
        ),
        "sensitive_query_requests": sum(
            bool(item.sensitive_query_names) for item in entries
        ),
        "server_errors": sum(
            item.status is not None and item.status >= 500 for item in entries
        ),
        "review_candidates": len(candidates),
    }
    truncated = len(source_entries) > max_entries
    limitations = (
        "HAR에 기록된 요청·응답만 분석하며 어떤 네트워크 요청도 재전송하지 않았습니다.",
        "요청·응답 본문과 Header·Cookie·Query 값은 결과에 저장하지 않습니다.",
        "URL 경로의 긴 Token 형태 Segment도 <redacted-segment>로 대체합니다.",
        "HAR 생성 도구가 생략하거나 이미 마스킹한 정보와 Browser 외부 Traffic은 확인할 수 없습니다.",
        "보안 Header·Cookie 속성·Redirect 관찰은 수동 검증 후보이며 취약점을 확정하지 않습니다.",
    )
    return HarAnalysisResult(
        schema_version="1.0",
        source_sha256=hashlib.sha256(raw).hexdigest(),
        source_size=source_size,
        entry_count=len(entries),
        malformed_entry_count=malformed,
        truncated=truncated,
        counts=counts,
        entries=tuple(entries),
        redirects=redirects,
        review_candidates=candidates,
        redaction={
            "values_retained": False,
            "request_bodies_retained": False,
            "response_bodies_retained": False,
            "query_values_retained": False,
            "header_values_retained": False,
            "cookie_values_retained": False,
            "redacted_url_parts": [
                "userinfo",
                "query values",
                "fragment",
                "token-like path segments",
            ],
        },
        limitations=limitations,
    )


def _entry(index: int, row: object) -> HarEntryObservation | None:
    if not isinstance(row, Mapping):
        return None
    request = row.get("request")
    response = row.get("response")
    if not isinstance(request, Mapping) or not isinstance(response, Mapping):
        return None

    raw_url = _text(request.get("url"), MAX_TEXT)
    if not raw_url:
        return None
    query_names = _query_names(request, raw_url)
    redacted_url, origin, host, path = _redacted_url(raw_url, query_names)
    if redacted_url == "<invalid-url>":
        return None
    request_headers, _request_header_values = _headers(request.get("headers"))
    response_headers, response_header_values = _headers(response.get("headers"))
    request_cookies = _cookie_names(request.get("cookies"))
    response_cookies, cookie_issues = _response_cookies(
        response.get("cookies"),
        response_header_values.get("set-cookie", ()),
        redacted_url.startswith("https://"),
    )

    sensitive_query_names = tuple(
        name for name in query_names if _is_sensitive_query_name(name)
    )
    markers: set[str] = set()
    response_markers: set[str] = set()
    for name in request_headers:
        if name in _CREDENTIAL_HEADERS:
            markers.add(f"{name}-header")
    if request_cookies:
        markers.add("har-cookie-record")
    markers.update(f"query:{name}" for name in sensitive_query_names)

    status = _integer(response.get("status"))
    content = response.get("content")
    content = content if isinstance(content, Mapping) else {}
    mime_type = _text(content.get("mimeType"), 256).split(";", 1)[0].strip().lower()
    security_headers = tuple(
        sorted(name for name in response_headers if name in _SECURITY_HEADERS)
    )
    missing_security_headers = _missing_security_headers(
        response_headers,
        mime_type,
        redacted_url.startswith("https://"),
        status,
    )

    redirect_value = _text(response.get("redirectURL"), MAX_TEXT)
    if not redirect_value:
        locations = response_header_values.get("location", ())
        redirect_value = locations[0] if locations else ""
    redirect_url = ""
    cross_origin = False
    if redirect_value:
        redirect_value = urljoin(raw_url, redirect_value)
        redirect_url, _, _, _ = _redacted_url(redirect_value, None)
        if redirect_url != "<invalid-url>":
            redirect_origin = _origin(redirect_value)
            cross_origin = bool(
                origin
                and redirect_origin
                and origin != redirect_origin
            )

    if (
        any(
            value.strip() == "*"
            for value in response_header_values.get(
                "access-control-allow-origin", ()
            )
        )
        and any(
            value.strip().lower() == "true"
            for value in response_header_values.get(
                "access-control-allow-credentials", ()
            )
        )
    ):
        response_markers.add("cors-wildcard-with-credentials")

    return HarEntryObservation(
        index=index,
        started_at=_text(row.get("startedDateTime"), 96),
        duration_ms=_number(row.get("time")),
        method=_text(request.get("method"), 32).upper() or "UNKNOWN",
        url=redacted_url,
        origin=origin,
        host=host,
        path=path,
        query_names=query_names,
        sensitive_query_names=sensitive_query_names,
        request_header_names=request_headers,
        response_header_names=response_headers,
        request_cookie_names=request_cookies,
        response_cookie_names=response_cookies,
        sensitive_request_markers=tuple(sorted(markers)),
        response_security_markers=tuple(sorted(response_markers)),
        status=status,
        mime_type=mime_type,
        request_body_bytes=_size(request.get("bodySize")),
        response_body_bytes=_size(response.get("bodySize")),
        redirect_url=redirect_url,
        cross_origin_redirect=cross_origin,
        security_headers=security_headers,
        missing_security_headers=missing_security_headers,
        response_cookie_issues=cookie_issues,
    )


def _review_candidates(
    entries: list[HarEntryObservation],
) -> tuple[HarReviewCandidate, ...]:
    groups: dict[str, list[int]] = {}

    def add(key: str, item: HarEntryObservation) -> None:
        groups.setdefault(key, []).append(item.index)

    for item in entries:
        credentials = bool(
            item.request_cookie_names
            or item.sensitive_query_names
            or any(
                marker.endswith("-header") or marker == "har-cookie-record"
                for marker in item.sensitive_request_markers
            )
        )
        if item.url.startswith("http://"):
            add("cleartext-sensitive" if credentials else "cleartext", item)
        if any(
            marker.endswith("-header") or marker == "har-cookie-record"
            for marker in item.sensitive_request_markers
        ) or item.request_cookie_names:
            add("credential-material", item)
        if item.sensitive_query_names:
            add("sensitive-query", item)
        if item.response_cookie_issues:
            add("cookie-attributes", item)
        if item.missing_security_headers:
            add("missing-security-headers", item)
        if "cors-wildcard-with-credentials" in item.response_security_markers:
            add("cors-wildcard-credentials", item)
        if item.cross_origin_redirect:
            add("cross-origin-redirect", item)
        if item.status is not None and item.status >= 500:
            add("server-error", item)

    definitions = {
        "cleartext-sensitive": (
            "민감 정보 표시가 있는 평문 HTTP 요청",
            "high",
            "high",
            "평문 HTTP 요청에 인증·Cookie 또는 민감 Query 이름이 함께 관찰됐습니다.",
            "기록 당시 네트워크 관찰자에게 민감 값이 노출됐을 가능성이 있습니다.",
            "HAR이 Proxy·보호 Tunnel 이후 구간을 기록했는지는 확인하지 못했습니다.",
        ),
        "cleartext": (
            "평문 HTTP 요청",
            "medium",
            "high",
            "HTTPS가 아닌 HTTP 요청이 관찰됐습니다.",
            "요청과 응답이 전송 구간에서 노출·변조될 수 있습니다.",
            "상위 Proxy나 별도 보호 채널의 존재 여부는 확인하지 못했습니다.",
        ),
        "credential-material": (
            "인증 또는 Cookie 자료가 포함된 요청",
            "info",
            "high",
            "Authorization·Cookie 계열 Header 또는 HAR Cookie 항목의 존재를 확인했습니다. 값은 저장하지 않았습니다.",
            "세션·권한 경계를 수동으로 검토할 우선 요청입니다.",
            "존재 자체는 취약점을 의미하지 않으며 값과 권한은 분석하지 않았습니다.",
        ),
        "sensitive-query": (
            "민감 이름의 URL Query Parameter",
            "medium",
            "high",
            "token·key·password 등 민감 이름의 Query Parameter가 관찰됐습니다. 값은 저장하지 않았습니다.",
            "URL 값은 History·Proxy·Referer 등에 남을 수 있어 전달 방식을 검토해야 합니다.",
            "Parameter 이름만으로 실제 값의 민감도나 노출 영향을 확정할 수 없습니다.",
        ),
        "cookie-attributes": (
            "Cookie 보호 속성 검토 필요",
            "low",
            "medium",
            "응답 Cookie에서 Secure·HttpOnly·SameSite 중 하나 이상을 확인하지 못했습니다.",
            "Session Cookie라면 전송·Script 접근·Cross-site 요청 위험을 키울 수 있습니다.",
            "Cookie 용도와 다른 계층의 보호 정책은 HAR만으로 확인할 수 없습니다.",
        ),
        "missing-security-headers": (
            "HTML 응답의 방어용 Header 검토 필요",
            "low",
            "high",
            "HTML 응답에서 일부 방어용 HTTP Header를 확인하지 못했습니다.",
            "Browser 측 완화가 충분히 적용되지 않았을 가능성이 있습니다.",
            "다른 Header·문서 정책이 같은 목적을 충족할 수 있어 수동 검증이 필요합니다.",
        ),
        "cors-wildcard-credentials": (
            "Wildcard CORS와 Credential 허용 조합",
            "high",
            "high",
            "Access-Control-Allow-Origin: *와 Credential 허용 응답이 함께 기록됐습니다.",
            "Origin 반사나 실제 Browser 적용 여부를 포함해 CORS 정책을 우선 검증해야 합니다.",
            "Browser가 이 조합을 그대로 허용하는지와 요청별 정책 변화는 재현하지 않았습니다.",
        ),
        "cross-origin-redirect": (
            "Cross-origin Redirect",
            "low",
            "high",
            "다른 Origin으로 이동하는 Redirect가 관찰됐습니다.",
            "인증 자료나 민감 Query가 Redirect 과정에서 전달되는지 검토할 후보입니다.",
            "Redirect 자체는 정상 흐름일 수 있으며 값 전달 여부는 저장하지 않았습니다.",
        ),
        "server-error": (
            "서버 오류 응답",
            "info",
            "high",
            "HTTP 5xx 응답이 관찰됐습니다.",
            "오류 처리·정보 노출·재현 조건을 수동 확인할 후보입니다.",
            "응답 본문을 저장하지 않아 오류 세부 정보는 분석하지 않았습니다.",
        ),
    }
    candidates: list[HarReviewCandidate] = []
    for key, definition in definitions.items():
        indexes = groups.get(key)
        if not indexes:
            continue
        title, severity, confidence, fact, interpretation, uncertainty = definition
        candidates.append(
            HarReviewCandidate(
                id=f"har.{key.replace('-', '_')}",
                title=title,
                severity=severity,
                confidence=confidence,
                fact=f"{fact} 해당 Entry: {', '.join(str(value) for value in indexes[:32])}"
                + (" 외" if len(indexes) > 32 else ""),
                interpretation=interpretation,
                uncertainty=uncertainty,
                entry_indexes=tuple(indexes),
            )
        )
    return tuple(candidates)


def _headers(value: object) -> tuple[tuple[str, ...], dict[str, tuple[str, ...]]]:
    if not isinstance(value, list):
        return (), {}
    collected: dict[str, list[str]] = {}
    for row in value[:MAX_LIST_ITEMS]:
        if not isinstance(row, Mapping):
            continue
        name = _text(row.get("name"), 256).strip().lower()
        if not name:
            continue
        collected.setdefault(name, []).append(_text(row.get("value"), MAX_TEXT))
    return (
        tuple(sorted(collected)),
        {name: tuple(values) for name, values in collected.items()},
    )


def _query_names(request: Mapping[str, object], raw_url: str) -> tuple[str, ...]:
    names: list[str] = []
    query = request.get("queryString")
    if isinstance(query, list):
        for row in query[:MAX_LIST_ITEMS]:
            if isinstance(row, Mapping):
                name = _text(row.get("name"), 256).strip()
                if name:
                    names.append(name)
    if not names:
        try:
            names.extend(
                name[:256]
                for name, _value in parse_qsl(
                    urlsplit(raw_url).query,
                    keep_blank_values=True,
                    max_num_fields=MAX_LIST_ITEMS,
                )
                if name
            )
        except (ValueError, UnicodeError):
            pass
    return tuple(dict.fromkeys(names[:MAX_LIST_ITEMS]))


def _cookie_names(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    names = []
    for row in value[:MAX_LIST_ITEMS]:
        if isinstance(row, Mapping):
            name = _text(row.get("name"), 256).strip()
            if name:
                names.append(name)
    return tuple(dict.fromkeys(names))


def _is_sensitive_query_name(value: str) -> bool:
    compact = re.sub(r"[^a-z0-9]", "", value.lower())
    return bool(
        _SENSITIVE_QUERY_NAME.search(value)
        or compact in _SENSITIVE_COMPACT_QUERY_NAMES
    )


def _response_cookies(
    value: object,
    header_values: tuple[str, ...],
    https: bool,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    names: list[str] = []
    issues: list[str] = []
    if isinstance(value, list):
        for row in value[:MAX_LIST_ITEMS]:
            if not isinstance(row, Mapping):
                continue
            name = _text(row.get("name"), 256).strip()
            if not name:
                continue
            names.append(name)
            missing = []
            if https and not bool(row.get("secure")):
                missing.append("Secure")
            if not bool(row.get("httpOnly")):
                missing.append("HttpOnly")
            if not _text(row.get("sameSite"), 32):
                missing.append("SameSite")
            if missing:
                issues.append(f"{name}: {', '.join(missing)}")
    if not names:
        for header in header_values[:MAX_LIST_ITEMS]:
            first, *attributes = header.split(";")
            name = first.split("=", 1)[0].strip()[:256]
            if not name:
                continue
            names.append(name)
            lowered = {part.strip().split("=", 1)[0].lower() for part in attributes}
            missing = []
            if https and "secure" not in lowered:
                missing.append("Secure")
            if "httponly" not in lowered:
                missing.append("HttpOnly")
            if "samesite" not in lowered:
                missing.append("SameSite")
            if missing:
                issues.append(f"{name}: {', '.join(missing)}")
    return tuple(dict.fromkeys(names)), tuple(issues)


def _missing_security_headers(
    headers: tuple[str, ...],
    mime_type: str,
    https: bool,
    status: int | None,
) -> tuple[str, ...]:
    if not mime_type.startswith("text/html"):
        return ()
    if status is not None and not 200 <= status < 400:
        return ()
    names = set(headers)
    missing = []
    if "content-security-policy" not in names:
        missing.append("content-security-policy")
    if "x-content-type-options" not in names:
        missing.append("x-content-type-options")
    if (
        "x-frame-options" not in names
        and "content-security-policy" not in names
    ):
        missing.append("frame protection")
    if "referrer-policy" not in names:
        missing.append("referrer-policy")
    if https and "strict-transport-security" not in names:
        missing.append("strict-transport-security")
    return tuple(missing)


def _redacted_url(
    value: str,
    query_names: tuple[str, ...] | None,
) -> tuple[str, str, str, str]:
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        if scheme not in {"http", "https"} or not host:
            return "<invalid-url>", "", "", ""
        port = parsed.port
    except (TypeError, ValueError, UnicodeError):
        return "<invalid-url>", "", "", ""
    display_host = f"[{host}]" if ":" in host else host
    default_port = (scheme == "http" and port == 80) or (
        scheme == "https" and port == 443
    )
    authority = display_host if port is None or default_port else f"{display_host}:{port}"
    path = _redacted_path(parsed.path or "/")
    if query_names is None:
        try:
            query_names = tuple(
                name[:256]
                for name, _value in parse_qsl(
                    parsed.query,
                    keep_blank_values=True,
                    max_num_fields=MAX_LIST_ITEMS,
                )
                if name
            )
        except (ValueError, UnicodeError):
            query_names = ()
    query = "&".join(f"{quote(name, safe='-._~')}=<redacted>" for name in query_names)
    origin = f"{scheme}://{authority}"
    return urlunsplit((scheme, authority, path, query, "")), origin, host, path


def _redacted_path(path: str) -> str:
    pieces = path[:MAX_TEXT].split("/")
    # Judge the decoded segment too, so a percent-encoded token is still hidden.
    redacted = [
        "<redacted-segment>"
        if _TOKENISH_SEGMENT.fullmatch(piece) or _TOKENISH_SEGMENT.fullmatch(unquote(piece))
        else piece
        for piece in pieces
    ]
    value = "/".join(redacted)
    return value if value.startswith("/") else "/" + value


def _origin(value: str) -> str:
    _url, origin, _host, _path = _redacted_url(value, None)
    return origin


def _text(value: object, limit: int) -> str:
    return value[:limit] if isinstance(value, str) else ""


def _integer(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return None


def _size(value: object) -> int | None:
    parsed = _integer(value)
    return parsed if parsed is not None and parsed >= 0 else None


def _number(value: object) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        parsed = float(value)
        return round(parsed, 3) if math.isfinite(parsed) else None
    return None
