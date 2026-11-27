from __future__ import annotations

import hashlib
import uuid
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from twilight.models import (
    AnalysisResult,
    Classification,
    Confidence,
    Evidence,
    Finding,
    Recommendation,
    Severity,
    utc_now,
)
from twilight.web.client import WebClient, WebFetchResult, WebHop
from twilight.web.target import normalize_url


def analyze_url(
    url: str,
    *,
    approve_network: bool = False,
    allow_private_target: bool = False,
    max_redirects: int = 3,
    client: WebClient | None = None,
) -> AnalysisResult:
    """Perform a bounded, unauthenticated GET after explicit network approval."""

    started_at = utc_now()
    normalized_url = normalize_url(url)
    if not approve_network:
        raise PermissionError(
            "Web Quick Triage는 대상에 HTTP 요청을 보냅니다. "
            "승인한다면 --approve-network를 명시하세요."
        )
    active_client = client or WebClient()
    fetched = active_client.fetch(
        normalized_url,
        allow_private=allow_private_target,
        max_redirects=max_redirects,
    )
    final = fetched.final_hop

    evidence = _evidence(fetched)
    findings = _findings(fetched, evidence)
    limitations = [
        "인증 정보와 Cookie를 보내지 않은 단일 GET 요청 기반의 1차 분석입니다.",
        "응답 본문은 최대 64 KiB만 수집하며 JavaScript를 실행하거나 사이트를 Crawl하지 않습니다.",
        "Form 제출, API 권한 검사, Business Logic, 상태 변경 요청과 Fuzzing은 수행하지 않았습니다.",
        "보안 Header의 존재·부재만으로 실제 취약 여부를 확정할 수 없습니다.",
        "발견 사항이 없더라도 안전함을 의미하지 않습니다.",
    ]
    if fetched.redirect_blocked:
        limitations.append(fetched.redirect_blocked)
    if final.body_truncated:
        limitations.append("응답 본문이 수집 한도를 넘어 일부만 분석했습니다.")

    parsed_final = urlsplit(fetched.final_url)
    summary = (
        f"{final.status} {final.reason or 'HTTP 응답'}을 확인했습니다. "
        f"승인된 범위에서 {len(fetched.hops)}회의 읽기 중심 HTTP 요청을 분석했습니다."
    )
    return AnalysisResult(
        schema_version="1.0",
        analysis_id=str(uuid.uuid4()),
        target_path=normalized_url,
        target_name=parsed_final.hostname or normalized_url,
        started_at=started_at,
        finished_at=utc_now(),
        summary=summary,
        classification=Classification(
            family="web",
            kind="url",
            details={
                "scheme": parsed_final.scheme,
                "hostname": parsed_final.hostname,
                "status": final.status,
            },
        ),
        scanner_backend="python-web",
        evidence=evidence,
        findings=findings,
        recommendations=[
            Recommendation(
                "projectdiscovery.nuclei",
                "Template 기반 능동 검사",
                "승인된 대상에 알려진 노출·설정 오류·취약 패턴을 저속으로 추가 확인합니다.",
                "능동 네트워크 요청·명시적 승인 필요",
            ),
            Recommendation(
                "manual-proxy",
                "인증 흐름 수동 검증",
                "Proxy에서 세션·권한·입력 처리와 Business Logic을 직접 검증합니다.",
                "상태 변경 가능·범위 확인 필요",
            ),
        ],
        limitations=limitations,
    )


def _evidence(fetched: WebFetchResult) -> list[Evidence]:
    final = fetched.final_hop
    headers = _header_map(final)
    parsed = urlsplit(fetched.final_url)
    items = [
        Evidence("web.url", "http", "정규화 URL", fetched.initial_target.normalized_url),
        Evidence(
            "web.dns",
            "dns",
            "승인된 연결 주소",
            ", ".join(fetched.initial_target.addresses),
        ),
        Evidence("web.redirects", "http", "HTTP Hop 수", len(fetched.hops)),
        Evidence("web.status", "http", "최종 HTTP 상태", f"{final.status} {final.reason}".strip()),
        Evidence("web.elapsed", "http", "최종 응답 시간", f"{final.elapsed_seconds:.3f}초"),
        Evidence("web.address", "network", "최종 연결 주소", final.connected_address),
        Evidence("web.content_type", "http", "Content-Type", headers.get("content-type", "미제공")),
        Evidence("web.body_size", "http", "수집 본문 크기", len(final.body)),
        Evidence("web.body_sha256", "http", "수집 본문 SHA-256", hashlib.sha256(final.body).hexdigest()),
    ]
    server = headers.get("server")
    powered_by = headers.get("x-powered-by")
    if server:
        items.append(Evidence("web.server", "http", "Server Header", server))
    if powered_by:
        items.append(Evidence("web.powered_by", "http", "X-Powered-By Header", powered_by))

    present_headers = _present_security_headers(headers)
    items.append(
        Evidence(
            "web.security_headers",
            "http",
            "확인된 보안 Header",
            ", ".join(present_headers) if present_headers else "없음",
        )
    )

    cookie_summary = _cookie_summary(final, parsed.scheme == "https")
    items.append(Evidence("web.cookies", "http", "Set-Cookie 속성 요약", cookie_summary[0]))

    if final.tls:
        tls = final.tls
        items.extend(
            [
                Evidence("web.tls_verified", "tls", "TLS 인증서 검증", tls.verified),
                Evidence("web.tls_protocol", "tls", "TLS Protocol", tls.protocol or "확인 불가"),
                Evidence("web.tls_cipher", "tls", "TLS Cipher", tls.cipher or "확인 불가"),
                Evidence(
                    "web.tls_fingerprint",
                    "tls",
                    "Peer 인증서 SHA-256",
                    tls.peer_certificate_sha256 or "확인 불가",
                ),
            ]
        )
        if tls.subject:
            items.append(Evidence("web.tls_subject", "tls", "인증서 Subject", tls.subject))
        if tls.issuer:
            items.append(Evidence("web.tls_issuer", "tls", "인증서 Issuer", tls.issuer))
        if tls.not_after:
            items.append(Evidence("web.tls_expiry", "tls", "인증서 만료", tls.not_after))

    html = _parse_html(final, fetched.final_url)
    if html is not None:
        items.extend(
            [
                Evidence("web.html_title", "html", "HTML Title", html.title or "없음"),
                Evidence("web.html_forms", "html", "Form 수", html.forms),
                Evidence("web.html_passwords", "html", "Password 입력 수", html.password_inputs),
                Evidence("web.html_external_scripts", "html", "외부 Script 수", html.external_scripts),
            ]
        )
    return items


def _findings(fetched: WebFetchResult, evidence: list[Evidence]) -> list[Finding]:
    final = fetched.final_hop
    parsed = urlsplit(fetched.final_url)
    headers = _header_map(final)
    evidence_ids = {item.id for item in evidence}
    findings: list[Finding] = []

    if parsed.scheme == "http":
        findings.append(
            Finding(
                "web.cleartext_transport",
                "암호화되지 않은 HTTP 연결",
                Severity.MEDIUM,
                Confidence.HIGH,
                "최종 응답이 HTTP로 전달됐습니다.",
                "네트워크 관찰자에 의해 요청과 응답이 노출·변조될 수 있습니다.",
                "상위 Proxy나 별도 보호 채널의 존재 여부는 확인하지 않았습니다.",
                ("web.url", "web.status"),
            )
        )
    if final.tls and not final.tls.verified:
        findings.append(
            Finding(
                "web.tls_unverified",
                "TLS 인증서 검증 실패",
                Severity.MEDIUM,
                Confidence.HIGH,
                final.tls.verification_error or "TLS 인증서를 신뢰 체인으로 검증하지 못했습니다.",
                "사용자는 서버 신원을 신뢰성 있게 확인하지 못할 수 있습니다.",
                "내부 CA나 검사 Proxy 환경이라면 의도된 인증서일 수 있습니다.",
                ("web.tls_verified", "web.tls_fingerprint"),
            )
        )

    missing = _missing_security_headers(headers, parsed.scheme == "https")
    if missing:
        findings.append(
            Finding(
                "web.missing_security_headers",
                "일부 방어용 HTTP Header 미확인",
                Severity.LOW,
                Confidence.HIGH,
                "응답에서 확인하지 못한 Header: " + ", ".join(missing),
                "Browser 측 완화 기능이 충분히 적용되지 않았을 가능성이 있습니다.",
                "단일 응답만 확인했으며 CSP 등 다른 정책이 동일 목적을 충족할 수 있습니다.",
                ("web.security_headers",),
            )
        )

    cookie_text, weak_cookie_count = _cookie_summary(final, parsed.scheme == "https")
    if weak_cookie_count:
        findings.append(
            Finding(
                "web.cookie_attributes",
                "Cookie 보호 속성 미확인",
                Severity.LOW,
                Confidence.MEDIUM,
                cookie_text,
                "민감한 Session Cookie라면 전송·Script 접근·Cross-site 요청 위험을 키울 수 있습니다.",
                "Cookie 용도와 전체 설정을 알 수 없어 실제 영향은 수동 확인이 필요합니다.",
                ("web.cookies",),
            )
        )

    html = _parse_html(final, fetched.final_url)
    if html and html.password_inputs and parsed.scheme == "http":
        findings.append(
            Finding(
                "web.password_over_http",
                "HTTP 페이지의 Password 입력",
                Severity.HIGH,
                Confidence.HIGH,
                f"암호화되지 않은 페이지에서 Password 입력 {html.password_inputs}개를 확인했습니다.",
                "사용자가 자격 증명을 입력하면 전송 경로 보호가 부족할 수 있습니다.",
                "Form action이 별도 HTTPS Endpoint인지와 실제 제출 동작은 확인하지 않았습니다.",
                ("web.html_passwords", "web.url"),
            )
        )

    if final.status >= 500:
        findings.append(
            Finding(
                "web.server_error",
                "서버 오류 응답",
                Severity.INFO,
                Confidence.HIGH,
                f"서버가 HTTP {final.status}로 응답했습니다.",
                "일시적 장애 또는 처리 오류일 수 있어 정상 분석 범위가 제한됐습니다.",
                "이 상태 코드만으로 보안 취약점을 의미하지 않습니다.",
                ("web.status",),
            )
        )
    return [finding for finding in findings if set(finding.evidence_ids) <= evidence_ids]


def _header_map(hop: WebHop) -> dict[str, str]:
    values: dict[str, str] = {}
    for name, value in hop.headers:
        key = name.lower()
        if key != "set-cookie":
            values[key] = value
    return values


def _present_security_headers(headers: dict[str, str]) -> list[str]:
    names = (
        "strict-transport-security",
        "content-security-policy",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "permissions-policy",
    )
    return [name for name in names if name in headers]


def _missing_security_headers(headers: dict[str, str], is_https: bool) -> list[str]:
    missing: list[str] = []
    if is_https and "strict-transport-security" not in headers:
        missing.append("Strict-Transport-Security")
    if "content-security-policy" not in headers:
        missing.append("Content-Security-Policy")
    if "x-content-type-options" not in headers:
        missing.append("X-Content-Type-Options")
    csp = headers.get("content-security-policy", "").lower()
    if "x-frame-options" not in headers and "frame-ancestors" not in csp:
        missing.append("X-Frame-Options 또는 CSP frame-ancestors")
    if "referrer-policy" not in headers:
        missing.append("Referrer-Policy")
    return missing


def _cookie_summary(hop: WebHop, is_https: bool) -> tuple[str, int]:
    cookies = hop.headers_all("set-cookie")
    if not cookies:
        return "Set-Cookie 없음", 0
    missing_secure = 0
    missing_http_only = 0
    missing_same_site = 0
    for cookie in cookies:
        attributes = {part.strip().split("=", 1)[0].lower() for part in cookie.split(";")[1:]}
        if is_https and "secure" not in attributes:
            missing_secure += 1
        if "httponly" not in attributes:
            missing_http_only += 1
        if "samesite" not in attributes:
            missing_same_site += 1
    weak = missing_secure + missing_http_only + missing_same_site
    return (
        f"Cookie {len(cookies)}개; Secure 누락 {missing_secure}, "
        f"HttpOnly 누락 {missing_http_only}, SameSite 누락 {missing_same_site}",
        weak,
    )


class _HtmlSummaryParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title_parts: list[str] = []
        self.in_title = False
        self.forms = 0
        self.password_inputs = 0
        self.external_scripts = 0

    @property
    def title(self) -> str:
        return " ".join("".join(self.title_parts).split())[:500]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name.lower(): value for name, value in attrs}
        tag = tag.lower()
        if tag == "title":
            self.in_title = True
        elif tag == "form":
            self.forms += 1
        elif tag == "input" and (values.get("type") or "").lower() == "password":
            self.password_inputs += 1
        elif tag == "script" and values.get("src"):
            source = urlsplit(urljoin(self.base_url, values["src"] or ""))
            base = urlsplit(self.base_url)
            if source.hostname and source.hostname != base.hostname:
                self.external_scripts += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)


def _parse_html(hop: WebHop, base_url: str) -> _HtmlSummaryParser | None:
    content_type = hop.header("content-type") or ""
    body_start = hop.body.lstrip()[:32].lower()
    if "html" not in content_type.lower() and not body_start.startswith((b"<!doctype html", b"<html")):
        return None
    charset = "utf-8"
    for part in content_type.split(";")[1:]:
        if "charset=" in part.lower():
            charset = part.split("=", 1)[1].strip().strip('"') or "utf-8"
            break
    try:
        text = hop.body.decode(charset, errors="replace")
    except LookupError:
        text = hop.body.decode("utf-8", errors="replace")
    parser = _HtmlSummaryParser(base_url)
    parser.feed(text)
    parser.close()
    return parser
