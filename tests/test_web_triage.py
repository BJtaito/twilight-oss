import unittest

from twilight.web.client import TlsInfo, WebFetchResult, WebHop
from twilight.web.target import ResolvedWebTarget
from twilight.web.triage import analyze_url


def target(url="https://example.com/"):
    return ResolvedWebTarget(
        original_url=url,
        normalized_url=url,
        scheme=url.split(":", 1)[0],
        hostname="example.com",
        port=443 if url.startswith("https:") else 80,
        request_target="/",
        addresses=("93.184.216.34",),
    )


def tls(verified=True):
    return TlsInfo(
        verified=verified,
        verification_error=None if verified else "certificate verify failed",
        protocol="TLSv1.3",
        cipher="TLS_AES_256_GCM_SHA384",
        peer_certificate_sha256="a" * 64,
        subject="commonName=example.com",
        issuer="commonName=Example CA",
        not_after="Dec 31 23:59:59 2030 GMT",
    )


class FakeClient:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def fetch(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.result


class FailIfCalledClient:
    def fetch(self, url, **kwargs):
        raise AssertionError("network client must not run before approval")


class WebTriageTests(unittest.TestCase):
    def test_explicit_network_approval_is_required_before_client_use(self):
        with self.assertRaisesRegex(PermissionError, "approve-network"):
            analyze_url("https://example.com/", client=FailIfCalledClient())

    def test_html_headers_and_cookies_are_explained_without_cookie_value(self):
        body = (
            b"<html><title>Account</title><form><input type='password'>"
            b"<script src='https://cdn.example.net/a.js'></script></form></html>"
        )
        hop = WebHop(
            url="https://example.com/",
            status=200,
            reason="OK",
            headers=(
                ("Content-Type", "text/html; charset=utf-8"),
                ("Set-Cookie", "sid=do-not-expose; Path=/"),
            ),
            elapsed_seconds=0.123,
            connected_address="93.184.216.34",
            body=body,
            body_truncated=False,
            tls=tls(),
        )
        fetched = WebFetchResult(target(), (hop,), hop.url)
        result = analyze_url(
            hop.url,
            approve_network=True,
            client=FakeClient(fetched),
        )
        finding_ids = {finding.id for finding in result.findings}
        self.assertIn("web.missing_security_headers", finding_ids)
        self.assertIn("web.cookie_attributes", finding_ids)
        self.assertNotIn("web.password_over_http", finding_ids)
        self.assertEqual(
            next(item.value for item in result.evidence if item.id == "web.html_passwords"),
            1,
        )
        self.assertNotIn("do-not-expose", str(result.to_dict()))

    def test_defensive_headers_and_cookie_flags_avoid_false_finding(self):
        hop = WebHop(
            url="https://example.com/",
            status=200,
            reason="OK",
            headers=(
                ("Content-Type", "text/html"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "strict-origin-when-cross-origin"),
                ("Permissions-Policy", "camera=()"),
                ("Set-Cookie", "sid=value; Secure; HttpOnly; SameSite=Lax"),
            ),
            elapsed_seconds=0.05,
            connected_address="93.184.216.34",
            body=b"<html><title>Safe defaults</title></html>",
            body_truncated=False,
            tls=tls(),
        )
        result = analyze_url(
            hop.url,
            approve_network=True,
            client=FakeClient(WebFetchResult(target(), (hop,), hop.url)),
        )
        finding_ids = {finding.id for finding in result.findings}
        self.assertNotIn("web.missing_security_headers", finding_ids)
        self.assertNotIn("web.cookie_attributes", finding_ids)

    def test_password_field_over_http_is_high_confidence_finding(self):
        url = "http://example.com/"
        hop = WebHop(
            url=url,
            status=200,
            reason="OK",
            headers=(("Content-Type", "text/html"),),
            elapsed_seconds=0.05,
            connected_address="93.184.216.34",
            body=b"<html><input TYPE='password'></html>",
            body_truncated=False,
        )
        result = analyze_url(
            url,
            approve_network=True,
            client=FakeClient(WebFetchResult(target(url), (hop,), url)),
        )
        finding_ids = {finding.id for finding in result.findings}
        self.assertIn("web.cleartext_transport", finding_ids)
        self.assertIn("web.password_over_http", finding_ids)


if __name__ == "__main__":
    unittest.main()
