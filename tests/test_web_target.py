import socket
import unittest
from unittest.mock import patch

from twilight.web.target import WebScopeError, normalize_url, resolve_web_target


def address_records(address: str):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, 443))]


class WebTargetTests(unittest.TestCase):
    def test_url_is_normalized_and_fragment_is_removed(self):
        self.assertEqual(
            normalize_url("HTTPS://ExAmPle.COM:443/a?q=1#secret"),
            "https://example.com/a?q=1",
        )
        self.assertEqual(normalize_url("http://example.com"), "http://example.com/")

    def test_embedded_credentials_are_rejected(self):
        with self.assertRaisesRegex(WebScopeError, "사용자 이름"):
            normalize_url("https://user:password@example.com/")

    @patch("twilight.web.target.socket.getaddrinfo")
    def test_private_address_is_blocked_by_default(self, getaddrinfo):
        getaddrinfo.return_value = address_records("127.0.0.1")
        with self.assertRaisesRegex(WebScopeError, "사설·Loopback"):
            resolve_web_target("https://internal.example/")

        target = resolve_web_target("https://internal.example/", allow_private=True)
        self.assertEqual(target.addresses, ("127.0.0.1",))

    @patch("twilight.web.target.socket.getaddrinfo")
    def test_global_address_is_accepted_and_pinned(self, getaddrinfo):
        getaddrinfo.return_value = address_records("93.184.216.34")
        target = resolve_web_target("https://example.com/path")
        self.assertEqual(target.hostname, "example.com")
        self.assertEqual(target.addresses, ("93.184.216.34",))
        self.assertEqual(target.request_target, "/path")


if __name__ == "__main__":
    unittest.main()
