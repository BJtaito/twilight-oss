import socket
import unittest
from unittest.mock import patch

from twilight.web.client import WebClient, WebHop


class StubWebClient(WebClient):
    def __init__(self, hops):
        super().__init__()
        self.stub_hops = list(hops)
        self.request_count = 0

    def _request(self, target):
        self.request_count += 1
        return self.stub_hops.pop(0)


class WebClientTests(unittest.TestCase):
    @patch("twilight.web.target.socket.getaddrinfo")
    def test_cross_hostname_redirect_is_not_followed(self, getaddrinfo):
        getaddrinfo.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("93.184.216.34", 443),
            )
        ]
        hop = WebHop(
            url="https://example.com/",
            status=302,
            reason="Found",
            headers=(("Location", "https://other.example/path"),),
            elapsed_seconds=0.01,
            connected_address="93.184.216.34",
            body=b"",
            body_truncated=False,
        )
        client = StubWebClient([hop])
        result = client.fetch("https://example.com/")
        self.assertEqual(client.request_count, 1)
        self.assertIn("다른 Origin", result.redirect_blocked)

    @patch("twilight.web.target.socket.getaddrinfo")
    def test_same_hostname_different_port_redirect_is_not_followed(self, getaddrinfo):
        getaddrinfo.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("93.184.216.34", 443),
            )
        ]
        hop = WebHop(
            url="https://example.com/",
            status=302,
            reason="Found",
            headers=(("Location", "https://example.com:8443/admin"),),
            elapsed_seconds=0.01,
            connected_address="93.184.216.34",
            body=b"",
            body_truncated=False,
        )
        client = StubWebClient([hop])
        result = client.fetch("https://example.com/")
        self.assertEqual(client.request_count, 1)
        self.assertIn("다른 Origin", result.redirect_blocked)


if __name__ == "__main__":
    unittest.main()
