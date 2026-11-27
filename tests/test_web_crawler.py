import unittest

from twilight.web.client import WebFetchResult, WebHop
from twilight.web.crawler import SiteCrawler
from twilight.web.surface import SurfaceMapBuilder
from twilight.web.target import ResolvedWebTarget


def _target(url):
    return ResolvedWebTarget(
        original_url=url,
        normalized_url=url,
        scheme="https",
        hostname="example.test",
        port=443,
        request_target="/",
        addresses=("93.184.216.34",),
    )


def _result(url, body, content_type="text/html"):
    hop = WebHop(
        url=url,
        status=200,
        reason="OK",
        headers=(("Content-Type", content_type),),
        elapsed_seconds=0.01,
        connected_address="93.184.216.34",
        body=body,
        body_truncated=False,
    )
    return WebFetchResult(_target(url), (hop,), url)


class _FakeClient:
    def __init__(self, results):
        self.results = results
        self.calls = []

    def fetch(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.results[url]


class WebCrawlerTests(unittest.TestCase):
    def test_crawler_maps_safe_navigation_and_records_forms_without_submitting(self):
        root = "https://example.test/"
        client = _FakeClient(
            {
                root: _result(
                    root,
                    b"""
                    <a href='/account'>Account</a>
                    <a href='https://outside.test/tracker'>Outside</a>
                    <form action='/api/upload' method='post'></form>
                    <script src='/static/app.js'></script>
                    """,
                ),
                "https://example.test/account": _result(
                    "https://example.test/account",
                    b"<a href='/'>Home</a>",
                ),
            }
        )
        builder = SurfaceMapBuilder(root)
        stats = SiteCrawler(client, request_delay_seconds=0).crawl(
            root,
            builder,
            approve_network=True,
            max_pages=10,
            max_depth=2,
        )
        surface = builder.build()

        self.assertEqual([call[0] for call in client.calls], [root, "https://example.test/account"])
        self.assertEqual(stats.pages_requested, 2)
        self.assertEqual(stats.external_links_skipped, 1)
        upload = next(node for node in surface.nodes if node.url.endswith("/api/upload"))
        script = next(node for node in surface.nodes if node.url.endswith("/static/app.js"))
        self.assertEqual(upload.method, "POST")
        self.assertFalse(upload.observed)
        self.assertFalse(script.observed)
        self.assertTrue(any(edge.relation == "form-submit" for edge in surface.edges))
        self.assertTrue(any(edge.relation == "script" for edge in surface.edges))

    def test_crawler_requires_approval_before_client_use(self):
        root = "https://example.test/"
        client = _FakeClient({})
        with self.assertRaisesRegex(PermissionError, "approve-network"):
            SiteCrawler(client, request_delay_seconds=0).crawl(root, SurfaceMapBuilder(root))
        self.assertEqual(client.calls, [])

    def test_page_and_depth_limits_are_bounded(self):
        crawler = SiteCrawler(_FakeClient({}), request_delay_seconds=0)
        builder = SurfaceMapBuilder("https://example.test/")
        with self.assertRaisesRegex(ValueError, "max_pages"):
            crawler.crawl(
                "https://example.test/", builder, approve_network=True, max_pages=101
            )
        with self.assertRaisesRegex(ValueError, "max_depth"):
            crawler.crawl(
                "https://example.test/", builder, approve_network=True, max_depth=6
            )


if __name__ == "__main__":
    unittest.main()
