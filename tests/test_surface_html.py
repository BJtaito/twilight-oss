import unittest

from twilight.gui.surface_html import render_surface_map_html
from twilight.web.surface import SurfaceMapBuilder


class SurfaceHtmlTests(unittest.TestCase):
    def test_renderer_contains_local_interactive_graph_contract(self):
        builder = SurfaceMapBuilder("https://example.test/")
        endpoint = builder.add_endpoint(
            "https://example.test/api/users",
            method="GET",
            observed=True,
            depth=1,
            discovered_by="test",
        )
        builder.add_relation(builder.root_id, endpoint, "link")
        document = render_surface_map_html(builder.build(), nonce="fixed-nonce")
        self.assertIn("TWILIGHT Attack Surface", document)
        self.assertIn('id="severity"', document)
        self.assertIn('id="cluster"', document)
        self.assertIn('id="graph"', document)
        self.assertIn("script-src 'nonce-fixed-nonce'", document)
        self.assertNotIn("https://cdn", document)

    def test_untrusted_url_cannot_close_the_embedded_script(self):
        builder = SurfaceMapBuilder("https://example.test/")
        builder.add_endpoint(
            "https://example.test/?value=</script><img src=x onerror=alert(1)>",
            discovered_by="test",
        )
        document = render_surface_map_html(builder.build(), nonce="fixed")
        self.assertEqual(document.count("</script>"), 1)
        self.assertNotIn("<img src=x", document)
        self.assertIn("\\u003c/script\\u003e", document)

    def test_empty_map_has_a_useful_placeholder(self):
        document = render_surface_map_html(None, nonce="fixed")
        self.assertIn("Surface Map 결과가 없습니다", document)


if __name__ == "__main__":
    unittest.main()
