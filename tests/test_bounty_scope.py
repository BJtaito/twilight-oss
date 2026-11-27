from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from twilight.cli import main
from twilight.web.client import WebClient, WebFetchError, WebHop
from twilight.web.js_analysis import analyze_js_sources, har_scope_report, JsSource, load_js_sources
from twilight.web.scope import BountyScope, ScopeError

SCOPE = "# program\nexample.com\n*.example.com\napi.partner.com/v2/\n!admin.example.com\n"


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class ScopeRuleTests(unittest.TestCase):
    def setUp(self):
        self.scope = BountyScope.from_text(SCOPE)

    def test_hosts_wildcards_paths_and_exclusions(self):
        cases = {
            "https://example.com/": True,
            "http://EXAMPLE.com./login": True,
            "https://www.example.com/a": True,
            "https://a.b.example.com/": True,
            "https://admin.example.com/": False,      # exclusion wins over *.example.com
            "https://x.admin.example.com/": False,
            "https://notexample.com/": False,
            "https://example.com.evil.net/": False,
            "https://api.partner.com/v2/items": True,
            "https://api.partner.com/v1/items": False,
            "https://api.partner.com/v2/../v1/x": False,
            "ftp://example.com/": False,
            "https://user@evil.net/@example.com": False,
            "https://example.com:8443/": True,
        }
        for url, expected in cases.items():
            with self.subTest(url=url):
                self.assertEqual(self.scope.check(url).allowed, expected)

    def test_invalid_rules_and_empty_scopes_are_rejected(self):
        for text in (
            "ex*ample.com", "*.*.example.com", "example.com/a*", "!example.com", "bad host",
            "https://example.com", "example.com:443", "user@example.com", "[::1]:8080", "::1",
        ):
            with self.subTest(text=text), self.assertRaises(ScopeError):
                BountyScope.from_text(text)

    def test_web_client_refuses_out_of_scope_targets_and_redirects(self):
        client = WebClient(scope=self.scope)
        with self.assertRaisesRegex(WebFetchError, "범위 밖"):
            client.fetch("https://admin.example.com/")

        hop = WebHop("https://example.com/", 302, "Found", (("Location", "https://admin.example.com/"),),
                     0.0, "93.184.216.34", b"", False)
        resolved = object()
        with patch("twilight.web.client.resolve_web_target", return_value=type(
            "T", (), {"normalized_url": "https://example.com/"})()), \
                patch.object(WebClient, "_request", return_value=hop) as request:
            result = client.fetch("https://example.com/")
        self.assertEqual(request.call_count, 1)
        self.assertIn("범위 밖으로 향하는 Redirect", result.redirect_blocked)
        del resolved

    def test_analysis_refuses_an_out_of_scope_url_before_any_request(self):
        from twilight.application import AnalysisRequest, execute_analysis

        with tempfile.TemporaryDirectory() as directory:
            scope_file = Path(directory) / "scope.txt"
            scope_file.write_text(SCOPE, encoding="utf-8")
            request = AnalysisRequest(
                target="https://admin.example.com/", approve_network=True,
                workspace=Path(directory) / "ws", scope_file=scope_file,
            )
            with patch.object(WebClient, "_request", side_effect=AssertionError("network used")):
                with self.assertRaisesRegex(ScopeError, "범위 밖"):
                    execute_analysis(request)


class ScopeGapTests(unittest.TestCase):
    def test_every_plugin_is_refused_while_a_scope_is_enforced(self):
        from types import SimpleNamespace

        from twilight.pipeline import run_analysis_pipeline

        # Undeclared network use is not isolated on the host, so even this one is refused.
        plugin = SimpleNamespace(name="Nuclei", permissions=SimpleNamespace(network=False))
        runner = SimpleNamespace(run=lambda *args, **kwargs: self.fail("plugin was started"))
        with patch("twilight.pipeline._select_plugins", return_value=[plugin]):
            with self.assertRaisesRegex(ScopeError, "Nuclei"):
                run_analysis_pipeline(
                    object(), "https://example.com/", object(), runner, "ws",
                    web_scope=BountyScope.from_text(SCOPE),
                )

    def test_query_values_are_masked_everywhere_and_hosts_stay_separate(self):
        script = (
            'a="/api/items?token=FAKE-SECRET-1";b="https://www.example.com/x?sig=FAKE-SECRET-2#frag";\n'
            "//# sourceMappingURL=app.js.map?auth=FAKE-SECRET-3\n"
        )
        result = analyze_js_sources([
            JsSource("one.js", script, "https://www.example.com/one.js"),
            JsSource("two.js", 'p="/api/items?token=FAKE-SECRET-1";', "https://shop.example.com/two.js"),
        ])
        rendered = json.dumps(result.to_dict()) + result.display_text()
        for value in ("FAKE-SECRET-1", "FAKE-SECRET-2", "FAKE-SECRET-3", "frag"):
            self.assertNotIn(value, rendered)
        absolutes = {item.absolute for item in result.endpoints}
        self.assertIn("https://www.example.com/api/items?token=<redacted>", absolutes)
        self.assertIn("https://shop.example.com/api/items?token=<redacted>", absolutes)
        self.assertEqual(result.source_maps, ("https://www.example.com/app.js.map?auth=<redacted>",))

    def test_encoded_paths_match_rules_written_either_way(self):
        scope = BountyScope.from_text("example.com\n!example.com/관리/\n!example.com/%EC%9D%B4/\n")
        for url in ("https://example.com/%EA%B4%80%EB%A6%AC/x", "https://example.com/관리/x",
                    "https://example.com/이/x", "https://example.com/%EC%9D%B4/x"):
            with self.subTest(url=url):
                self.assertFalse(scope.check(url).allowed)
        self.assertTrue(scope.check("https://example.com/public").allowed)
        with self.assertRaises(ScopeError):
            BountyScope.from_text("example.com/a/../b")

    def test_token_like_path_segments_are_masked_in_results_and_sources(self):
        token = "0123456789abcdef0123456789abcdef"
        har = {"log": {"entries": [{
            "request": {"url": f"https://www.example.com/static/{token}/app.js"},
            "response": {"content": {"mimeType": "application/javascript",
                                     "text": f'u="/reset/{token}/confirm";'}},
        }]}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "s.har"
            path.write_text(json.dumps(har), encoding="utf-8")
            result = analyze_js_sources(load_js_sources([path]))
        rendered = json.dumps(result.to_dict()) + result.display_text()
        self.assertNotIn(token, rendered)
        self.assertIn("/reset/<redacted-segment>/confirm", rendered)

    def test_percent_encoded_token_segments_are_masked_in_all_three_outputs(self):
        token = "0123456789abcdef0123456789abcdef"
        encoded = "".join(f"%{ord(char):02X}" for char in token)
        har = {"log": {"entries": [{
            "request": {"url": f"https://www.example.com/static/{encoded}/app.js"},
            "response": {"content": {"mimeType": "application/javascript", "text": (
                f'u="/reset/{encoded}/confirm";\n//# sourceMappingURL=/maps/{encoded}/app.js.map\n'
            )}},
        }]}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "s.har"
            path.write_text(json.dumps(har), encoding="utf-8")
            result = analyze_js_sources(load_js_sources([path]))
        rendered = json.dumps(result.to_dict()) + result.display_text()
        for value in (token, encoded, encoded.lower()):
            self.assertNotIn(value, rendered)
        self.assertIn("/reset/<redacted-segment>/confirm", " ".join(item.value for item in result.endpoints))
        self.assertIn("/maps/<redacted-segment>/app.js.map", result.source_maps[0])
        self.assertEqual(result.sources, ("s.har:/static/<redacted-segment>/app.js",))

    def test_malformed_har_is_rejected_instead_of_passing_with_zero_requests(self):
        scope = BountyScope.from_text(SCOPE)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.har"
            for document in ({"log": {"entries": {}}}, {"log": {"entries": [{"request": {}}]}}, {"x": 1}):
                with self.subTest(document=document):
                    path.write_text(json.dumps(document), encoding="utf-8")
                    with self.assertRaises(Exception) as caught:
                        har_scope_report(path, scope)
                    self.assertIn("bad.har", str(caught.exception))


class JsAnalysisTests(unittest.TestCase):
    SCRIPT = (
        'const a="/api/v1/users";fetch("/api/v1/orders?id=1");const k="AKIAABCDEFGHIJKLMNOP";'
        'var c={apiKey:"abcd1234efgh5678ijkl"};img="/static/logo.png";'
        'u="https://admin.example.com/reset";v="https://www.example.com/graphql";\n'
        "//# sourceMappingURL=app.js.map\n"
    )

    def test_endpoints_secrets_and_maps_are_listed_with_masked_values(self):
        result = analyze_js_sources(
            [JsSource("app.js", self.SCRIPT, "https://www.example.com/static/app.js")],
            scope=BountyScope.from_text(SCOPE),
        )
        endpoints = {item.absolute: item.in_scope for item in result.endpoints}
        self.assertTrue(endpoints["https://www.example.com/api/v1/users"])
        self.assertFalse(endpoints["https://admin.example.com/reset"])
        self.assertNotIn("https://www.example.com/static/logo.png", endpoints)
        self.assertEqual(result.endpoints[-1].absolute, "https://admin.example.com/reset")
        kinds = {item.kind: item for item in result.secrets}
        self.assertEqual(set(kinds), {"aws-access-key-id", "assigned-secret"})
        rendered = json.dumps(result.to_dict())
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", rendered)
        self.assertNotIn("abcd1234efgh5678ijkl", rendered)
        self.assertEqual(result.source_maps, ("https://www.example.com/static/app.js.map",))

    def test_har_javascript_responses_and_scope_report(self):
        har = {"log": {"entries": [
            {"request": {"url": "https://www.example.com/app.js"},
             "response": {"content": {"mimeType": "application/javascript", "text": self.SCRIPT}}},
            {"request": {"url": "https://cdn.other.net/lib.js"},
             "response": {"content": {"mimeType": "text/plain", "text": "x"}}},
            {"request": {"url": "https://admin.example.com/x"}, "response": {"content": {}}},
        ]}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "session.har"
            path.write_text(json.dumps(har), encoding="utf-8")
            sources = load_js_sources([path])
            self.assertEqual([source.base_url for source in sources], [
                "https://www.example.com/app.js", "https://cdn.other.net/lib.js",
            ])
            report = har_scope_report(path, BountyScope.from_text(SCOPE))
            self.assertEqual((report["requests"], report["out_of_scope_requests"]), (3, 2))
            code, out, _ = _run(["web", "scope-check", "--scope", str(self._scope(directory)), str(path), "--json"])
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["results"][0]["out_of_scope_requests"], 2)

    def _scope(self, directory):
        path = Path(directory) / "scope.txt"
        path.write_text(SCOPE, encoding="utf-8")
        return path

    def test_cli_js_scan_and_url_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "app.js"
            script.write_text(self.SCRIPT, encoding="utf-8")
            code, out, _ = _run(["web", "js-scan", str(script), "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(len(json.loads(out)["secrets"]), 2)
            scope = self._scope(directory)
            self.assertEqual(_run(["web", "scope-check", "--scope", str(scope), "https://example.com/"])[0], 0)
            code, out, _ = _run(["web", "scope-check", "--scope", str(scope), "https://admin.example.com/"])
            self.assertEqual(code, 1)
            self.assertIn("OUT", out)
