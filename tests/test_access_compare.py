from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from twilight.cli import main
from twilight.web.access_compare import AccessCompareError, compare_har_accounts
from twilight.web.scope import BountyScope


def entry(url, status=200, body="", method="GET"):
    return {"request": {"method": method, "url": url},
            "response": {"status": status, "content": {"text": body, "size": len(body)}}}


A = [
    entry("https://app.example.com/api/orders/10452"),
    entry("https://app.example.com/api/profile?user_id=7781", body='{"id":7781,"name":"a"}'),
    entry("https://app.example.com/admin/users"),
    entry("https://app.example.com/api/docs/3f2b8c9e-1a2b-4c3d-9e8f-0a1b2c3d4e5f?token=FAKE-TOKEN-VALUE"),
    entry("https://app.example.com/static/app.js"),
]
B = [
    entry("https://app.example.com/api/orders/20991"),
    entry("https://app.example.com/api/profile?user_id=7781", body='{"id":7781}'),
    entry("https://app.example.com/api/feed", body='{"items":[{"order":10452}]}'),
    entry("https://app.example.com/api/orders/10452", status=403),
    entry("https://admin.example.com/x"),
]


class AccessCompareTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.a, self.b = self.root / "a.har", self.root / "b.har"
        self.a.write_text(json.dumps({"log": {"entries": A}}), encoding="utf-8")
        self.b.write_text(json.dumps({"log": {"entries": B}}), encoding="utf-8")
        self.scope = BountyScope.from_text("*.example.com\n!admin.example.com\n")

    def _row(self, result, path, origin="https://app.example.com"):
        return next(row for row in result.endpoints if row.path == path and row.origin == origin)

    def test_endpoints_are_lined_up_with_observations(self):
        result = compare_har_accounts(self.a, self.b, scope=self.scope)
        self.assertEqual((result.a_requests, result.b_requests, result.skipped_out_of_scope), (4, 4, 1))
        orders = self._row(result, "/api/orders/{id}")
        self.assertEqual((orders.a_statuses, orders.b_statuses), ((200,), (200, 403)))
        self.assertEqual(orders.observations, ("both", "different-ids"))
        self.assertEqual((orders.a_entries, orders.b_entries), ((1,), (1, 4)))
        profile = self._row(result, "/api/profile?user_id={id}")
        self.assertIn("same-id-both-2xx", profile.observations)
        self.assertEqual(self._row(result, "/admin/users").observations, ("only-a",))
        feed = self._row(result, "/api/feed")
        self.assertEqual(feed.observations, ("only-b", "b-body-has-a-id"))
        self.assertEqual(result.endpoints[0].path, "/api/feed")  # strongest observation first

    def test_no_identifier_values_or_replay_urls_are_output(self):
        result = compare_har_accounts(self.a, self.b)
        rendered = json.dumps(result.to_dict()) + result.display_text()
        for value in ("10452", "20991", "7781", "3f2b8c9e-1a2b-4c3d-9e8f-0a1b2c3d4e5f", "FAKE-TOKEN-VALUE"):
            self.assertNotIn(value, rendered)
        orders = self._row(result, "/api/orders/{id}")
        self.assertTrue(all(item.startswith("id#") for item in orders.a_ids + orders.b_ids))
        self.assertNotEqual(orders.a_ids, orders.b_ids)
        profile = self._row(result, "/api/profile?user_id={id}")
        self.assertEqual(set(profile.a_ids) & set(profile.b_ids), set(profile.a_ids))  # same id, same label

    def test_labels_are_local_to_one_comparison(self):
        first = self._row(compare_har_accounts(self.a, self.b), "/api/orders/{id}").a_ids
        self.a.write_text(json.dumps({"log": {"entries": [
            entry("https://app.example.com/api/items/555"), *A,
        ]}}), encoding="utf-8")
        second = self._row(compare_har_accounts(self.a, self.b), "/api/orders/{id}").a_ids
        self.assertEqual(first, ("id#1",))
        self.assertNotEqual(first, second)  # the same identifier is not linkable across results

    def test_body_observation_stays_within_one_origin(self):
        self.a.write_text(json.dumps({"log": {"entries": [
            entry("https://app.example.com/api/orders/10452"),
        ]}}), encoding="utf-8")
        self.b.write_text(json.dumps({"log": {"entries": [
            entry("https://app.example.com:8443/api/feed", body='{"n":10452}'),
            entry("https://app.example.com/api/feed", body='{"n":10452}'),
        ]}}), encoding="utf-8")
        result = compare_har_accounts(self.a, self.b)
        self.assertNotIn("b-body-has-a-id", self._row(result, "/api/feed", "https://app.example.com:8443").observations)
        self.assertIn("b-body-has-a-id", self._row(result, "/api/feed").observations)

    def test_services_on_different_ports_or_schemes_stay_apart(self):
        self.a.write_text(json.dumps({"log": {"entries": [
            entry("https://app.example.com/api/x"), entry("https://app.example.com:8443/api/x"),
            entry("http://app.example.com/api/x"), entry("https://app.example.com:443/api/y"),
        ]}}), encoding="utf-8")
        result = compare_har_accounts(self.a, self.b)
        origins = {(row.origin, row.path) for row in result.endpoints if row.path.startswith("/api/x")}
        self.assertEqual(origins, {
            ("https://app.example.com", "/api/x"), ("https://app.example.com:8443", "/api/x"),
            ("http://app.example.com", "/api/x"),
        })
        self.assertTrue(any(row.origin == "https://app.example.com" and row.path == "/api/y" for row in result.endpoints))

    def test_ipv6_origins_keep_host_and_port_apart(self):
        self.a.write_text(json.dumps({"log": {"entries": [
            entry("http://[::1]:8080/api/x"), entry("http://[::1:8080]/api/x"),
            entry("https://[2001:db8::1]/api/x"),
        ]}}), encoding="utf-8")
        origins = {row.origin for row in compare_har_accounts(self.a, self.b).endpoints if row.path == "/api/x"}
        self.assertEqual(origins, {"http://[::1]:8080", "http://[::1:8080]", "https://[2001:db8::1]"})

    def test_broken_url_reports_the_entry(self):
        cases = [("https://app.example.com:99999/x", 200), ("not a url", 200), (7, 200),
                 ("https://app.example.com/x", 200.5), ("https://app.example.com/x", True),
                 ("https://app.example.com/x", "200")]
        for url, status in cases:
            with self.subTest(url=url, status=status):
                self.b.write_text(json.dumps({"log": {"entries": [
                    entry("https://app.example.com/ok"), {"request": {"url": url}, "response": {"status": status}},
                ]}}), encoding="utf-8")
                with self.assertRaisesRegex(AccessCompareError, "b.har: entry 2"):
                    compare_har_accounts(self.a, self.b)

    def test_empty_or_malformed_har_is_rejected(self):
        self.b.write_text(json.dumps({"log": {"entries": [entry("https://app.example.com/a.css")]}}), encoding="utf-8")
        with self.assertRaisesRegex(AccessCompareError, "no in-scope"):
            compare_har_accounts(self.a, self.b)
        self.b.write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(AccessCompareError, "not a HAR"):
            compare_har_accounts(self.a, self.b)

    def test_cli_json(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["web", "access-compare", str(self.a), str(self.b), "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out.getvalue())["endpoints"])
