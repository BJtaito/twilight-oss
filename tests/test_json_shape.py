import base64
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from twilight.cli import main
from twilight.web.access_compare import AccessCompareError, compare_json_shapes
from twilight.web.json_shape import JsonShapeError, compare_shapes, json_shape

SECRET_VALUES = ("7781", "a@example.com", "FAKE-SECRET-VALUE", "1001", "2002")
A_BODY = {"id": 7781, "name": "FAKE-SECRET-VALUE", "roles": ["user"], "friends": {"1001": {"since": "x"}}}
B_BODY = {"id": "7781", "name": "FAKE-SECRET-VALUE", "email": "a@example.com", "roles": ["user", "admin"],
          "friends": {"2002": {"since": "y"}, "a@example.com": {"since": "z"}}}


def entry(url, body, status=200, base64_body=False):
    text = json.dumps(body) if not isinstance(body, str) else body
    content = {"text": text, "size": len(text)}
    if base64_body:
        content = {"text": base64.b64encode(text.encode()).decode(), "encoding": "base64", "size": len(text)}
    return {"request": {"method": "GET", "url": url}, "response": {"status": status, "content": content}}


class JsonShapeTests(unittest.TestCase):
    def test_types_lengths_and_masked_keys_without_values(self):
        rows = {row.path: row for row in compare_shapes(json_shape(json.dumps(A_BODY)), json_shape(json.dumps(B_BODY)))}
        self.assertEqual(rows["$.email"].observations, ("only-b",))
        self.assertEqual((rows["$.id"].a_types, rows["$.id"].b_types), (("number",), ("string",)))
        self.assertEqual((rows["$.roles"].a_lengths, rows["$.roles"].b_lengths), ((1,), (2,)))
        self.assertNotIn("$.friends.{key}", rows)  # same shape under id-like keys: no difference
        rendered = json.dumps([row.row() for row in rows.values()])
        for value in SECRET_VALUES:
            self.assertNotIn(value, rendered)

    def test_depth_32_is_compared_and_33_is_refused(self):
        from twilight.web.json_shape import MAX_DEPTH, JsonShapeLimitError

        def nested(levels, leaf):
            value = leaf
            for _ in range(levels):
                value = {"n": value}
            return json.dumps(value)

        deepest = "$" + ".n" * MAX_DEPTH
        rows = compare_shapes(json_shape(nested(MAX_DEPTH, 1)), json_shape(nested(MAX_DEPTH, "1")))
        self.assertEqual([(row.path, row.observations) for row in rows], [(deepest, ("type-differs",))])
        with self.assertRaises(JsonShapeLimitError):
            json_shape(nested(MAX_DEPTH + 1, 1))

    def test_unusual_keys_are_quoted_and_errors_never_quote_the_body(self):
        shape = json_shape(json.dumps({"a.b": 1, "x y": {"c": True}}))
        self.assertIn('$["a.b"]', shape)
        self.assertIn('$["x y"].c', shape)
        with self.assertRaises(JsonShapeError) as caught:
            json_shape('{"token": "FAKE-SECRET-VALUE"')
        self.assertNotIn("FAKE-SECRET-VALUE", str(caught.exception))


class JsonShapeMaskingTests(unittest.TestCase):
    def test_percent_encoded_identifier_keys_are_masked(self):
        shape = json_shape(json.dumps({"a%40example.com": 1, "%37%37%38%31": 2, "plain": 3}))
        self.assertEqual(sorted(shape), ["$", "$.plain", "$.{key}"])


class JsonShapeComparisonTests(unittest.TestCase):
    PATH = "/api/profile?user_id={id}"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.a, self.b = root / "a.har", root / "b.har"
        url = "https://app.example.com/api/profile?user_id=7781"
        self.a.write_text(json.dumps({"log": {"entries": [
            entry(url, {"error": "x"}, status=500), entry(url, A_BODY),
        ]}}), encoding="utf-8")
        self.b.write_text(json.dumps({"log": {"entries": [
            entry("https://app.example.com/other", {}), entry(url, B_BODY, base64_body=True), entry(url, "<html>"),
        ]}}), encoding="utf-8")

    def compare(self, **kwargs):
        return compare_json_shapes(self.a, self.b, origin="https://app.example.com", method="GET",
                                   path=self.PATH, **kwargs)

    def test_defaults_to_first_success_and_reports_entries(self):
        result = self.compare()
        self.assertEqual((result.a_entry, result.b_entry), (2, 2))
        self.assertTrue(result.a_json and result.b_json)
        self.assertIn("$.email", [row.path for row in result.rows])
        rendered = json.dumps(result.to_dict()) + result.display_text()
        for value in SECRET_VALUES:
            self.assertNotIn(value, rendered)

    def test_entries_can_be_chosen_and_must_belong_to_the_row(self):
        result = self.compare(b_entry=3)
        self.assertEqual(result.b_entry, 3)
        self.assertFalse(result.b_json)
        with self.assertRaisesRegex(AccessCompareError, r"B entry #1 is not part of this row; choose one of #2, #3"):
            self.compare(b_entry=1)

    def test_errors_do_not_echo_the_requested_row(self):
        with self.assertRaises(AccessCompareError) as caught:
            compare_json_shapes(self.a, self.b, origin="https://app.example.com", method="GET",
                                path="/api/profile?user_id=7781&token=FAKE-SECRET-VALUE")
        self.assertNotIn("FAKE-SECRET-VALUE", str(caught.exception))
        self.assertNotIn("7781", str(caught.exception))

    def test_limits_and_broken_base64_stop_with_the_entry(self):
        from unittest.mock import patch

        with patch("twilight.web.json_shape.MAX_NODES", 3):
            with self.assertRaisesRegex(AccessCompareError, r"a.har: entry 2: .*more than 3 values"):
                self.compare()
        url = "https://app.example.com/api/profile?user_id=7781"
        broken = entry(url, {}, base64_body=True)
        broken["response"]["content"]["text"] = "%%%not-base64%%%"
        self.b.write_text(json.dumps({"log": {"entries": [broken]}}), encoding="utf-8")
        with self.assertRaisesRegex(AccessCompareError, r"b.har: entry 1: .*base64"):
            self.compare()

    def test_without_a_2xx_the_user_must_choose(self):
        url = "https://app.example.com/api/profile?user_id=7781"
        self.a.write_text(json.dumps({"log": {"entries": [entry(url, {}, status=404)]}}), encoding="utf-8")
        with self.assertRaisesRegex(AccessCompareError, r"A has no 2xx response in this row; choose an entry yourself: #1"):
            self.compare()
        self.assertEqual(self.compare(a_entry=1).a_status, 404)

    def test_non_json_side_yields_no_rows(self):
        result = self.compare(b_entry=3)
        self.assertFalse(result.b_json)
        self.assertEqual(result.rows, ())

    def test_cli(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["web", "json-diff", str(self.a), str(self.b), "--origin", "https://app.example.com",
                         "--path", self.PATH, "--a-entry", "2", "--json"])
        self.assertEqual(code, 0)
        document = json.loads(out.getvalue())
        self.assertEqual((document["a_entry"], document["b_entry"]), (2, 2))
