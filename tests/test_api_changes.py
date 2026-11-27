from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from twilight.cli import main
from twilight.web.api_changes import ApiChangeError, load_api_changes

TOKEN = "FAKEtoken0123456789abcdefghijklmnopqrstuv"


def change(change_id, level=3, method="GET", path="/api/orders/{id}", text="changed", **extra):
    return {"id": change_id, "text": text, "level": level, "operation": method, "operationId": "x",
            "path": path, "source": "C:\\Users\\kim\\specs\\new.yaml", "section": "paths", **extra}


class ApiChangesTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "changes.json"

    def write(self, document):
        self.path.write_text(json.dumps(document), encoding="utf-8")

    def test_security_changes_first_and_sources_dropped(self):
        self.write([
            change("response-property-removed", level=2, text="removed 'email'"),
            change("api-security-removed", level=3, method="post", path="/api/admin/users",
                   text=f"removed the security requirement, example {TOKEN}"),
            change("new-optional-request-parameter", level=1),
        ])
        report = load_api_changes(self.path)
        first = report.changes[0]
        self.assertEqual((first.change_id, first.security, first.method, first.level),
                         ("api-security-removed", True, "POST", "breaking"))
        self.assertEqual([item.level for item in report.changes[1:]], ["warning", "info"])
        self.assertEqual(report.levels, (("breaking", 1), ("warning", 1), ("info", 1)))
        rendered = json.dumps(report.to_dict()) + report.display_text()
        self.assertNotIn(TOKEN, rendered)
        self.assertNotIn("Users", rendered)
        self.assertEqual(first.row()[0], "보안 요구 변경")

    def test_wrapped_list_and_string_levels(self):
        self.write({"changes": [change("api-path-removed-without-deprecation", level="error")]})
        self.assertEqual(load_api_changes(self.path).changes[0].level, "breaking")

    def test_invalid_items_name_the_item(self):
        cases = [
            ({"x": 1}, "no change list"),
            ([change("Bad Id")], "item 1: id"),
            ([change("ok-id"), change("ok-id", level=True)], "item 2: level"),
            ([change("ok-id", method="FETCH")], "item 1: operation"),
            ([change("ok-id", text=7)], "item 1: text"),
        ]
        for document, message in cases:
            with self.subTest(message=message):
                self.write(document)
                with self.assertRaisesRegex(ApiChangeError, message):
                    load_api_changes(self.path)

    def test_cli(self):
        self.write([change("api-security-removed")])
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["web", "api-changes", str(self.path), "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out.getvalue())["changes"][0]["security"])
