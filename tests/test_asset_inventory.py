from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from twilight.cli import main
from twilight.web.asset_inventory import (
    MAX_INVENTORY_BYTES,
    MAX_INVENTORY_ROWS,
    AssetInventoryError,
    load_asset_inventory,
)


def inventory(*rows, version=1):
    return {"schema_version": version, "assets": list(rows)}


class AssetInventoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "private-filename.json"

    def write(self, document):
        self.path.write_text(json.dumps(document), encoding="utf-8-sig")

    def test_relabels_assets_and_counts_unique_types(self):
        self.write(inventory(
            {"id": "asset#7301", "type": "web"},
            {"id": "asset#27", "type": "api"},
            {"id": "asset#7301", "type": "web"},
            {"id": "asset#109", "type": "web"},
        ))
        result = load_asset_inventory(self.path)
        self.assertEqual((result.input_rows, result.unique_assets, result.duplicate_rows), (4, 3, 1))
        self.assertEqual(result.by_type(), {"web": 2, "api": 1, "host": 0, "service": 0, "storage": 0, "other": 0})
        self.assertEqual(
            [item.row() for item in result.assets],
            [("asset#1", "web", "2"), ("asset#2", "api", "1"), ("asset#3", "web", "1")],
        )
        output = json.dumps(result.to_dict()) + result.display_text()
        for discarded in ("asset#7301", "asset#27", "asset#109", self.path.name):
            self.assertNotIn(discarded, output)

    def test_empty_array_is_a_valid_empty_inventory(self):
        self.write(inventory())
        result = load_asset_inventory(self.path).to_dict()
        self.assertEqual(result["input_rows"], 0)
        self.assertEqual(result["assets"], [])

    def test_invalid_items_never_expose_input_values(self):
        valid = {"id": "asset#7301", "type": "web"}
        for bad, reason in (
            ({"id": "inventory.example.invalid", "type": "web"}, "id must be"),
            ({"id": "192.0.2.3", "type": "web"}, "id must be"),
            ({"id": "asset#01", "type": "web"}, "id must be"),
            ({"id": "asset#2", "type": "PRIVATE_TYPE"}, "type must be"),
            ({**valid, "raw-note": "PRIVATE_NOTE"}, "only id and type"),
            ({**valid, "type": "api"}, "conflicting types"),
        ):
            with self.subTest(reason=reason):
                self.write(inventory(valid, bad))
                with self.assertRaisesRegex(AssetInventoryError, f"item 2: .*{reason}") as caught:
                    load_asset_inventory(self.path)
                message = str(caught.exception)
                for discarded in ("example.invalid", "192.0.2.3", "PRIVATE_", "raw-note", "asset#7301", self.path.name):
                    self.assertNotIn(discarded, message)

    def test_malformed_json_and_duplicate_fields_are_errors(self):
        cases = (
            ('{"schema_version":1, "assets": [{"id":"asset#1","id":"asset#2","type":"web"}]}',
             "item 1: duplicate JSON field names"),
            ('{"schema_version": true, "assets":[]}', "schema_version must be the integer 1"),
            ('{"schema_version":1, "assets":[], "source":"private"}', "only schema_version and assets"),
            ('{"schema_version":1, "assets": {}}', "assets must be an array"),
            ('{"schema_version":1,\n  "assets": [}', "Invalid inventory JSON at line 2, column"),
        )
        for body, reason in cases:
            with self.subTest(reason=reason):
                self.path.write_text(body, encoding="utf-8")
                with self.assertRaisesRegex(AssetInventoryError, reason):
                    load_asset_inventory(self.path)

    def test_bounds_are_enforced(self):
        self.path.write_bytes(b" " * (MAX_INVENTORY_BYTES + 1))
        with self.assertRaisesRegex(AssetInventoryError, "byte limit"):
            load_asset_inventory(self.path)
        row = {"id": "asset#1", "type": "web"}
        self.write(inventory(*([row] * (MAX_INVENTORY_ROWS + 1))))
        with self.assertRaisesRegex(AssetInventoryError, "row limit"):
            load_asset_inventory(self.path)

    def test_cli_json_and_text_do_not_export_original_labels(self):
        row = {"id": "asset#987654", "type": "storage"}
        self.write(inventory(row, row))
        for flags in ([], ["--json"]):
            with self.subTest(flags=flags):
                out = io.StringIO()
                with redirect_stdout(out):
                    self.assertEqual(main(["web", "asset-inventory", str(self.path), *flags]), 0)
                rendered = out.getvalue()
                self.assertNotIn("asset#987654", rendered)
                self.assertNotIn(self.path.name, rendered)
                if flags:
                    report = json.loads(rendered)
                    self.assertEqual(report["duplicate_rows"], 1)
                    self.assertEqual(report["assets"], [{"label": "asset#1", "type": "storage", "occurrences": 2}])
                else:
                    self.assertIn("1 duplicate rows", rendered)
                    self.assertIn("asset#1\tstorage\t2", rendered)

    def test_cli_invalid_input_has_no_partial_report(self):
        self.write(inventory({"id": "https://inventory.example.invalid", "type": "api"}))
        out, error = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(error):
            self.assertEqual(main(["web", "asset-inventory", str(self.path), "--json"]), 2)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("item 1: id must be", error.getvalue())
        self.assertNotIn("example.invalid", error.getvalue())
        self.assertNotIn(self.path.name, error.getvalue())
