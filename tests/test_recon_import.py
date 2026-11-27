from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

from twilight.cli import main
from twilight.web.asset_inventory import load_asset_inventory
from twilight.web.recon_import import (
    MAX_RECON_FILES,
    MAX_RECON_LINE_CHARS,
    MAX_RECON_LINES,
    ReconImportError,
    convert_recon_files,
    write_recon_inventory,
)
from twilight.web.scope import BountyScope

SECRET_WORDS = ("private", "example", "1.2.3.4", "5432", "token", "crtsh", "secret")

LINES = [
    '{"host":"a.private.example","source":"crtsh"}',
    '{"host":"A.PRIVATE.EXAMPLE.","source":"other"}',
    '{"url":"https://api.private.example:443/x?token=secret","status_code":200,"host":"1.2.3.4"}',
    '{"host":"db.private.example","ip":"1.2.3.4","port":5432}',
    "https://shop.private.example/a",
    "http://shop.private.example:80/b",
    "https://shop.private.example/v2/users",
    "bucket.s3.amazonaws.com",
    "# comment",
    "",
    "other.private.test:8443",
    "[2001:db8::1]:22",
    "2001:db8::2",
]


class ReconImportTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def write(self, name, lines, encoding="utf-8"):
        path = self.root / name
        path.write_text("\n".join(lines) + "\n", encoding=encoding)
        return path

    def assert_clean(self, text):
        for word in SECRET_WORDS:
            self.assertNotIn(word, text)

    def test_converts_mixed_output_and_keeps_no_original_values(self):
        result = convert_recon_files([self.write("private-recon.txt", LINES, "utf-8-sig")])
        self.assertEqual((result.lines_read, result.blank_lines, result.out_of_scope), (13, 2, 0))
        self.assertEqual(
            [asset.row() for asset in result.inventory.assets],
            [
                ("asset#1", "host", "2"),
                ("asset#2", "api", "1"),
                ("asset#3", "service", "1"),
                ("asset#4", "web", "1"),
                ("asset#5", "web", "1"),
                ("asset#6", "api", "1"),
                ("asset#7", "storage", "1"),
                ("asset#8", "service", "1"),
                ("asset#9", "service", "1"),
                ("asset#10", "host", "1"),
            ],
        )
        # https on 443 and http on 80 are different origins (P4).
        self.assertEqual(result.inventory.by_type()["web"], 2)
        self.assert_clean(result.display_text())
        self.assert_clean(json.dumps(result.to_dict()))
        self.assert_clean(json.dumps(result.inventory_document()))

    def test_same_asset_across_files_is_one_label(self):
        first = self.write("one.txt", ["https://shop.private.example/a"])
        second = self.write("two.jsonl", ['{"url":"https://SHOP.private.example:443/other"}'])
        result = convert_recon_files([first, second])
        self.assertEqual([asset.row() for asset in result.inventory.assets], [("asset#1", "web", "2")])
        self.assertEqual(result.files, 2)

    def test_scope_drops_out_of_scope_rows_and_counts_them(self):
        scope = BountyScope.from_text("private.example\n*.private.example\n!db.private.example\n")
        result = convert_recon_files([self.write("r.txt", LINES)], scope=scope)
        self.assertTrue(result.scope_enforced)
        # db (excluded), bucket, other.private.test and both IPv6 rows are dropped.
        self.assertEqual(result.out_of_scope, 5)
        self.assertEqual(len(result.labels), 6)
        self.assertNotIn("storage", {asset.kind for asset in result.inventory.assets})

    def test_written_inventory_round_trips_through_b51_and_never_overwrites(self):
        result = convert_recon_files([self.write("r.txt", LINES)])
        output = self.root / "inventory.json"
        write_recon_inventory(result, output)
        self.assert_clean(output.read_text(encoding="utf-8"))
        loaded = load_asset_inventory(output)
        self.assertEqual(loaded.assets, result.inventory.assets)
        self.assertEqual(loaded.input_rows, len(result.labels))
        before = output.read_bytes()
        with self.assertRaisesRegex(ReconImportError, "already exists"):
            write_recon_inventory(result, output)
        self.assertEqual(output.read_bytes(), before)

    def test_bad_lines_stop_with_file_and_line_numbers_only(self):
        cases = [
            ["ok.private.example", "not a private host"],
            ["ok.private.example", "ftp://private.example/"],
            ["ok.private.example", '{"url": 5}'],
            ["ok.private.example", '{"host":"private.example","port":99999}'],
            ["ok.private.example", '{"source":"private"}'],
            ["ok.private.example", '{"host": "private.example"'],
            ["ok.private.example", "https://private.example:99999/"],
            ["ok.private.example", "*.private.example"],
        ]
        for lines in cases:
            with self.subTest(lines=lines[1]):
                path = self.write("private-name.txt", lines)
                with self.assertRaises(ReconImportError) as caught:
                    convert_recon_files([path])
                message = str(caught.exception)
                self.assertTrue(message.startswith("file 1, line 2:"), message)
                self.assert_clean(message)

    def test_limits(self):
        with self.assertRaisesRegex(ReconImportError, "at least one"):
            convert_recon_files([])
        path = self.write("r.txt", ["a.test"])
        with self.assertRaisesRegex(ReconImportError, "At most"):
            convert_recon_files([path] * (MAX_RECON_FILES + 1))
        with self.assertRaisesRegex(ReconImportError, "line limit"):
            convert_recon_files([self.write("many.txt", ["a.test"] * (MAX_RECON_LINES + 1))])
        with self.assertRaisesRegex(ReconImportError, "file 1, line 1: the line is longer"):
            convert_recon_files([self.write("long.txt", ["a" * (MAX_RECON_LINE_CHARS + 1)])])
        binary = self.root / "binary.txt"
        binary.write_bytes(b"\xff\xfe\x00private")
        with self.assertRaisesRegex(ReconImportError, "UTF-8"):
            convert_recon_files([binary])
        with self.assertRaises(ReconImportError) as caught:
            convert_recon_files([self.root / "private-missing.txt"])
        self.assert_clean(str(caught.exception))

    def test_cli_writes_inventory_and_reports_counts(self):
        source = self.write("r.txt", LINES)
        scope = self.root / "scope.txt"
        scope.write_text("*.private.example\n", encoding="utf-8")
        output = self.root / "out.json"
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["web", "recon-import", str(source), "--scope", str(scope), "--output", str(output), "--json"])
        self.assertEqual(code, 0)
        document = json.loads(stdout.getvalue())
        self.assertEqual(document["converted_rows"], 7)
        self.assertEqual(document["out_of_scope"], 4)
        self.assertTrue(output.exists())
        self.assert_clean(stdout.getvalue())

        stderr = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            code = main(["web", "recon-import", str(source), "--output", str(output)])
        self.assertEqual(code, 2)
        self.assertIn("already exists", stderr.getvalue())

        stdout = io.StringIO()
        with redirect_stdout(stdout):
            self.assertEqual(main(["web", "recon-import", str(source)]), 0)
        self.assertIn("scope not enforced", stdout.getvalue())
        self.assert_clean(stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
