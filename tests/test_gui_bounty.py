import os
from pathlib import Path
import tempfile
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtWidgets import QApplication
    from twilight.gui.bounty_page import BountyPage
    from twilight.web.scope import ScopeError
except ImportError:
    QApplication = None

SCOPE = "example.com\n*.example.com\n!admin.example.com\n"


@unittest.skipIf(QApplication is None, "PySide6 is not installed")
class BountyGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.page = BountyPage()
        self.addCleanup(self.page.close)

    def test_scope_is_written_for_analysis_only_when_enforced_and_valid(self):
        page = self.page
        with tempfile.TemporaryDirectory() as directory:
            self.assertFalse(page.enforce_scope.isChecked())  # ordinary URL analysis is unaffected
            self.assertIsNone(page.scope_file_for_analysis(Path(directory)))
            page.enforce_scope.setChecked(True)
            with self.assertRaisesRegex(ScopeError, "비어 있습니다"):
                page.scope_file_for_analysis(Path(directory))
            page.enforce_scope.setChecked(False)
            page.scope_input.setPlainText(SCOPE)
            self.assertTrue(page.enforce_scope.isChecked())  # writing rules turns enforcement on
            self.assertIn("포함 규칙 2개, 제외 규칙 1개", page.scope_status.text())
            path = page.scope_file_for_analysis(Path(directory))
            self.assertEqual(path.read_text(encoding="utf-8"), SCOPE)
            page.enforce_scope.setChecked(False)
            self.assertIsNone(page.scope_file_for_analysis(Path(directory)))
            page.enforce_scope.setChecked(True)
            page.scope_input.setPlainText("ex*ample.com")
            self.assertIn("범위 규칙 오류", page.scope_status.text())
            with self.assertRaises(ScopeError):
                page.scope_file_for_analysis(Path(directory))

    def test_url_check_and_js_analysis(self):
        page = self.page
        page.scope_input.setPlainText(SCOPE)
        page.url_check_input.setPlainText("https://www.example.com/\nhttps://admin.example.com/\n")
        page.url_check_button.click()
        self.assertIn("IN   https://www.example.com/", page.scope_status.text())
        self.assertIn("OUT  https://admin.example.com/", page.scope_status.text())
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "app.js"
            script.write_text('fetch("https://admin.example.com/api/x");k="AKIAABCDEFGHIJKLMNOP";', encoding="utf-8")
            page.set_files([script])
            page.analyze_button.click()
        self.assertEqual(page.secret_table.rowCount(), 1)
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", page.secret_table.item(0, 1).text())
        self.assertEqual(page.endpoint_table.item(0, 1).text(), "범위 밖")

    def test_account_comparison_fills_the_table(self):
        import json

        page = self.page
        with tempfile.TemporaryDirectory() as directory:
            for account, ident in (("A", "10452"), ("B", "20991")):
                path = Path(directory) / f"{account}.har"
                path.write_text(json.dumps({"log": {"entries": [{
                    "request": {"method": "GET", "url": f"https://app.example.com/api/orders/{ident}"},
                    "response": {"status": 200, "content": {"text": "", "size": 0}},
                }]}}), encoding="utf-8")
                page.set_account_har(account, path)
            page.compare_button.click()
        self.assertEqual(page.access_table.rowCount(), 1)
        self.assertEqual(page.access_table.item(0, 0).text(), "양쪽 기록에 있음 · A·B가 서로 다른 ID 사용")
        self.assertEqual(page.access_table.item(0, 3).text(), "/api/orders/{id}")
        page.access_table.selectRow(0)
        page.copy_rows_button.click()
        copied = QApplication.clipboard().text()
        self.assertIn("/api/orders/{id}", copied)
        self.assertNotIn("10452", copied)

    def test_json_shape_of_the_selected_row(self):
        import json

        page = self.page
        with tempfile.TemporaryDirectory() as directory:
            for account, body in (("A", {"id": 1, "name": "x"}), ("B", {"id": "1", "email": "b@example.com"})):
                path = Path(directory) / f"{account}.har"
                path.write_text(json.dumps({"log": {"entries": [{
                    "request": {"method": "GET", "url": "https://app.example.com/api/me"},
                    "response": {"status": 200, "content": {"text": json.dumps(body), "size": 10}},
                }]}}), encoding="utf-8")
                page.set_account_har(account, path)
            page.compare_button.click()
            page.access_table.selectRow(0)
            page.json_diff_button.click()
        paths = [page.json_table.item(row, 0).text() for row in range(page.json_table.rowCount())]
        self.assertEqual(paths, ["$.email", "$.id", "$.name"])
        self.assertIn("A #1", page.analysis_status.text())
        page.json_table.selectAll()
        page.copy_json_button.click()
        self.assertNotIn("b@example.com", QApplication.clipboard().text())

    def test_leak_report_rows_without_values(self):
        import json

        page = self.page
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            report.write_text(json.dumps([{"RuleID": "github-pat", "File": "poc/req.txt", "StartLine": 4,
                                           "EndLine": 4, "Secret": "FAKE-SECRET-VALUE"}]), encoding="utf-8")
            page.show_leak_report(report)
        self.assertEqual(page.leak_table.rowCount(), 1)
        self.assertEqual(page.leak_table.item(0, 1).text(), "req.txt")
        self.assertIn("누출 의심 1건", page.analysis_status.text())
        self.assertNotIn("FAKE-SECRET-VALUE", page.analysis_status.text())

    def test_api_changes_table(self):
        import json

        page = self.page
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "changes.json"
            path.write_text(json.dumps([{"id": "api-security-removed", "level": 3, "operation": "GET",
                                         "path": "/api/admin", "text": "removed security"}]), encoding="utf-8")
            page.show_api_changes(path)
        self.assertEqual(page.api_changes_table.rowCount(), 1)
        self.assertEqual(page.api_changes_table.item(0, 0).text(), "보안 요구 변경")
        self.assertIn("보안 요구 변경 1건", page.analysis_status.text())

    def test_asset_inventory_import_counts_duplicates_and_clears_rejected_input(self):
        import json
        from unittest.mock import patch

        page = self.page
        page.result_tabs.setCurrentIndex(page.result_tabs.count() - 1)
        self.assertEqual(page.result_tabs.tabText(page.result_tabs.currentIndex()), "자산 목록")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private-filename.json"
            row = {"id": "asset#8051", "type": "web"}
            path.write_text(json.dumps({"schema_version": 1, "assets": [row, row]}), encoding="utf-8")
            with patch("twilight.gui.bounty_page.QFileDialog.getOpenFileName", return_value=(str(path), "")):
                page.asset_inventory_button.click()
                table = page.asset_inventory_table
                self.assertEqual(table.rowCount(), 1)
                self.assertEqual([table.item(0, column).text() for column in range(3)], ["asset#1", "web", "2"])
                self.assertIn("고유 자산 1개 · 중복 1행", page.asset_inventory_status.text())
                self.assertIn("web 1개", page.asset_inventory_status.text())

                bad = {"id": "private.example.invalid", "type": "web"}
                path.write_text(json.dumps({"schema_version": 1, "assets": [row, bad]}), encoding="utf-8")
                page.asset_inventory_button.click()
            self.assertEqual(table.rowCount(), 0)
            self.assertIn("item 2", page.asset_inventory_status.text())
            self.assertNotIn("private", page.asset_inventory_status.text())

    def test_recon_conversion_shows_labels_respects_scope_and_saves_inventory(self):
        from unittest.mock import patch
        from twilight.web.asset_inventory import load_asset_inventory

        page = self.page
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "private-recon.txt"
            source.write_text(
                "a.private.example\nhttps://api.private.example/x?token=secret\nout.private.test\n",
                encoding="utf-8",
            )
            with patch("twilight.gui.bounty_page.QFileDialog.getOpenFileNames", return_value=([str(source)], "")):
                page.recon_import_button.click()
            table = page.asset_inventory_table
            self.assertEqual(table.rowCount(), 3)
            self.assertEqual(table.item(1, 0).text(), "asset#2")
            self.assertEqual(table.item(1, 1).text(), "api")
            self.assertIn("범위 강제 안 함", page.asset_inventory_status.text())
            self.assertTrue(page.recon_save_button.isEnabled())

            page.scope_input.setPlainText("*.private.example\n")
            page.enforce_scope.setChecked(True)
            page.convert_recon([source])
            self.assertEqual(table.rowCount(), 2)
            self.assertIn("범위 밖 1행 제외", page.asset_inventory_status.text())

            output = Path(directory) / "inventory.json"
            with patch("twilight.gui.bounty_page.QFileDialog.getSaveFileName", return_value=(str(output), "")):
                page.recon_save_button.click()
            self.assertEqual(load_asset_inventory(output).unique_assets, 2)
            self.assertNotIn("private", output.read_text(encoding="utf-8"))
            self.assertIn("저장했습니다", page.asset_inventory_status.text())

            source.write_text("a.private.example\nnot a private host\n", encoding="utf-8")
            page.convert_recon([source])
            self.assertEqual(table.rowCount(), 0)
            self.assertFalse(page.recon_save_button.isEnabled())
            self.assertIn("file 1, line 2", page.asset_inventory_status.text())
            for row in range(table.rowCount()):
                for column in range(table.columnCount()):
                    self.assertNotIn("private", table.item(row, column).text())
            self.assertNotIn("private", page.asset_inventory_status.text())
