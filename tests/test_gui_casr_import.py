import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtWidgets import QApplication
    from twilight.gui.casr_report_page import CasrReportPage
except ImportError:
    QApplication = None


@unittest.skipIf(QApplication is None, "PySide6 is not installed")
class CasrReportGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_existing_file_is_previewed_and_error_replaces_old_content(self):
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "existing.casrep"
            sample.write_text(json.dumps({
                "ExecutablePath": "/unavailable/demo", "Stacktrace": ["#0 sample frame"],
            }), encoding="utf-8")
            page = CasrReportPage()
            self.addCleanup(page.close)
            with patch("twilight.gui.casr_report_page.QFileDialog.getOpenFileName", return_value=(str(sample), "")):
                page.choose_button.click()
                self.assertIn("#0 sample frame", page.preview.toPlainText())
                sample.write_text("ordinary text", encoding="utf-8")
                page.choose_button.click()
                self.assertIn("리포트를 읽지 못했습니다", page.preview.toPlainText())
                self.assertNotIn("#0 sample frame", page.preview.toPlainText())
