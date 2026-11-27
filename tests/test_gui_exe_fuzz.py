import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtWidgets import QApplication
    from twilight.gui.exe_fuzz_page import ExeFuzzPage
    from twilight.reverse_workspace import build_reverse_workspace
except ImportError:
    QApplication = None

from test_exe_fuzz import IMAGE_BASE, _primary


@unittest.skipIf(QApplication is None, "PySide6 is not installed")
class ExeFuzzGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_candidate_selection_fills_the_plan_and_saves_it(self):
        functions = build_reverse_workspace(_primary()).functions
        page = ExeFuzzPage(lambda: (functions, IMAGE_BASE, "viewer.exe"))
        self.addCleanup(page.close)
        page.find_button.click()
        self.assertEqual(page.candidate_table.rowCount(), 2)
        self.assertEqual(page.module_input.text(), "viewer.exe")
        page.candidate_table.selectRow(0)
        self.assertEqual(page.offset_input.text(), "0x1000")
        page.generate_button.click()
        self.assertIn("-target_offset 0x1000", page.preview.toPlainText())
        with tempfile.TemporaryDirectory() as directory, patch(
            "twilight.gui.exe_fuzz_page.QFileDialog.getExistingDirectory", return_value=directory,
        ):
            page.save_button.click()
            self.assertTrue((Path(directory) / "FUZZ_PLAN.txt").is_file())

    def test_harness_mode_and_missing_analysis(self):
        page = ExeFuzzPage(lambda: None)
        self.addCleanup(page.close)
        page.find_button.click()
        self.assertIn("먼저", page.candidate_status.text())
        page.mode_input.setCurrentIndex(page.mode_input.findData("dll-harness"))
        self.assertFalse(page.offset_input.isEnabled())
        page.module_input.setText("viewer.exe")
        page.dll_input.setText("imgcodec.dll")
        page.export_input.setText("DecodeImage")
        page.generate_button.click()
        self.assertIn('GetProcAddress(module, "DecodeImage")', page.preview.toPlainText())
        page.export_input.setText("bad name")
        page.generate_button.click()
        self.assertIn("명령을 만들 수 없습니다", page.status.text())
        self.assertFalse(page.save_button.isEnabled())
