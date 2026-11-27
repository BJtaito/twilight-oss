import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication
    from twilight.gui.fuzz_authoring_page import FuzzAuthoringPage
except ImportError:
    QApplication = None


@unittest.skipIf(QApplication is None, "PySide6 is not installed")
class FuzzAuthoringGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.page = FuzzAuthoringPage()
        self.addCleanup(self.page.close)

    def test_harness_is_previewed_and_saved_to_a_folder(self):
        page = self.page
        page.target_input.setText("parse_header")
        page.headers_input.setText("parser.h")
        page.adapter_input.setCurrentIndex(page.adapter_input.findData("file"))
        page.generate_button.click()
        self.assertIn("parse_header(path);", page.harness_preview.toPlainText())
        self.assertTrue(page.save_harness_button.isEnabled())
        with tempfile.TemporaryDirectory() as directory, patch(
            "twilight.gui.fuzz_authoring_page.QFileDialog.getExistingDirectory", return_value=directory,
        ):
            page.save_harness_button.click()
            self.assertTrue((Path(directory) / "harness.c").is_file())
            self.assertTrue((Path(directory) / "BUILD.txt").is_file())

    def test_fdp_forces_cpp_and_invalid_target_disables_saving(self):
        page = self.page
        page.adapter_input.setCurrentIndex(page.adapter_input.findData("fdp"))
        self.assertEqual(page.language_input.currentData(), "cpp")
        self.assertFalse(page.language_input.isEnabled())
        page.target_input.setText("not valid")
        page.generate_button.click()
        self.assertIn("하네스를 만들 수 없습니다", page.harness_status.text())
        self.assertFalse(page.save_harness_button.isEnabled())

    def test_dictionary_combines_a_preset_file_tokens_and_literals(self):
        page = self.page
        for index in range(page.preset_list.count()):
            if page.preset_list.item(index).text() == "png":
                page.preset_list.item(index).setCheckState(Qt.CheckState.Checked)
        with tempfile.TemporaryDirectory() as directory:
            sample = Path(directory) / "sample.bin"
            sample.write_bytes(b"\x00FILE_TOKEN\x00")
            page.set_token_files([sample])
            page.token_input.setPlainText("LITERAL\n")
            page.dictionary_button.click()
            text = page.dictionary_preview.toPlainText()
            self.assertIn("png.dict", text)
            self.assertIn('"FILE_TOKEN"', text)
            self.assertIn('"LITERAL"', text)
            target = Path(directory) / "out.dict"
            with patch(
                "twilight.gui.fuzz_authoring_page.QFileDialog.getSaveFileName", return_value=(str(target), ""),
            ):
                page.save_dictionary_button.click()
            self.assertEqual(target.read_text(encoding="utf-8"), page._dictionary)
