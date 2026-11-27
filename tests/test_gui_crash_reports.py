import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from twilight.fuzzing import FuzzingWorkspace


os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication, QTabWidget
    from twilight.gui.window import TwilightMainWindow
except ImportError:
    QApplication = None


@unittest.skipIf(QApplication is None, "PySide6 is not installed")
class GuiCrashReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_loads_groups_and_records_the_report_snapshot_selected_in_the_gui(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inert = root / "notes.txt"
            inert.write_text("ordinary fixture", encoding="utf-8")
            first, second, unknown = (root / name for name in ("one.log", "two.log", "notes.log"))
            body = "ERROR: LeakSanitizer: detected memory leaks\n    #0 0x1234 in allocate_sample /src/sample.c:4\n"
            first.write_bytes(body.encode("utf-8"))
            second.write_bytes(body.replace("0x1234", "0x5678").encode("utf-8"))
            unknown.write_text("unrelated notes", encoding="utf-8")

            window = TwilightMainWindow()
            self.addCleanup(window.close)
            window.resize(1600, 920)
            window.show()
            page = window.crash_report_page
            outer_tabs = next(
                tabs for tabs in window.fuzz_panel.findChildren(QTabWidget) if tabs.indexOf(page) >= 0
            )
            window._select_result_page(window.fuzz_panel)
            outer_tabs.setCurrentWidget(page)
            self.app.processEvents()

            with patch(
                "twilight.gui.crash_report_page.QFileDialog.getOpenFileNames",
                return_value=([str(first), str(second), str(unknown)], ""),
            ):
                QTest.mouseClick(page.choose_button, Qt.MouseButton.LeftButton)
            for _ in range(120):
                if not page.is_busy():
                    break
                QTest.qWait(50)
            self.assertFalse(page.is_busy(), page.summary.text())
            self.assertEqual(page.group_table.rowCount(), 1)
            self.assertEqual(page.group_table.item(0, 2).text(), "2")
            self.assertEqual(page.group_table.item(0, 3).text(), "one.log")
            self.assertEqual(page.group_table.item(0, 4).text(), "allocate_sample (sample.c:4)")
            self.assertEqual(page.report_table.rowCount(), 3)
            self.assertEqual(page.report_table.item(2, 1).text(), "미인식")
            self.assertIs(page.views.currentWidget(), page.report_table)
            page.report_table.setCurrentCell(2, 0)
            self.assertFalse(page.record_button.isEnabled())

            workspace = FuzzingWorkspace(root / "workspace")
            job = workspace.create_job(inert, engine="report-reader", harness_profile="fixture")
            window.workspace_input.setText(str(workspace.workspace))
            window._refresh_fuzzing_view()
            page.report_table.setCurrentCell(0, 0)
            self.assertTrue(page.record_button.isEnabled())
            first.write_text("File changed after it was classified.", encoding="utf-8")
            with patch(
                "twilight.gui.window.QFileDialog.getOpenFileName",
                return_value=(str(inert), ""),
            ):
                QTest.mouseClick(page.record_button, Qt.MouseButton.LeftButton)
            records = workspace.list_crashes(job["job_id"])
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["reported_facts"]["crash_type"], "memory-leak")
            self.assertEqual(
                (workspace.workspace / records[0]["engine_report"]["relative_path"]).read_bytes(),
                body.encode("utf-8"),
            )
