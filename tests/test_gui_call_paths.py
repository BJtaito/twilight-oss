import os
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication, QWidget
    from twilight.gui.window import TwilightMainWindow
    from twilight.reverse_graph import build_call_graph
    from twilight.reverse_workspace import build_reverse_workspace
    from twilight.ctf_workspace import CtfNavigationIndex
except ImportError:
    QApplication = None


def primary():
    return {
        "disassembly": {"entry_point": 0x1000, "instructions": [
            {"address": address, "size": 1, "bytes_hex": "90",
             "mnemonic": "call" if target else "ret", "operands": "",
             "flow": "call" if target else "return", "target_address": target}
            for address, target in ((0x1000, 0x2000), (0x2000, 0x3000), (0x3000, None))
        ]},
        "control_flow": {"function_candidates": [
            {"address": address, "end": address + 0x10, "name": f"f_{address:x}"}
            for address in (0x1000, 0x2000, 0x3000)
        ]},
        "cross_references": {"records": [
            {"source": 0x1000, "target": 0x2000, "kind": "function"},
            {"source": 0x2000, "target": 0x3000, "kind": "function"},
        ]},
    }


@unittest.skipIf(QApplication is None, "PySide6 GUI runtime is not installed")
class GuiCallPathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.window = TwilightMainWindow()
        self.addCleanup(self.window.close)
        workspace = build_reverse_workspace(primary())
        self.window._reverse_workspace = workspace
        self.window._reverse_functions = {f.address: f for f in workspace.functions}
        self.window._ctf_navigation = CtfNavigationIndex(workspace.functions)
        self.window._call_graph = build_call_graph(workspace)
        self.window._populate_call_graph_rows(self.window._reverse_functions[0x1000])

    def test_button_populates_path_and_callsite_navigation(self):
        self.window.ctf_call_path_target.setText("0x3000")
        self.window.ctf_call_path_button.click()
        self.assertEqual(self.window.ctf_call_path_table.rowCount(), 2)
        self.assertIn("2단계", self.window.ctf_call_path_summary.text())
        self.assertEqual(self.window.ctf_call_path_table.item(1, 2).text(), "0x2000")
        with patch.object(self.window, "_open_ctf_location") as navigate:
            self.window._jump_from_call_path(0, 3)
            navigate.assert_called_once_with(0x2000, origin="Call Path")

    def test_direct_call_table_opens_the_selected_call_site(self):
        with patch.object(self.window, "_open_ctf_location") as navigate:
            self.window._jump_from_call_graph(0, 3)
            navigate.assert_called_once_with(0x1000, origin="Call Graph")

    def test_call_path_controls_fit_an_ordinary_desktop(self):
        self.window.resize(1366, 768)
        self.window.show()
        self.app.processEvents()
        sizes = {
            name: (widget.minimumSizeHint().width(), widget.minimumSizeHint().height())
            for name, widget in (
                ("main", self.window), ("tabs", self.window.tabs),
                ("reverse", self.window.reverse_panel), ("details", self.window.reverse_details),
                ("lower", self.window.ctf_lower_tabs),
                ("call", self.window.ctf_lower_tabs.widget(self.window.ctf_call_graph_tab_index)),
                ("summary", self.window.ctf_call_graph_summary),
            )
        }
        self.assertLessEqual(self.window.minimumSizeHint().width(), 1366, sizes)
        self.assertLessEqual(self.window.minimumSizeHint().height(), 768, sizes)
        self.assertLessEqual(self.window.width(), 1366, sizes)
        self.assertIs(self.window.result_scroll.widget(), self.window.tabs)
        self.assertTrue(self.window.result_scroll.widgetResizable())
        self.window._select_result_page(self.window.reverse_panel)
        self.window.ctf_lower_tabs.setCurrentIndex(self.window.ctf_call_graph_tab_index)
        self.app.processEvents()
        self.assertLessEqual(self.window.minimumSizeHint().width(), 1366, sizes)
        self.assertLessEqual(self.window.minimumSizeHint().height(), 768, sizes)

    def test_wide_tool_page_scrolls_without_forcing_other_pages_wide(self):
        page = QWidget()
        page.setMinimumWidth(2000)
        self.window.tabs.addTab(page, "wide fixture")
        self.window.resize(1366, 768)
        self.window.show()
        self.window._select_result_page(page)
        self.app.processEvents()
        self.assertLessEqual(self.window.width(), 1366)
        self.assertGreater(self.window.result_scroll.horizontalScrollBar().maximum(), 0)
        self.window._select_result_page(self.window.reverse_panel)
        self.app.processEvents()
        self.assertLessEqual(self.window.width(), 1366)
        self.assertEqual(self.window.result_scroll.horizontalScrollBar().maximum(), 0)

    def test_depth_and_bad_input_do_not_leave_a_stale_path(self):
        self.window.ctf_call_path_target.setText("0x3000")
        self.window._trace_ctf_call_path()
        self.window.ctf_call_path_depth.setValue(1)
        self.window._trace_ctf_call_path()
        self.assertEqual(self.window.ctf_call_path_table.rowCount(), 0)
        self.assertIn("불완전", self.window.ctf_call_path_summary.text())
        self.window.ctf_call_path_target.setText("0xgarbage")
        self.window._trace_ctf_call_path()
        self.assertEqual(self.window.ctf_call_path_table.rowCount(), 0)

    def test_changing_source_clears_previous_path(self):
        self.window.ctf_call_path_target.setText("0x3000")
        self.window._trace_ctf_call_path()
        self.window._populate_call_graph_rows(self.window._reverse_functions[0x2000])
        self.assertEqual(self.window.ctf_call_path_table.rowCount(), 0)
        self.assertEqual(self.window._ctf_call_path_source, 0x2000)


if __name__ == "__main__":
    unittest.main()
