import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch


os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtWidgets import QApplication
    from twilight.gui.window import TwilightMainWindow
except ImportError:
    QApplication = None


@unittest.skipIf(QApplication is None, "PySide6 GUI runtime is not installed")
class GuiDataFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_direction_selector_recomputes_the_selected_instruction_slice(self):
        window = TwilightMainWindow()
        self.addCleanup(window.close)
        value = {"id": "ssa:1", "size": 4, "defining_op": "copy"}
        condition = {"id": "ssa:2", "size": 1, "defining_op": "compare"}
        function = SimpleNamespace(
            address=0x1000, end=0x1020, instructions=(), rich_truncated=False,
            pcode=(
                {"id": "copy", "address": 0x1000, "mnemonic": "COPY", "output": value,
                 "inputs": [{"id": "input", "name": "input", "size": 4}]},
                {"id": "compare", "address": 0x1004, "mnemonic": "INT_EQUAL", "output": condition,
                 "inputs": [value, {"id": "constant", "constant": True, "offset": 0x41, "size": 4}]},
                {"id": "branch", "address": 0x1008, "mnemonic": "CBRANCH", "output": None,
                 "inputs": [{"id": "destination", "offset": 0x1010, "size": 8}, condition]},
            ),
        )
        window._reverse_workspace = SimpleNamespace(functions=(function,))
        with patch.object(window, "_selected_ctf_evidence_address", return_value=0x1004):
            window._populate_data_flow_rows(function, 0x1004)
            self.assertEqual(window.ctf_data_flow_table.rowCount(), 3)
            window.ctf_data_flow_direction.setCurrentIndex(1)
            self.app.processEvents()
            self.assertEqual(window.ctf_data_flow_table.rowCount(), 2)
            self.assertEqual(window.ctf_data_flow_table.item(0, 1).text(), "COPY")
            window.ctf_data_flow_direction.setCurrentIndex(2)
            self.app.processEvents()
            self.assertEqual(window.ctf_data_flow_table.rowCount(), 2)
            self.assertEqual(window.ctf_data_flow_table.item(0, 1).text(), "INT_EQUAL")
        self.assertEqual(window.ctf_constraint_table.columnCount(), 6)
        self.assertIn("Condition bits: 8", window.ctf_constraint_table.item(0, 2).toolTip())

    def test_constant_values_and_static_conditions_are_visible(self):
        window = TwilightMainWindow()
        self.addCleanup(window.close)
        value = {"id": "ssa:1", "size": 1, "defining_op": "sum"}
        condition = {"id": "ssa:2", "size": 1, "defining_op": "compare"}
        constant = lambda x: {"id": f"constant:{x}", "constant": True, "offset": x, "size": 1}
        function = SimpleNamespace(instructions=(), rich_truncated=False, pcode=(
            {"id": "sum", "address": 0x1000, "mnemonic": "INT_ADD", "output": value,
             "inputs": [constant(255), constant(1)]},
            {"id": "compare", "address": 0x1004, "mnemonic": "INT_EQUAL", "output": condition,
             "inputs": [value, constant(0)]},
            {"id": "branch", "address": 0x1008, "mnemonic": "CBRANCH", "output": None,
             "inputs": [constant(0x20), condition]},
        ))
        window._populate_data_flow_rows(function, 0x1004)
        self.assertEqual(window.ctf_data_flow_table.columnCount(), 7)
        self.assertEqual(window.ctf_data_flow_table.item(0, 5).text(), "0x00 : 8-bit")
        self.assertEqual(window.ctf_data_flow_table.item(0, 6).text(), "정적 상수")
        self.assertEqual(window.ctf_constraint_table.item(0, 5).text(), "참(상수)")
        self.assertIn("실제 실행", window.ctf_constraint_table.item(0, 5).toolTip())
        self.assertIn("선택 주소 기준", window.ctf_data_flow_summary.text())
        window._populate_data_flow_rows(function, 0x1002)
        self.assertIn("선택 주소의 근거 없음", window.ctf_data_flow_summary.text())
        self.assertIn("함수 분기 1", window.ctf_data_flow_summary.text())


if __name__ == "__main__":
    unittest.main()
