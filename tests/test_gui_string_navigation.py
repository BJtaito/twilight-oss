import os
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from twilight.pe_symbols import extract_pe_strings


os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtCore import QItemSelectionModel, Qt
    from PySide6.QtGui import QTextCursor
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication
    from twilight.gui.window import TwilightMainWindow
except ImportError:
    QApplication = None


IMAGE_BASE = 0x140000000
CALLER = IMAGE_BASE + 0x1000
CALL_SITE = CALLER + 4
CALLEE = IMAGE_BASE + 0x1050
SECOND_READER = IMAGE_BASE + 0x10A0
SECOND_CALL = SECOND_READER + 4
DATA_OFFSET = 0x1010
DATA_VA = IMAGE_BASE + 0x3010


@unittest.skipIf(QApplication is None, "PySide6 is not installed")
class GuiStringNavigationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.target = Path(self.directory.name) / "sample.exe"
        self.target.write_bytes(_pe_fixture())
        self.window = TwilightMainWindow()
        self.addCleanup(self.window.close)

    def _show_result(
        self, *, rich=False, string_line_mapped=True, multiple_xrefs=False,
        ghidra_callee="helper", recommended_callee=None,
    ):
        # ghidra_callee: the callee's name in Ghidra's C. recommended_callee: a
        # TWILIGHT role-based name, shown instead of a generated Ghidra name.
        calls = [
            {
                "address": CALL_SITE, "size": 5, "mnemonic": "call",
                "operands": f"0x{CALLEE:x}", "flow": "call",
                "target_address": CALLEE, "target_kind": "direct",
            },
            {
                "address": CALL_SITE + 5, "size": 6, "mnemonic": "call",
                "operands": "qword ptr [rip]", "flow": "call",
                "target_address": CALLEE, "target_kind": "rip-indirect-slot",
            },
        ]
        rich_decompilation = {"functions": [{
            "address": CALLER, "end": CALLER + 0x20, "name": "caller",
            "status": "success",
            "code": f'\nvoid caller(void) {{\n\n    puts("TEXT-WITH-XREF");\n    {ghidra_callee}();\n}}',
            "decompiler_lines": [
                {
                    "text": "void caller(void) {",
                    "min_address": CALLER if string_line_mapped else CALLER + 1,
                    "max_address": CALL_SITE,
                },
                {"text": '    puts("TEXT-WITH-XREF");', "tokens": [
                    {"pcode": "COPY", "text": '"TEXT-WITH-XREF"',
                     "min_address": CALLER if string_line_mapped else CALLER + 2},
                ]},
                {"text": f"    {ghidra_callee}();", "tokens": [
                    {"pcode": "CALL", "text": ghidra_callee, "min_address": CALL_SITE},
                ]},
            ],
        }]} if rich or multiple_xrefs else {}
        if rich and ghidra_callee != "helper":
            rich_decompilation["functions"].append({
                "address": CALLEE, "end": CALLEE + 0x10, "name": ghidra_callee,
                "status": "success", "code": f"void {ghidra_callee}(void) {{\n    return;\n}}",
            })
        callee = {"address": CALLEE, "end": CALLEE + 0x10, "name": "helper"}
        if recommended_callee:
            callee["recommended_name"] = recommended_callee
        primary = SimpleNamespace(
            target_path=str(self.target),
            disassembly={"entry_point": CALLER, "instructions": [
                {"address": CALLER, "size": 4, "mnemonic": "lea", "operands": "rcx, [rip]"},
                *calls,
                {"address": CALLEE, "size": 1, "mnemonic": "ret", "flow": "return"},
            ]},
            control_flow={"function_candidates": [
                {"address": CALLER, "end": CALLER + 0x20, "name": "caller"},
                callee,
            ]},
            cross_references={"records": [{
                "source": CALLER, "target": IMAGE_BASE + 0x3034, "kind": "string",
                "symbol": "TEXT-WITH-XREF", "symbol_address": IMAGE_BASE + 0x3030,
                "symbol_offset": 4, "encoding": "ascii", "resolved": True,
            }]},
            strings=[row.to_dict() for row in extract_pe_strings(self.target)],
            review_queue={"items": []}, decompilation=rich_decompilation, evidence=[],
        )
        if multiple_xrefs:
            string_literal = '    puts("TEXT-WITH-XREF");'
            primary.control_flow["function_candidates"].append({
                "address": SECOND_READER, "end": SECOND_READER + 0x20, "name": "reader",
            })
            primary.disassembly["instructions"].extend((
                {"address": SECOND_READER, "size": 4, "mnemonic": "lea", "operands": "rcx, [rip]"},
                {**calls[0], "address": SECOND_CALL},
            ))
            primary.cross_references["records"].append({
                **primary.cross_references["records"][0],
                "source": SECOND_READER, "target": IMAGE_BASE + 0x3030, "symbol_offset": 0,
            })
            rich_decompilation["functions"].extend((
                {"address": CALLEE, "end": CALLEE + 0x10, "name": "helper", "status": "success",
                 "code": "void helper(void) {\n    return;\n}"},
                {"address": SECOND_READER, "end": SECOND_READER + 0x20,
                 "name": "reader", "status": "success",
                 "code": f"void reader(void) {{\n{string_literal}\n    helper();\n}}",
                 "decompiler_lines": [
                     {"text": "void reader(void) {"},
                     {"text": string_literal, "min_address": SECOND_READER},
                     {"text": "    helper();", "tokens": [
                         {"pcode": "CALL", "text": "helper", "min_address": SECOND_CALL},
                     ]},
                 ]},
            ))
        self.window._populate_control_flow(primary)
        self.window._populate_reverse_workspace(primary)
        self.window._select_result_page(self.window.reverse_panel)
        self.window.resize(1320, 800)
        self.window.show()
        self.app.processEvents()

    @staticmethod
    def _value_row(table, text):
        return next(row for row in range(table.rowCount()) if table.item(row, 2).text() == text)

    def test_ctrl_c_copies_multiple_selected_values_from_either_table(self):
        self._show_result()
        window = self.window
        for table in (window.ctf_symbol_table, window.symbol_table):
            with self.subTest(columns=table.columnCount()):
                if table is window.ctf_symbol_table:
                    window.ctf_explorer_tabs.setCurrentWidget(table)
                else:
                    window._select_result_page(table.parentWidget())
                table.setFocus()
                self.app.processEvents()
                table.clearSelection()
                for value in ("TEXT-THIRD", "DATA-ONLY", "TEXT-WITH-XREF"):
                    row = self._value_row(table, value)
                    table.selectionModel().select(
                        table.model().index(row, 2),
                        QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows,
                    )
                table.setRowHidden(self._value_row(table, "TEXT-WITH-XREF"), True)
                QTest.keyClick(table, Qt.Key.Key_C, Qt.KeyboardModifier.ControlModifier)
                self.assertEqual(self.app.clipboard().text(), "DATA-ONLY\nTEXT-THIRD")

    def test_double_click_opens_real_file_offset_when_no_function_references_data(self):
        self._show_result(rich=True)
        window = self.window
        window._open_ctf_location(CALLER)
        table = window.ctf_symbol_table
        window.ctf_explorer_tabs.setCurrentWidget(table)
        row = self._value_row(table, "DATA-ONLY")
        self.app.processEvents()
        point = table.visualItemRect(table.item(row, 0)).center()
        QTest.mouseClick(table.viewport(), Qt.MouseButton.LeftButton, pos=point)
        QTest.mouseDClick(table.viewport(), Qt.MouseButton.LeftButton, pos=point)
        self.app.processEvents()

        self.assertEqual(window.ctf_context_tabs.currentIndex(), window.ctf_hex_tab_index)
        self.assertEqual(window.ctf_hex_address.text(), f"file:0x{DATA_OFFSET:x}")
        self.assertIn("연결할 함수 XREF 없음", window.ctf_location_label.text())
        current_row = window.ctf_hex_table.currentRow()
        self.assertEqual(window.ctf_hex_table.item(current_row, 2).text(), f"0x{DATA_VA:x}")
        self.assertEqual(window.ctf_hex_table.item(current_row, 3).text(), ".rdata")
        self.assertIn("DATA-ONLY", window.ctf_hex_table.item(current_row, 5).text())

        QTest.keyClick(window.ctf_hex_table, Qt.Key.Key_F5)
        self.assertFalse(window.reverse_pseudocode.isVisible())
        QTest.keyClick(window.ctf_hex_table, Qt.Key.Key_Left, Qt.KeyboardModifier.AltModifier)
        self.assertEqual(window.ctf_code_view.currentData(), "pseudocode")
        self.assertTrue(window.ctf_code_view.isEnabled())
        self.assertTrue(window.reverse_pseudocode.isVisible())
        self.assertIn("Ghidra C", window.reverse_pseudocode_source.text())
        self.assertEqual(window._ctf_current_function_address, CALLER)

    def test_symbols_with_an_interior_xref_jump_to_the_referencing_instruction(self):
        self._show_result(rich=True)
        window = self.window
        window._set_ctf_code_view("tools")
        window.reverse_search.setText("TEXT-WITH")
        row = self._value_row(window.symbol_table, "TEXT-WITH-XREF")
        window.symbol_table.cellDoubleClicked.emit(row, 2)
        self.app.processEvents()
        self.assertEqual(window._ctf_current_function_address, CALLER)
        self.assertEqual(window._ctf_jump_address, CALLER)
        self.assertIn("XREF 1", window.reverse_reference_label.text())
        self.assertEqual(window.ctf_code_view.currentData(), "pseudocode")
        self.assertIs(window.ctf_explorer_tabs.currentWidget(), window.ctf_symbol_table)
        self.assertEqual(window.reverse_search.text(), "TEXT-WITH")
        self.assertFalse(window.reverse_pseudocode.isHidden())
        self.assertTrue(window.ctf_context_tabs.isHidden())
        self.assertIn("Ghidra C", window.reverse_pseudocode_source.text())
        self.assertIn("TEXT-WITH-XREF", window.ctf_string_context_label.text())
        self.assertEqual(window.reverse_pseudocode.textCursor().block().text().strip(),
                         'puts("TEXT-WITH-XREF");')
        highlighted = window.reverse_pseudocode.extraSelections()[-1]
        self.assertEqual(highlighted.cursor.block().text().strip(), 'puts("TEXT-WITH-XREF");')
        self.assertEqual(highlighted.format.background().color().name(), "#fb923c")

        window.ctf_string_xref_button.click()
        self.assertEqual(window.ctf_code_view.currentData(), "split")
        self.assertEqual(window.ctf_context_tabs.currentIndex(), window.ctf_xref_tab_index)
        self.assertTrue(window.reverse_pseudocode.isVisible())
        self.assertTrue(window.ctf_context_tabs.isVisible())
        window.ctf_string_bytes_button.click()
        self.assertEqual(window.ctf_context_tabs.currentIndex(), window.ctf_hex_tab_index)
        self.assertEqual(window.ctf_hex_address.text(), "file:0x1030")
        window.ctf_hex_table.setFocus()
        QTest.keyClick(window.ctf_hex_table, Qt.Key.Key_F5)
        self.assertEqual(window.ctf_code_view.currentData(), "pseudocode")
        self.assertTrue(window.reverse_pseudocode.hasFocus())

    def test_unmapped_reference_opens_code_without_highlighting_an_unrelated_c_line(self):
        self._show_result(rich=True, string_line_mapped=False)
        window = self.window
        row = self._value_row(window.symbol_table, "TEXT-WITH-XREF")
        window.symbol_table.cellDoubleClicked.emit(row, 2)

        self.assertEqual(window.ctf_code_view.currentData(), "pseudocode")
        self.assertIn("대응하는 의사코드 줄 없음", window.ctf_string_context_label.text())
        self.assertEqual(window.reverse_pseudocode.extraSelections(), [])

    def test_alternate_string_reference_survives_following_a_call_and_going_back(self):
        self._show_result(multiple_xrefs=True)
        window = self.window
        strings = window.ctf_symbol_table
        window.ctf_explorer_tabs.setCurrentWidget(strings)
        window.reverse_search.setText("TEXT-WITH")
        row = self._value_row(strings, "TEXT-WITH-XREF")
        strings.cellDoubleClicked.emit(row, 2)
        self.assertEqual(window._ctf_jump_address, CALLER)
        self.assertEqual(window.ctf_string_xref_button.text(), "XREF 2")

        window.ctf_string_xref_button.click()
        refs = window.reverse_reference_table
        self.assertEqual(refs.rowCount(), 2)
        self.assertEqual(refs.item(1, 1).text(), "reader")
        refs.cellDoubleClicked.emit(1, 1)
        self.assertEqual(window._ctf_current_function_address, SECOND_READER)
        self.assertEqual(window._ctf_jump_address, SECOND_READER)
        self.assertEqual(refs.currentRow(), 1)
        self.assertEqual(window.reverse_pseudocode.textCursor().block().text().strip(),
                         'puts("TEXT-WITH-XREF");')
        self.assertIs(window.ctf_explorer_tabs.currentWidget(), strings)

        editor = window.reverse_pseudocode
        QTest.keyClick(editor, Qt.Key.Key_F5)
        self._click_pseudocode("helper")
        self.assertEqual(window._ctf_current_function_address, CALLEE)
        self.assertIn("Ghidra C", window.reverse_pseudocode_source.text())
        self.assertEqual(self._pseudocode_link_at("return;"), "")
        self.assertEqual(editor.textCursor().position(), 0)
        self.assertEqual(window.reverse_search.text(), "TEXT-WITH")
        window.reverse_search.setText("TEXT-THIRD")

        editor.setFocus()
        QTest.keyClick(editor, Qt.Key.Key_Escape)
        self.assertEqual(window._ctf_jump_address, SECOND_CALL)
        self.assertEqual(editor.textCursor().block().text().strip(), "helper();")
        self.assertEqual(self._pseudocode_link_at('puts("TEXT-WITH-XREF");'), "")
        self.assertEqual(self._pseudocode_link_at("helper"),
                         f"twilight://call/0x{SECOND_CALL:x}/0x{CALLEE:x}")
        self.assertIn("TEXT-WITH-XREF", window.ctf_string_context_label.text())
        self.assertEqual(window.reverse_search.text(), "TEXT-WITH")
        self.assertEqual(strings.currentRow(), row)
        self.assertEqual(refs.currentRow(), 1)

        QTest.keyClick(editor, Qt.Key.Key_Left, Qt.KeyboardModifier.AltModifier)
        self.assertEqual(window._ctf_jump_address, SECOND_READER)
        QTest.keyClick(editor, Qt.Key.Key_Left, Qt.KeyboardModifier.AltModifier)
        self.assertEqual(window._ctf_jump_address, CALLER)
        QTest.keyClick(editor, Qt.Key.Key_Right, Qt.KeyboardModifier.AltModifier)
        self.assertEqual(window._ctf_jump_address, SECOND_READER)

    def test_clicking_static_pseudocode_call_navigates_and_returns_to_call_site(self):
        self._show_result()
        window = self.window
        window._open_ctf_location(CALLER)
        self.assertEqual(window._ctf_pseudocode_links, {(CALL_SITE, CALLEE)})
        self._click_pseudocode(f"sub_{CALLEE:x}()")
        self.assertEqual(window._ctf_current_function_address, CALLEE)
        window.ctf_back_button.click()
        self.assertEqual(window._ctf_current_function_address, CALLER)
        self.assertEqual(window._ctf_jump_address, CALL_SITE)
        window.ctf_forward_button.click()
        self.assertEqual(window._ctf_current_function_address, CALLEE)

    def test_clicking_a_bound_ghidra_call_token_navigates_to_the_callee(self):
        self._show_result(rich=True)
        self.window._open_ctf_location(CALLER)
        self._click_pseudocode("helper")
        self.assertEqual(self.window._ctf_current_function_address, CALLEE)

    def test_renaming_the_callee_keeps_its_ghidra_call_link(self):
        # The displayed text carries the alias while Ghidra's export keeps the
        # original name; the link must still bind to the renamed call.
        self._show_result(rich=True)
        window = self.window
        window._ctf_function_aliases[CALLEE] = "decrypt_config"
        window._open_ctf_location(CALLER)
        text = window.reverse_pseudocode.toPlainText()
        self.assertIn("decrypt_config();", text)
        self.assertNotIn("helper();", text)
        self.assertIn('puts("TEXT-WITH-XREF");', text)
        self.assertEqual(window._ctf_pseudocode_links, {(CALL_SITE, CALLEE)})
        self.assertEqual(
            self._pseudocode_link_at("decrypt_config"),
            f"twilight://call/0x{CALL_SITE:x}/0x{CALLEE:x}",
        )
        self._click_pseudocode("decrypt_config")
        self.assertEqual(window._ctf_current_function_address, CALLEE)

    def test_renamed_callee_shows_in_static_pseudocode_calls(self):
        # The static view writes calls as sub_<address>, not the display name.
        self._show_result()
        window = self.window
        window._ctf_function_aliases[CALLEE] = "decrypt_config"
        window._open_ctf_location(CALLER)
        text = window.reverse_pseudocode.toPlainText()
        self.assertIn("decrypt_config();", text)
        self.assertNotIn(f"sub_{CALLEE:x}", text)
        self.assertEqual(window._ctf_pseudocode_links, {(CALL_SITE, CALLEE)})
        self._click_pseudocode("decrypt_config()")
        self.assertEqual(window._ctf_current_function_address, CALLEE)

    def test_renamed_callee_replaces_the_generated_ghidra_name(self):
        # TWILIGHT shows a role-based name for a FUN_ function while Ghidra's C
        # keeps FUN_<address>; the alias must replace that spelling too.
        ghidra_name = f"FUN_{CALLEE:x}"
        recommended = f"file_activity_candidate_{CALLEE:x}"
        self._show_result(rich=True, ghidra_callee=ghidra_name, recommended_callee=recommended)
        window = self.window
        self.assertEqual(window._reverse_functions[CALLEE].display_name, recommended)
        window._ctf_function_aliases[CALLEE] = "decrypt_config"
        window._open_ctf_location(CALLER)
        text = window.reverse_pseudocode.toPlainText()
        self.assertIn("decrypt_config();", text)
        self.assertNotIn(ghidra_name, text)
        self.assertEqual(
            self._pseudocode_link_at("decrypt_config"),
            f"twilight://call/0x{CALL_SITE:x}/0x{CALLEE:x}",
        )
        self._click_pseudocode("decrypt_config")
        self.assertEqual(window._ctf_current_function_address, CALLEE)
        self.assertIn("void decrypt_config(void)", window.reverse_pseudocode.toPlainText())

    def test_highlighting_an_instruction_selects_its_assembly_row(self):
        self._show_result()
        window = self.window
        window._open_ctf_location(CALLER)
        table = window.reverse_assembly_table
        for address in (CALL_SITE, CALLER, CALL_SITE + 5):
            window._highlight_reverse_instruction(address)
            row = table.currentRow()
            self.assertEqual(table.item(row, 0).data(Qt.ItemDataRole.UserRole), address)

    def _click_pseudocode(self, text):
        editor = self.window.reverse_pseudocode
        cursor = editor.document().find(text)
        self.assertFalse(cursor.isNull())
        start = QTextCursor(cursor)
        start.setPosition(cursor.selectionStart())
        end = QTextCursor(cursor)
        end.setPosition(cursor.selectionEnd())
        point = (editor.cursorRect(start).center() + editor.cursorRect(end).center()) / 2
        QTest.mouseClick(editor.viewport(), Qt.MouseButton.LeftButton, pos=point)
        self.app.processEvents()

    def _pseudocode_link_at(self, text):
        cursor = self.window.reverse_pseudocode.document().find(text)
        self.assertFalse(cursor.isNull())
        cursor.setPosition(cursor.selectionStart() + 1)
        return cursor.charFormat().anchorHref()


def _pe_fixture():
    payload = bytearray(0x1400)
    payload[:2] = b"MZ"
    struct.pack_into("<I", payload, 0x3C, 0x80)
    payload[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", payload, 0x84, 0x8664, 2)
    struct.pack_into("<H", payload, 0x94, 0xF0)
    optional = 0x98
    struct.pack_into("<H", payload, optional, 0x20B)
    struct.pack_into("<Q", payload, optional + 24, IMAGE_BASE)
    struct.pack_into("<I", payload, optional + 60, 0x200)
    for index, (name, rva, offset, flags) in enumerate((
        (b".text", 0x1000, 0x200, 0x60000020),
        (b".rdata", 0x3000, 0x1000, 0x40000040),
    )):
        section = optional + 0xF0 + index * 40
        payload[section:section + len(name)] = name
        struct.pack_into("<IIII", payload, section + 8, 0x200, rva, 0x200, offset)
        struct.pack_into("<I", payload, section + 36, flags)
    for offset, data in (
        (0x210, b"NOT-THE-STRING"),
        (DATA_OFFSET, b"DATA-ONLY"),
        (0x1030, b"TEXT-WITH-XREF"),
        (0x1050, b"TEXT-THIRD"),
    ):
        payload[offset:offset + len(data)] = data
    return bytes(payload)


if __name__ == "__main__":
    unittest.main()
