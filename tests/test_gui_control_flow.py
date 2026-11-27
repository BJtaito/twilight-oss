import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtCore import QUrl, Qt
    from PySide6.QtWidgets import QApplication
    from twilight.gui.window import TwilightMainWindow
except ImportError:
    QApplication = None
    TwilightMainWindow = None


@unittest.skipIf(QApplication is None, "PySide6 is not installed")
class GuiControlFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_ctf_workspace_keeps_code_visible_and_uses_context_tabs(self):
        window = TwilightMainWindow()
        self.addCleanup(window.close)

        self.assertEqual(window.ctf_workspace_splitter.count(), 2)
        self.assertFalse(window.ctf_workspace_splitter.childrenCollapsible())
        self.assertGreater(window.reverse_browser.maximumWidth(), 10_000)
        self.assertGreaterEqual(window.reverse_details.minimumWidth(), 400)
        self.assertFalse(window.reverse_details.childrenCollapsible())
        self.assertEqual(window.ctf_context_tabs.tabText(0), "Assembly")
        self.assertEqual(window.ctf_context_tabs.tabText(1), "전체 코드 / Bytes")
        self.assertEqual(window.ctf_context_tabs.tabText(2), "Call Graph")
        self.assertEqual(window.ctf_context_tabs.tabText(3), "Stack / Variables")
        self.assertEqual(window.ctf_context_tabs.tabText(4), "Data Flow")
        self.assertEqual(window.ctf_context_tabs.tabText(5), "Hex / Data")
        self.assertEqual(window.ctf_context_tabs.tabText(6), "Runtime Overlay")
        self.assertEqual(window.ctf_context_tabs.tabText(7), "Binary Diff")
        self.assertEqual(window.ctf_context_tabs.tabText(8), "XREF")
        self.assertEqual(window.ctf_context_tabs.tabText(9), "Copilot / Solver")
        self.assertFalse(window.reverse_function_tree.isColumnHidden(0))
        self.assertFalse(window.reverse_function_tree.isColumnHidden(1))
        self.assertFalse(window.reverse_function_tree.isColumnHidden(3))
        for column in (2, 4, 5, 6):
            self.assertTrue(window.reverse_function_tree.isColumnHidden(column))

    def test_ctf_linear_bytes_are_address_ordered_and_jump_is_highlighted(self):
        window = TwilightMainWindow()
        self.addCleanup(window.close)
        primary = SimpleNamespace(
            disassembly={
                "architecture": "x86-64",
                "entry_point": 0x1000,
                "instructions": [
                    {
                        "address": 0x1005,
                        "size": 1,
                        "bytes_hex": "c3",
                        "mnemonic": "ret",
                        "operands": "",
                        "flow": "return",
                    },
                    {
                        "address": 0x1000,
                        "size": 5,
                        "bytes_hex": "b8 01 00 00 00",
                        "mnemonic": "mov",
                        "operands": "eax, 1",
                        "flow": "",
                    },
                ],
                "truncated": False,
            },
            control_flow={
                "function_candidates": [
                    {
                        "address": 0x1000,
                        "end": 0x1006,
                        "name": "entry",
                        "sources": ["entry-point"],
                        "confidence": "high",
                    }
                ]
            },
            cross_references={"records": []},
            review_queue={"items": []},
            decompilation={},
            evidence=[],
        )

        window._populate_reverse_workspace(primary)
        self.app.processEvents()

        table = window.ctf_linear_disassembly_table
        self.assertEqual(table.rowCount(), 2)
        self.assertEqual(table.item(0, 0).text(), "0x0000000000001000")
        self.assertEqual(table.item(0, 1).text(), "b8 01 00 00 00")
        self.assertEqual(table.item(1, 0).text(), "0x0000000000001005")

        window._open_ctf_location(0x1005, origin="Strings / Exports")
        self.app.processEvents()
        self.assertEqual(table.item(1, 0).background().color().name(), "#fb923c")
        self.assertEqual(window.ctf_context_tabs.currentIndex(), 0)
        self.assertEqual(window.ctf_explorer_tabs.currentIndex(), 0)
        self.assertEqual(
            window.reverse_function_tree.currentItem().data(
                0, Qt.ItemDataRole.UserRole
            ),
            0x1000,
        )

        window._open_ctf_location(0x1000, origin="전체 코드 / Bytes")
        self.app.processEvents()
        self.assertEqual(table.item(0, 0).background().color().name(), "#fb923c")
        self.assertNotEqual(table.item(1, 0).background().color().name(), "#fb923c")
        self.assertEqual(
            window.ctf_context_tabs.currentIndex(), window.ctf_linear_tab_index
        )

    def test_rich_reverse_tabs_follow_selected_function(self):
        window = TwilightMainWindow()
        self.addCleanup(window.close)
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sample.bin"
            target.write_bytes(b"TWILIGHT" + b"\0" * 0x3000)
            primary = SimpleNamespace(
                target_path=str(target),
                disassembly={
                    "entry_point": 0x1000,
                    "instructions": [
                        {
                            "address": 0x2000,
                            "size": 1,
                            "bytes_hex": "c3",
                            "mnemonic": "ret",
                            "operands": "",
                            "flow": "return",
                        }
                    ],
                    "truncated": False,
                },
                control_flow={
                    "function_candidates": [
                        {"address": 0x1000, "end": 0x1010, "name": "check"},
                        {"address": 0x2000, "end": 0x2010, "name": "helper"},
                    ]
                },
                cross_references={
                    "records": [
                        {
                            "source": 0x1000,
                            "target": 0x2000,
                            "kind": "function",
                            "symbol": "helper",
                            "resolved": True,
                        }
                    ]
                },
                review_queue={"items": []},
                decompilation={
                    "backend": "ghidra-headless",
                    "status": "success",
                    "functions": [
                        {
                            "address": 0x1000,
                            "end": 0x1010,
                            "name": "check",
                            "status": "success",
                            "signature": "int check(char *input)",
                            "code": "int check(char *input) { return input[0] == 'A'; }",
                            "instructions": [
                                {
                                    "address": 0x1000,
                                    "size": 5,
                                    "bytes_hex": "e8fb0f0000",
                                    "mnemonic": "CALL",
                                    "operands": "0x2000",
                                    "flow": "call",
                                    "target_address": 0x2000,
                                }
                            ],
                            "parameters": [{"name": "input", "type": "char *"}],
                            "locals": [{"name": "ok", "type": "bool", "stack_offset": -8}],
                            "stack_frame": {"frame_size": 32, "local_size": 8},
                            "callees": [{"address": 0x2000, "name": "helper"}],
                            "pcode": [
                                {
                                    "id": "op1",
                                    "address": 0x1000,
                                    "mnemonic": "INT_EQUAL",
                                    "output": {"id": "u1"},
                                    "inputs": [
                                        {"id": "input", "name": "input"},
                                        {"id": "c41", "offset": 0x41, "constant": True},
                                    ],
                                },
                                {
                                    "id": "op2",
                                    "address": 0x1000,
                                    "mnemonic": "CBRANCH",
                                    "output": None,
                                    "inputs": [
                                        {"id": "dest", "offset": 0x1010, "constant": True},
                                        {"id": "u1"},
                                    ],
                                },
                            ],
                            "decompiler_lines": [
                                {"line": 1, "text": "int check", "min_address": 0x1000, "max_address": 0x1004}
                            ],
                        }
                    ],
                },
                dynamic_analysis={
                    "backend": "vm-agent-etw",
                    "capture_mode": "live",
                    "status": "completed",
                    "target_sha256": "a" * 64,
                    "events": [
                        {
                            "timestamp": "t",
                            "action": "trace",
                            "source": "vm-agent-etw",
                            "instruction_pointer": "0x1000",
                        }
                    ],
                },
                evidence=[SimpleNamespace(id="file.sha256", value="a" * 64)],
            )

            window._populate_reverse_workspace(primary)
            self.app.processEvents()

        self.assertGreaterEqual(window.ctf_call_graph_table.rowCount(), 1)
        self.assertEqual(window.ctf_variable_table.rowCount(), 2)
        self.assertEqual(window.ctf_data_flow_table.rowCount(), 2)
        self.assertEqual(window.ctf_constraint_table.rowCount(), 1)
        self.assertGreater(window.ctf_hex_table.rowCount(), 0)
        self.assertEqual(window.ctf_runtime_table.rowCount(), 1)

    def test_ctf_focus_mode_hides_both_non_analysis_sidebars(self):
        window = TwilightMainWindow()
        self.addCleanup(window.close)

        window._select_result_page(window.reverse_panel)
        self.app.processEvents()

        self.assertTrue(window.ctf_focus_button.isChecked())
        self.assertTrue(window.analysis_control_panel.isHidden())
        self.assertTrue(window.result_navigation.isHidden())
        self.assertEqual(window.ctf_focus_button.text(), "전체 메뉴 보기")

        window.ctf_focus_button.setChecked(False)
        self.app.processEvents()

        self.assertFalse(window.analysis_control_panel.isHidden())
        self.assertFalse(window.result_navigation.isHidden())
        self.assertEqual(window.ctf_focus_button.text(), "분석 화면 넓게")

    def test_ctf_focus_restores_user_sidebar_ratios(self):
        window = TwilightMainWindow()
        self.addCleanup(window.close)
        window.show()
        self.app.processEvents()
        window.main_splitter.setSizes([420, 980])
        window.result_splitter.setSizes([280, 920])
        self.app.processEvents()
        main_sizes = window.main_splitter.sizes()
        navigation_sizes = window.result_splitter.sizes()
        main_ratio = main_sizes[0] / sum(main_sizes)
        navigation_ratio = navigation_sizes[0] / sum(navigation_sizes)

        window._select_result_page(window.reverse_panel)
        self.app.processEvents()
        window.ctf_focus_button.setChecked(False)
        self.app.processEvents()

        restored_main = window.main_splitter.sizes()
        restored_navigation = window.result_splitter.sizes()
        self.assertAlmostEqual(
            restored_main[0] / sum(restored_main), main_ratio, delta=0.015
        )
        self.assertAlmostEqual(
            restored_navigation[0] / sum(restored_navigation),
            navigation_ratio,
            delta=0.015,
        )

    def test_fullscreen_like_resize_and_tool_navigation_preserve_sidebar_ratios(self):
        window = TwilightMainWindow()
        self.addCleanup(window.close)
        window.resize(1280, 760)
        window.show()
        self.app.processEvents()
        window.main_splitter.setSizes([360, 900])
        window.result_splitter.setSizes([240, 660])
        self.app.processEvents()

        main_sizes = window.main_splitter.sizes()
        navigation_sizes = window.result_splitter.sizes()
        main_ratio = main_sizes[0] / sum(main_sizes)
        navigation_ratio = navigation_sizes[0] / sum(navigation_sizes)

        window._select_result_page(window.reverse_panel)
        self.app.processEvents()
        window.resize(1920, 1080)
        self.app.processEvents()
        window._select_result_page(window.tool_manager)
        self.app.processEvents()
        self.app.processEvents()

        restored_main = window.main_splitter.sizes()
        restored_navigation = window.result_splitter.sizes()
        self.assertFalse(window.analysis_control_panel.isHidden())
        self.assertFalse(window.result_navigation.isHidden())
        self.assertAlmostEqual(
            restored_main[0] / sum(restored_main), main_ratio, delta=0.02
        )
        self.assertAlmostEqual(
            restored_navigation[0] / sum(restored_navigation),
            navigation_ratio,
            delta=0.02,
        )

    def test_common_laptop_height_is_not_expanded_by_hidden_page_contents(self):
        window = TwilightMainWindow()
        self.addCleanup(window.close)
        window.resize(1366, 768)
        window.show()
        self.app.processEvents()

        self.assertLessEqual(window.height(), 768)
        self.assertTrue(window.analysis_control_panel.widgetResizable())
        self.assertTrue(window.ctf_copilot_scroll.widgetResizable())

    def test_fullscreen_resize_preserves_ctf_inner_splitter_ratios(self):
        window = TwilightMainWindow()
        self.addCleanup(window.close)
        window.resize(1366, 768)
        window.show()
        self.app.processEvents()
        window._select_result_page(window.reverse_panel)
        window._set_ctf_code_view("split")
        self.app.processEvents()
        window.ctf_workspace_splitter.moveSplitter(360, 1)
        window.reverse_details.moveSplitter(330, 1)
        self.app.processEvents()
        workspace_sizes = window.ctf_workspace_splitter.sizes()
        detail_sizes = window.reverse_details.sizes()
        workspace_ratio = workspace_sizes[0] / sum(workspace_sizes)
        detail_ratio = detail_sizes[0] / sum(detail_sizes)

        window.resize(1920, 1080)
        self.app.processEvents()
        self.app.processEvents()

        restored_workspace = window.ctf_workspace_splitter.sizes()
        restored_detail = window.reverse_details.sizes()
        self.assertAlmostEqual(
            restored_workspace[0] / sum(restored_workspace),
            workspace_ratio,
            delta=0.02,
        )
        self.assertAlmostEqual(
            restored_detail[0] / sum(restored_detail),
            detail_ratio,
            delta=0.02,
        )

    def test_ghidra_manual_connection_refreshes_analysis_status(self):
        from twilight.tool_connections import ToolConnectionStore

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "Ghidra 12.1.2"
            support = root / "support"
            support.mkdir(parents=True)
            executable = support / "analyzeHeadless"
            executable.write_text("#!/bin/sh\n", encoding="utf-8")
            properties = root / "Ghidra" / "application.properties"
            properties.parent.mkdir()
            properties.write_text(
                "application.version=12.1.2\n"
                "application.release.name=PUBLIC\n",
                encoding="utf-8",
            )
            connection_path = Path(directory) / "tool-connections.json"
            with patch.dict(
                os.environ,
                {"TWILIGHT_TOOL_CONNECTIONS": str(connection_path)},
            ):
                store = ToolConnectionStore()
                store.connect("analyzeHeadless", root)
                window = TwilightMainWindow()
                self.addCleanup(window.close)
                self.assertIn("Ghidra 12.1.2 PUBLIC 연결됨", window.ghidra_status_label.text())
                self.assertEqual(window.ghidra_connect_button.text(), "Ghidra 연결 변경…")
                window._select_result_page(window.reverse_panel)
                with patch.object(window.analysis_control_panel, "ensureWidgetVisible") as reveal:
                    window._open_ghidra_run()
                reveal.assert_called_once_with(window.decompile_with_ghidra)
                self.assertFalse(window.ctf_focus_button.isChecked())
                self.assertIsNone(window._worker)

                window.tool_manager._connections.disconnect("analyzeHeadless")
                window.tool_manager.refresh()
                self.app.processEvents()
                self.assertIn("Ghidra 미연결", window.ghidra_status_label.text())
                self.assertEqual(window.ghidra_connect_button.text(), "Ghidra 연결…")

    def test_update_center_button_stays_visible_and_leaves_ctf_focus(self):
        window = TwilightMainWindow()
        self.addCleanup(window.close)
        window.show()
        self.app.processEvents()

        window._select_result_page(window.reverse_panel)
        self.app.processEvents()
        self.assertTrue(window.ctf_focus_button.isChecked())
        self.assertFalse(window.update_center_button.isHidden())

        window.update_center_button.click()
        self.app.processEvents()

        self.assertIs(window.tabs.currentWidget(), window.package_panel)
        self.assertFalse(window.ctf_focus_button.isChecked())
        self.assertFalse(window.analysis_control_panel.isHidden())
        self.assertFalse(window.result_navigation.isHidden())
        self.assertTrue(window.update_check_button.hasFocus())

    def test_manual_update_links_to_official_release_and_leaves_stage_disabled(self):
        from test_updates import _manual_release, _release_client
        from twilight.updates import UPDATE_RELEASES_URL, check_for_updates

        window = TwilightMainWindow()
        self.addCleanup(window.close)
        report = check_for_updates(
            "0.2.0b49",
            approve_network=True,
            client=_release_client(_manual_release()),
        )

        with patch("twilight.gui.window.QDesktopServices.openUrl", return_value=True) as open_url:
            window.update_releases_button.click()
            open_url.assert_called_once_with(QUrl(UPDATE_RELEASES_URL))
            open_url.reset_mock()

            window.update_network_approval.setChecked(True)
            window._trusted_update_finished(report)
            window._trusted_update_worker_finished()
            open_url.assert_not_called()
            self.assertIn("새 버전 0.2.0b50 · 수동 다운로드", window.update_summary.text())
            self.assertFalse(window.update_stage_button.isEnabled())
            self.assertFalse(window.update_network_approval.isChecked())

            window.update_releases_button.click()
            open_url.assert_called_once_with(QUrl(f"{UPDATE_RELEASES_URL}/tag/v0.2.0b50"))

    def test_theme_toggle_switches_between_light_and_dark(self):
        from twilight.gui.theme import DARK_STYLESHEET, LIGHT_STYLESHEET

        window = TwilightMainWindow()
        self.addCleanup(window.close)

        self.assertEqual(window.styleSheet(), LIGHT_STYLESHEET)
        self.assertEqual(window.theme_toggle_button.text(), "다크 모드")

        window.theme_toggle_button.setChecked(True)
        self.app.processEvents()
        self.assertEqual(window.styleSheet(), DARK_STYLESHEET)
        self.assertEqual(window.theme_toggle_button.text(), "라이트 모드")

    def test_function_selector_synchronizes_graph_tables_and_boundaries(self):
        window = TwilightMainWindow()
        self.addCleanup(window.close)
        flow = {
            "default_function": 0x1000,
            "function_candidates": [
                {
                    "address": 0x1000,
                    "end": 0x1010,
                    "name": "caller",
                    "sources": ["entry-point"],
                    "confidence": "high",
                },
                {
                    "address": 0x2000,
                    "end": 0x2010,
                    "name": "callee",
                    "sources": ["direct-call-target"],
                    "confidence": "medium",
                },
            ],
            "function_graphs": [
                {
                    "address": 0x1000,
                    "end": 0x1010,
                    "name": "caller",
                    "boundary": "pdata",
                    "block_count": 1,
                    "decoded": True,
                    "entry_block": "block-a",
                },
                {
                    "address": 0x2000,
                    "end": 0x2010,
                    "name": "callee",
                    "boundary": "pdata",
                    "block_count": 1,
                    "decoded": True,
                    "entry_block": "block-b",
                },
            ],
            "basic_blocks": [
                {
                    "id": "block-a",
                    "start": 0x1000,
                    "end": 0x1001,
                    "instruction_count": 1,
                    "terminator": "jump",
                    "function_address": 0x1000,
                },
                {
                    "id": "block-b",
                    "start": 0x2000,
                    "end": 0x2001,
                    "instruction_count": 1,
                    "terminator": "return",
                    "function_address": 0x2000,
                },
            ],
            "edges": [{
                "source": "block-a",
                "target": "block-b",
                "kind": "taken",
                "scope": "cross-function",
                "source_function": 0x1000,
                "target_function": 0x2000,
            }],
            "call_xrefs": [{
                "source": 0x1000,
                "target": 0x2000,
                "target_kind": "code",
                "resolved": True,
                "source_function": 0x1000,
                "target_function": 0x2000,
            }],
        }
        primary = SimpleNamespace(
            control_flow=flow,
            api_hash_analysis={
                "model_version": "1.0",
                "dictionary": {
                    "api_name_count": 150,
                    "algorithm_count": 7,
                    "sha256": "a" * 64,
                    "algorithms": ["ror13-add-ascii"],
                },
                "observed_constant_count": 1,
                "match_count": 1,
                "matches": [{
                    "address": 0x1000,
                    "function_address": 0x1000,
                    "immediate": 0x12345678,
                    "immediate_hex": "0x12345678",
                    "algorithm": "ror13-add-ascii",
                    "candidates": ["kernel32.dll!CreateFileA"],
                    "confidence": "medium",
                    "evidence": ["rotate", "backward-branch"],
                    "instruction": "cmp eax, 0x12345678",
                }],
                "truncated": False,
            },
            cross_references={
                "records": [{
                    "source": 0x1000,
                    "target": 0x3004,
                    "kind": "string",
                    "symbol": "https://example.test/",
                    "resolved": True,
                    "symbol_address": 0x3000,
                    "symbol_offset": 4,
                    "encoding": "ascii",
                }]
            },
            review_queue={
                "model_version": "2.0",
                "items": [{
                    "score": 33,
                    "risk": "low",
                    "source": 0x1000,
                    "target": 0x3004,
                    "symbol_address": 0x3000,
                    "symbol_offset": 4,
                    "encoding": "ascii",
                    "function": 0x1000,
                    "block_id": "block-a",
                    "category": "url",
                    "value": "https://example.test/",
                    "reason": "network candidate",
                    "uncertainty": "not executed",
                }],
                "total_items": 1,
                "rendered_items": 1,
                "truncated": False,
            },
            exports=[],
            strings=[{
                "address": 0x3000,
                "value": "https://example.test/",
                "encoding": "ascii",
            }],
            string_analysis={
                "insights": [{
                    "address": 0x3000,
                    "value": "https://example.test/",
                    "category": "url",
                    "risk": "low",
                    "interpretation": "network candidate",
                    "uncertainty": "not executed",
                }]
            },
        )

        window._populate_control_flow(primary)

        self.assertEqual(window.flow_function_selector.count(), 2)
        self.assertEqual(window.block_table.item(0, 0).text(), "block-a")
        self.assertEqual(window.edge_table.rowCount(), 1)
        self.assertEqual(
            window.edge_table.item(0, 3).text(),
            "cross-function",
        )
        self.assertEqual(window.call_xref_table.rowCount(), 1)
        self.assertEqual(window.review_table.columnCount(), 10)
        self.assertEqual(window.review_table.rowCount(), 1)
        self.assertEqual(
            window.review_table.item(0, 3).text(),
            "0x3004 → 0x3000 +0x4 · ascii",
        )
        self.assertIn("표시 1/1", window.review_summary.text())
        self.assertEqual(
            window.xref_table.item(0, 3).text(),
            "https://example.test/ +0x4",
        )
        self.assertIn("base 0x3000", window.xref_table.item(0, 3).toolTip())
        self.assertEqual(
            window.block_table.item(0, 0).data(Qt.ItemDataRole.UserRole),
            0x1000,
        )
        self.assertEqual(
            window.edge_table.item(0, 0).data(Qt.ItemDataRole.UserRole + 1),
            0x2000,
        )
        self.assertEqual(window.api_hash_table.rowCount(), 1)
        self.assertEqual(
            window.api_hash_table.item(0, 4).text(),
            "kernel32.dll!CreateFileA",
        )
        self.assertEqual(window.symbol_table.columnCount(), 10)
        self.assertEqual(window.symbol_table.rowCount(), 1)
        self.assertEqual(window.symbol_table.item(0, 4).text(), "url")
        self.assertEqual(window.symbol_table.item(0, 6).text(), "1")
        window.symbol_category.setCurrentText("url")
        window.symbol_reference.setCurrentText("referenced")
        self.assertFalse(window.symbol_table.isRowHidden(0))

        window.flow_function_selector.setCurrentIndex(1)
        self.app.processEvents()

        self.assertEqual(window.block_table.item(0, 0).text(), "block-b")
        self.assertEqual(window.edge_table.rowCount(), 1)
        self.assertEqual(window.call_xref_table.rowCount(), 0)

    def test_code_flow_page_accepts_only_bounded_internal_navigation(self):
        window = TwilightMainWindow()
        self.addCleanup(window.close)
        observed = []
        window._code_flow_page.address_activated.connect(
            lambda address, prefer, origin: observed.append(
                (address, prefer, origin)
            )
        )

        accepted = window._code_flow_page.acceptNavigationRequest(
            QUrl(
                "twilight://cfg/address/0x140001020?prefer=1&origin=String%20XREF"
            ),
            None,
            True,
        )

        self.assertFalse(accepted)
        self.assertEqual(
            observed,
            [(0x140001020, True, "String XREF")],
        )


if __name__ == "__main__":
    unittest.main()
