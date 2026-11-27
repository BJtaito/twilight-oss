from __future__ import annotations

import copy
from html import escape
import json
import re
from dataclasses import dataclass, replace
from pathlib import Path

from PySide6.QtCore import QItemSelectionModel, QTimer, Qt, QUrl, QUrlQuery, Signal, Slot
from PySide6.QtGui import (
    QAction,
    QBrush,
    QColor,
    QCloseEvent,
    QDesktopServices,
    QFontDatabase,
    QIcon,
    QKeySequence,
    QTextCursor,
    QTextFormat,
)
from PySide6.QtWebEngineCore import QWebEnginePage, QWebEngineSettings
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHeaderView,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QSplitter,
    QStatusBar,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from twilight import __version__
from twilight.application import AnalysisRequest
from twilight.application_identity import locate_application_icon
from twilight.analysis_policy import (
    AnalysisPolicy,
    AnalysisPolicyError,
    MANAGED_DEFAULTS,
    builtin_policies,
    load_policy,
    policy_from_options,
    request_options,
    snapshot_for_request,
    write_policy,
)
from twilight.gui.presenter import finding_rows, result_json, summary_html, surface_rows
from twilight.gui.surface_html import render_surface_map_html
from twilight.gui.code_flow_html import (
    build_code_flow_view,
    render_code_flow_html,
)
from twilight.gui.table_filters import matches_filter
from twilight.gui.symbol_table import SymbolTable
from twilight.gui.pseudocode_aliases import PseudocodeAliases
from twilight.gui.pseudocode_index import PseudocodeIndex
from twilight.gui.pseudocode_links import install_pseudocode_call_links
from twilight.gui.theme import (
    CTF_DETAIL_SIZES,
    CTF_WORKSPACE_SIZES,
    DARK_STYLESHEET,
    LIGHT_STYLESHEET,
    MAIN_SPLITTER_SIZES,
    RESULT_NAVIGATION_SIZES,
    TWILIGHT_STYLESHEET,
)
from twilight.gui.pe_check_page import PeCheckPage
from twilight.gui.crash_report_page import CrashReportPage
from twilight.gui.casr_report_page import CasrReportPage
from twilight.gui.fuzz_authoring_page import FuzzAuthoringPage
from twilight.gui.exe_fuzz_page import ExeFuzzPage
from twilight.gui.bounty_page import BountyPage
from twilight.web.scope import ScopeError
from twilight.gui.binary_layout_page import BinaryLayoutPage
from twilight.gui.tool_manager import ToolManagerWidget
from twilight.gui.yara_page import YaraScanPage
from twilight.gui.worker import AnalysisWorker, UpdateWorker
from twilight.gui.ctf_worker import CtfCopilotWorker, CtfSolverWorker
from twilight.history import HistoryStore
from twilight.network_report import write_investigation_json, write_investigation_report
from twilight.case_report import write_case_handoff_json, write_case_handoff_report
from twilight.case_integrity import build_case_integrity
from twilight.recovery import (
    build_failure_record,
    build_recovery_report,
    write_recovery_json,
)
from twilight.workspace_retention import (
    WorkspaceRetentionError,
    apply_retention_plan,
    build_retention_plan,
    write_retention_json,
)
from twilight.evidence_schema import (
    inspect_evidence_file,
    schema_manifest,
    write_compatibility_json,
)
from twilight.package_lifecycle import (
    PackageLifecycleError,
    discover_package_root,
    inspect_package,
    write_package_health_json,
)
from twilight.updates import (
    UPDATE_RELEASES_URL,
    UpdateError,
    validate_update_document,
    write_update_json,
)
from twilight.investigation_case import (
    add_analysis_to_case,
    build_case_dashboard,
    case_summary,
    load_case,
)
from twilight.pipeline import IntegratedAnalysisResult
from twilight.models import AnalysisResult
from twilight.reverse_workspace import (
    ReverseFunction,
    build_reverse_workspace,
    render_pseudocode,
)
from twilight.reverse_graph import MAX_CALL_PATH_DEPTH, build_call_graph, call_rows, trace_call_path
from twilight.reverse_dataflow import analyze_function_data_flow
from twilight.hex_data import HexDataError, build_hex_view
from twilight.runtime_overlay import build_runtime_overlay
from twilight.binary_diff import compare_reverse_analyses
from twilight.ctf_workspace import CtfCodeLocation, CtfNavigationIndex
from twilight.ctf_annotations import (
    MARKER_COLORS,
    load_ctf_annotations,
    sample_sha256,
    save_ctf_annotations,
)
from twilight.ctf_model import LocalModelProfile
from twilight.ctf_solver import SolverDraft
from twilight.ctf_attempt import (
    build_agent_attempt,
    regression_case_choices,
    write_agent_attempt,
)
from twilight.workspace import WorkspaceLayout
from twilight.workspace_database import (
    WorkspaceDatabase,
    WorkspaceDatabaseError,
)
from twilight.fuzzing import FuzzingError, FuzzingWorkspace
from twilight.crash_triage import CrashReportRow, CrashReportSnapshot
from twilight.pe_input_tests import run_pe_input_tests
from twilight.policy_input_tests import run_policy_input_tests
from twilight.document_input_tests import (
    SECLISTS_TABLE_EXAMPLE,
    SECLISTS_TABLE_SOURCE,
    DocumentInputError,
    run_document_input_tests,
)
from twilight.tool_discovery import discover_ghidra_headless, read_ghidra_version
from twilight.dynamic_sandbox import detect_windows_sandbox
from twilight.dynamic_behavior import filter_events_for_process
from twilight.sysmon import detect_sysmon
from twilight.vm_agent import detect_vm_agent
from twilight.web import is_http_url


CTF_JUMP_BACKGROUND = "#fb923c"
CTF_JUMP_FOREGROUND = "#07111d"
CTF_CONTEXT_TABLE_ROW_LIMIT = 2_000


def _ctf_copilot_answer_html(value: str) -> str:
    escaped = escape(str(value))
    linked = re.sub(
        r"(?<![0-9A-Za-z_])0[xX][0-9a-fA-F]+",
        lambda match: (
            f'<a href="twilight://address/{match.group(0).lower()}">'
            f"{match.group(0)}</a>"
        ),
        escaped,
    )
    return linked.replace("\n", "<br>")


def _ctf_solver_output_html(value: str) -> str:
    return escape(str(value)).replace("\n", "<br>")


@dataclass(frozen=True, slots=True)
class _CtfStringOrigin:
    file_offset: int | None
    value: str
    query: str
    reference_source: int | None = None


@dataclass(frozen=True, slots=True)
class _CtfJump:
    address: int
    prefer_incoming: bool
    origin: str
    string: _CtfStringOrigin | None = None
    focus_address: int | None = None


class _ResultTabs(QTabWidget):
    """Hidden result pages must not dictate the current page's minimum width."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.currentChanged.connect(self._page_geometry_changed)

    def _page_geometry_changed(self, _index: int) -> None:
        self.updateGeometry()

    def minimumSizeHint(self):
        hint = super().minimumSizeHint()
        page = self.currentWidget()
        if page is not None and self.tabBar().isHidden():
            margins = self.contentsMargins()
            # Leave a small frame allowance; the result tab bar is hidden.
            hint.setWidth(max(page.minimumWidth(), page.minimumSizeHint().width(), 0)
                          + margins.left() + margins.right() + 8)
        return hint


class _CodeFlowPage(QWebEnginePage):
    address_activated = Signal(object, bool, str)

    def acceptNavigationRequest(self, url, navigation_type, is_main_frame):
        if url.scheme().casefold() == "twilight" and url.host().casefold() == "cfg":
            parts = [value for value in url.path().split("/") if value]
            if len(parts) == 2 and parts[0] == "address":
                try:
                    address = int(parts[1], 16)
                except ValueError:
                    return False
                if 0 <= address <= 0xFFFFFFFFFFFFFFFF:
                    query = QUrlQuery(url)
                    prefer_incoming = query.queryItemValue("prefer") == "1"
                    origin = query.queryItemValue("origin")[:160] or "Interactive CFG"
                    self.address_activated.emit(address, prefer_incoming, origin)
            return False
        if url.scheme().casefold() not in {"about", "data"}:
            return False
        return super().acceptNavigationRequest(
            url,
            navigation_type,
            is_main_frame,
        )


class TwilightMainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("twilightMainWindow")
        self.setStyleSheet(TWILIGHT_STYLESHEET)
        self._dark_theme = False
        self._main_nonfocus_ratio = MAIN_SPLITTER_SIZES[0] / sum(MAIN_SPLITTER_SIZES)
        self._result_nonfocus_ratio = (
            RESULT_NAVIGATION_SIZES[0] / sum(RESULT_NAVIGATION_SIZES)
        )
        self._ctf_explorer_ratio = CTF_WORKSPACE_SIZES[0] / sum(CTF_WORKSPACE_SIZES)
        self._ctf_detail_ratio = CTF_DETAIL_SIZES[0] / sum(CTF_DETAIL_SIZES)
        self._restoring_splitter_ratios = False
        self.setWindowTitle("TWILIGHT — 황혼")
        icon_path = locate_application_icon()
        if icon_path is not None:
            icon = QIcon(str(icon_path))
            if not icon.isNull():
                self.setWindowIcon(icon)
        self.resize(1600, 920)
        self._worker: AnalysisWorker | None = None
        self._update_worker: UpdateWorker | None = None
        self._ctf_copilot_worker: CtfCopilotWorker | None = None
        self._ctf_solver_worker: CtfSolverWorker | None = None
        self._ctf_solver_draft: SolverDraft | None = None
        self._ctf_copilot_last_result = None
        self._ctf_copilot_last_question = ""
        self._ctf_solver_last_result: dict | None = None
        self._active_request: AnalysisRequest | None = None
        self._history_entries = []
        self._workspace_records = []
        self._fuzz_jobs: list[dict] = []
        self._fuzz_corpus: list[dict] = []
        self._fuzz_crashes: list[dict] = []
        self._fuzz_input_sample: Path | None = None
        self._fuzz_input_example = "default"
        self._recovery_entries: list[dict] = []
        self._recovery_report: dict = {}
        self._retention_plan: dict = {}
        self._retention_result: dict = {}
        self._schema_manifest: dict = schema_manifest()
        self._schema_report: dict = {}
        self._schema_source_path: Path | None = None
        self._package_root: Path | None = discover_package_root()
        self._package_report: dict = {}
        self._update_report: dict = {}
        self._selected_policy: AnalysisPolicy | None = None
        self._policy_plugin_ids: tuple[str, ...] = ()
        self._last_progress = 0
        self._last_stage = "분석 준비"
        self._control_flow_document = {}
        self._cross_reference_document = {}
        self._flow_function_address: int | None = None
        self._flow_selected_address: int | None = None
        self._flow_function_total = 0
        self._flow_function_rendered = 0
        self._flow_graph_total = 0
        self._review_total_items = 0
        self._review_truncated = False
        self._current_result = None
        self._current_case_document: dict | None = None
        self._current_case_path: Path | None = None
        self._reverse_workspace = None
        self._reverse_functions: dict[int, ReverseFunction] = {}
        self._call_graph = None
        self._ctf_call_path_source: int | None = None
        self._runtime_overlay = None
        self._ctf_syncing_views = False
        self._ctf_navigation: CtfNavigationIndex | None = None
        self._ctf_history: list[_CtfJump] = []
        self._ctf_history_index = -1
        self._ctf_source_sha256: str | None = None
        self._ctf_function_aliases: dict[int, str] = {}
        self._ctf_markers: dict[int, str] = {}
        self._ctf_current_function_address: int | None = None
        self._ctf_pseudocode_links: frozenset[tuple[int, int]] = frozenset()
        self._ctf_pseudocode_index = PseudocodeIndex()
        # Address -> first row in the current function's assembly table, rebuilt
        # whenever that table is filled, so cursor sync does not scan every row.
        self._reverse_assembly_rows: dict[int, int] = {}
        self._ctf_string_jump: _CtfJump | None = None
        self._ctf_view_before_string_data: tuple[str, int] | None = None
        self._ctf_jump_address: int | None = None
        self._ctf_linear_rows: dict[int, int] = {}
        self._ctf_copilot_primary: object | None = None
        self._dynamic_document: dict = {}
        self._result_page_items: dict[QWidget, QTreeWidgetItem] = {}
        self._build_ui()
        self._target_changed()
        self._refresh_workspace_view()

    def _build_ui(self) -> None:
        root = QWidget()
        root.setObjectName("twilightRoot")
        layout = QVBoxLayout(root)
        layout.setContentsMargins(10, 8, 10, 6)
        layout.setSpacing(7)

        header = QHBoxLayout()
        title = QLabel("TWILIGHT")
        title.setObjectName("appTitle")
        version = QLabel(f"v{__version__}")
        version.setObjectName("appVersionLabel")
        version.setToolTip("현재 실행 중인 Twilight 버전")
        version.setAccessibleName(f"현재 실행 중인 Twilight 버전 {__version__}")
        version.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        subtitle = QLabel("파일 · URL 통합 보안 분석 워크벤치")
        subtitle.setObjectName("mutedLabel")
        header.addWidget(title)
        header.addWidget(version, alignment=Qt.AlignmentFlag.AlignVCenter)
        header.addWidget(subtitle)
        header.addStretch(1)
        self.update_center_button = QPushButton("업데이트")
        self.update_center_button.setObjectName("updateCenterButton")
        self.update_center_button.setToolTip(
            "업데이트 센터를 엽니다. 새 Release 확인과 검증된 Stage를 여기서 실행할 수 있습니다."
        )
        self.update_center_button.clicked.connect(self._open_update_center)
        header.addWidget(self.update_center_button)
        self.theme_toggle_button = QPushButton("다크 모드")
        self.theme_toggle_button.setCheckable(True)
        self.theme_toggle_button.setToolTip(
            "라이트와 다크 Workbench 테마를 즉시 전환합니다."
        )
        self.theme_toggle_button.toggled.connect(self._toggle_theme)
        header.addWidget(self.theme_toggle_button)
        layout.addLayout(header)

        self.main_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.main_splitter.setChildrenCollapsible(False)
        self.main_splitter.setHandleWidth(5)
        self.analysis_control_panel = self._build_control_panel()
        self.analysis_control_panel.setObjectName("analysisControlPanel")
        self.main_splitter.addWidget(self.analysis_control_panel)
        self.main_splitter.addWidget(self._build_result_panel())
        self.main_splitter.setStretchFactor(0, 1)
        self.main_splitter.setStretchFactor(1, 1)
        self.main_splitter.setSizes(list(MAIN_SPLITTER_SIZES))
        self.main_splitter.splitterMoved.connect(self._remember_main_splitter_ratio)
        layout.addWidget(self.main_splitter, 1)

        self.progress = QProgressBar()
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)
        layout.addWidget(self.progress)

        self.setCentralWidget(root)
        self.setStatusBar(QStatusBar())
        self.statusBar().showMessage("분석 대상을 선택하세요.")

    def _configure_reverse_table(
        self,
        table: QTableWidget,
        *,
        stretch_column: int | None = None,
    ) -> None:
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.setAlternatingRowColors(True)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(22)
        if stretch_column is not None:
            table.horizontalHeader().setSectionResizeMode(
                stretch_column, QHeaderView.ResizeMode.Stretch
            )

    def _build_control_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)

        target_group = QGroupBox("분석 대상")
        target_layout = QVBoxLayout(target_group)
        target_row = QHBoxLayout()
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("파일 경로 또는 https://target.example")
        self.target_input.textChanged.connect(self._target_changed)
        browse = QPushButton("파일 선택")
        browse.clicked.connect(self._browse_target)
        target_row.addWidget(self.target_input, 1)
        target_row.addWidget(browse)
        target_layout.addLayout(target_row)
        self.target_kind = QLabel()
        target_layout.addWidget(self.target_kind)
        layout.addWidget(target_group)

        policy_group = QGroupBox("분석 정책")
        policy_layout = QVBoxLayout(policy_group)
        policy_row = QHBoxLayout()
        self.policy_selector = QComboBox()
        for policy in builtin_policies():
            self.policy_selector.addItem(
                policy.name,
                policy.source.removeprefix("builtin:"),
            )
        apply_policy = QPushButton("적용")
        apply_policy.clicked.connect(self._apply_selected_policy)
        load_policy_button = QPushButton("JSON 불러오기…")
        load_policy_button.clicked.connect(self._load_policy_file)
        save_policy_button = QPushButton("현재 설정 저장…")
        save_policy_button.clicked.connect(self._save_current_policy)
        policy_row.addWidget(self.policy_selector, 1)
        policy_row.addWidget(apply_policy)
        policy_row.addWidget(load_policy_button)
        policy_row.addWidget(save_policy_button)
        policy_layout.addLayout(policy_row)
        self.policy_status_label = QLabel(
            "현재 설정은 Ad-hoc입니다. 정책을 적용해도 위험 승인은 모두 해제됩니다."
        )
        self.policy_status_label.setWordWrap(True)
        self.policy_status_label.setStyleSheet("color: palette(mid);")
        policy_layout.addWidget(self.policy_status_label)
        layout.addWidget(policy_group)

        quick_group = QGroupBox("분석 옵션")
        quick_layout = QVBoxLayout(quick_group)
        self.recommended = QCheckBox("권장 플러그인 자동 실행")
        self.recommended.setChecked(True)
        self.decompile_with_ghidra = QCheckBox("Ghidra 실제 디컴파일 사용")
        self.decompile_with_ghidra.setToolTip(
            "대상을 실행하지 않고 Ghidra Headless로 함수별 C 의사코드를 생성합니다. 수 분 걸릴 수 있습니다."
        )
        self.verify_authenticode_offline = QCheckBox(
            "Authenticode 신뢰 검증"
        )
        self.verify_authenticode_offline.setToolTip(
            "원본과 같은 임시 Snapshot을 Windows WinVerifyTrust로 확인합니다. "
            "외부 네트워크와 Revocation 조회는 사용하지 않습니다."
        )
        self.approve_authenticode_trust = QCheckBox(
            "Windows 로컬 Trust Store 조회 승인"
        )
        self.approve_authenticode_trust.setToolTip(
            "현재 Windows 인증서 저장소와 시스템 시각을 이번 분석에서만 사용합니다. "
            "정책이나 재실행 설정에는 저장되지 않습니다."
        )
        self.approve_authenticode_trust.setEnabled(False)
        self.check_authenticode_revocation_online = QCheckBox(
            "현재 Authenticode Revocation 확인 (온라인)"
        )
        self.check_authenticode_revocation_online.setToolTip(
            "Windows가 서명자 인증서 체인(루트 제외)의 OCSP/CRL 상태를 조회할 수 있게 합니다. "
            "유효한 로컬 캐시가 사용될 수 있어 실제 외부 접속 자체를 증명하지는 않습니다."
        )
        self.check_authenticode_revocation_online.setEnabled(False)
        self.approve_authenticode_network = QCheckBox(
            "Authenticode OCSP/CRL 네트워크 승인"
        )
        self.approve_authenticode_network.setToolTip(
            "인증서에 지정된 Windows 선택 URL로 이번 분석에서만 통신할 수 있도록 승인합니다. "
            "승인은 정책·이력·재실행 권한으로 저장되지 않습니다."
        )
        self.approve_authenticode_network.setEnabled(False)
        self.map_site = QCheckBox("Web Surface Map 수집")
        self.approve_network = QCheckBox("네트워크 요청 승인")
        self.approve_risk = QCheckBox("능동 검사 승인")
        self.approve_isolated_execution = QCheckBox("WSL2·Docker·VM 격리 실행 승인")
        self.approve_isolated_execution.setToolTip(
            "선택한 비호스트 플러그인을 이번 분석에서만 실행합니다. 정책에는 저장되지 않습니다."
        )
        self.allow_private = QCheckBox("소유한 사설·Local 대상 허용")
        self.dynamic_sandbox = QCheckBox("Windows Sandbox 동적 실행")
        self.dynamic_sandbox.setToolTip(
            "PE EXE 또는 DLL을 일회성 Windows Sandbox에서 실행하고 제한된 행위 Telemetry를 수집합니다."
        )
        self.dynamic_vm_agent = QCheckBox("VM Agent·ETW 격리 동적 실행")
        self.dynamic_vm_agent.setToolTip(
            "측정된 Adapter와 깨끗한 VM Snapshot의 Agent를 통해 File Read/Write·Thread·Handle ETW를 수집합니다."
        )
        self.approve_dynamic_execution = QCheckBox("격리 대상 실행 승인")
        self.approve_dynamic_execution.setToolTip(
            "선택한 파일이 선택한 격리 백엔드 안에서 실제 실행되는 것을 별도로 승인합니다."
        )
        self.dynamic_anti_debug = QCheckBox(
            "Guest 동적 Anti-Debug 관찰"
        )
        self.dynamic_anti_debug.setToolTip(
            "VM Agent의 별도 Guest Observer로 Debugger Query·Thread Hide·PEB·"
            "Debug Register·Timing·Exception 후보를 수집합니다."
        )
        self.approve_dynamic_anti_debug = QCheckBox(
            "동적 Anti-Debug Observer 승인"
        )
        self.approve_dynamic_anti_debug.setToolTip(
            "Observer 자체가 Timing과 대상 행위를 바꿀 수 있음을 이해하고 이번 실행에서만 승인합니다."
        )
        self.dynamic_network = QCheckBox("동적 세션 네트워크 허용 (주의)")
        self.dynamic_network.setToolTip(
            "기본 차단된 Sandbox 네트워크를 엽니다. 내부망 노출 가능성이 있어 필요한 경우에만 선택하세요."
        )
        self.dynamic_sysmon = QCheckBox("Sysmon 정밀 추적 (설치된 경우)")
        self.dynamic_sysmon.setToolTip(
            "Standalone Sysmon을 Sandbox 안에서만 설치해 ProcessGuid 기반 프로세스·DLL·파일·레지스트리·DNS 이벤트를 수집합니다."
        )
        self.accept_sysmon_eula = QCheckBox("Microsoft Sysmon EULA 동의")
        self.accept_sysmon_eula.setToolTip(
            "Sysmon 실행 시 -accepteula를 사용하는 데 동의합니다. 호스트에는 설치하지 않습니다."
        )
        self.dynamic_sandbox.toggled.connect(self._sandbox_toggled)
        self.dynamic_vm_agent.toggled.connect(self._vm_agent_toggled)
        self.dynamic_anti_debug.toggled.connect(
            self._dynamic_options_changed
        )
        self.dynamic_sysmon.toggled.connect(self._dynamic_options_changed)
        self.verify_authenticode_offline.toggled.connect(
            self._authenticode_options_changed
        )
        self.check_authenticode_revocation_online.toggled.connect(
            self._authenticode_options_changed
        )
        for widget in (
            self.recommended,
            self.decompile_with_ghidra,
            self.verify_authenticode_offline,
            self.approve_authenticode_trust,
            self.check_authenticode_revocation_online,
            self.approve_authenticode_network,
            self.map_site,
            self.approve_network,
            self.approve_risk,
            self.approve_isolated_execution,
            self.allow_private,
            self.dynamic_sandbox,
            self.dynamic_vm_agent,
            self.approve_dynamic_execution,
            self.dynamic_anti_debug,
            self.approve_dynamic_anti_debug,
            self.dynamic_network,
            self.dynamic_sysmon,
            self.accept_sysmon_eula,
        ):
            quick_layout.addWidget(widget)
        vm_profile_row = QHBoxLayout()
        self.vm_agent_profile_input = QLineEdit()
        self.vm_agent_profile_input.setPlaceholderText(
            "VM Agent profile JSON (Adapter·Snapshot·Agent SHA-256)"
        )
        self.vm_agent_profile_browse = QPushButton("VM Profile…")
        self.vm_agent_profile_browse.clicked.connect(
            self._browse_vm_agent_profile
        )
        vm_profile_row.addWidget(self.vm_agent_profile_input, 1)
        vm_profile_row.addWidget(self.vm_agent_profile_browse)
        quick_layout.addLayout(vm_profile_row)
        self.vm_agent_status_label = QLabel(
            "VM Agent profile을 선택하면 Adapter·Snapshot·ETW 준비 상태를 실행 없이 확인합니다."
        )
        self.vm_agent_status_label.setWordWrap(True)
        self.vm_agent_status_label.setStyleSheet("color: palette(mid);")
        quick_layout.addWidget(self.vm_agent_status_label)
        ghidra_status_row = QHBoxLayout()
        self.ghidra_status_label = QLabel()
        self.ghidra_status_label.setWordWrap(True)
        self.ghidra_status_label.setStyleSheet("color: palette(mid);")
        self.ghidra_connect_button = QPushButton("Ghidra 연결…")
        self.ghidra_connect_button.setToolTip(
            "도구 관리자에서 Ghidra 설치 폴더 또는 analyzeHeadless.bat을 연결합니다."
        )
        self.ghidra_connect_button.clicked.connect(self._open_ghidra_tool_manager)
        ghidra_status_row.addWidget(self.ghidra_status_label, 1)
        ghidra_status_row.addWidget(self.ghidra_connect_button)
        quick_layout.addLayout(ghidra_status_row)
        self._refresh_ghidra_status()
        sandbox_status = detect_windows_sandbox()
        self.sandbox_status_label = QLabel(sandbox_status.message)
        self.sandbox_status_label.setWordWrap(True)
        self.sandbox_status_label.setStyleSheet("color: palette(mid);")
        quick_layout.addWidget(self.sandbox_status_label)
        sysmon_status = detect_sysmon()
        self.sysmon_status_label = QLabel(sysmon_status.message)
        self.sysmon_status_label.setWordWrap(True)
        self.sysmon_status_label.setStyleSheet("color: palette(mid);")
        quick_layout.addWidget(self.sysmon_status_label)
        self.active_status_label = QLabel(
            "능동 검사는 승인만으로 실행되지 않습니다. 선택된 Active 플러그인의 실제 실행 상태를 결과에 표시합니다."
        )
        self.active_status_label.setWordWrap(True)
        self.active_status_label.setStyleSheet("color: palette(mid);")
        quick_layout.addWidget(self.active_status_label)
        layout.addWidget(quick_group)

        limits_group = QGroupBox("분석 한도")
        limits_layout = QFormLayout(limits_group)
        self.max_pages = QSpinBox()
        self.max_pages.setRange(1, 100)
        self.max_pages.setValue(25)
        self.max_depth = QSpinBox()
        self.max_depth.setRange(0, 5)
        self.max_depth.setValue(2)
        limits_layout.addRow("최대 페이지", self.max_pages)
        limits_layout.addRow("최대 깊이", self.max_depth)
        self.dynamic_duration = QSpinBox()
        self.dynamic_duration.setRange(5, 300)
        self.dynamic_duration.setValue(30)
        self.dynamic_duration.setSuffix(" 초")
        limits_layout.addRow("동적 관찰 시간", self.dynamic_duration)
        layout.addWidget(limits_group)

        workspace_group = QGroupBox("사건 작업공간")
        workspace_layout = QVBoxLayout(workspace_group)
        workspace_row = QHBoxLayout()
        self.workspace_input = QLineEdit(str(Path("workspaces")))
        self.workspace_input.textChanged.connect(self._workspace_changed)
        workspace_browse = QPushButton("선택·생성…")
        workspace_browse.clicked.connect(self._browse_workspace)
        workspace_open = QPushButton("폴더 열기")
        workspace_open.clicked.connect(self._open_workspace_folder)
        workspace_row.addWidget(self.workspace_input, 1)
        workspace_row.addWidget(workspace_browse)
        workspace_row.addWidget(workspace_open)
        workspace_layout.addLayout(workspace_row)
        workspace_hint = QLabel(
            "history · runs · dynamic · fuzzing · cases · reports · annotations를 한 사건 폴더 안에 보존합니다."
        )
        workspace_hint.setStyleSheet("color: palette(mid);")
        workspace_hint.setWordWrap(True)
        workspace_layout.addWidget(workspace_hint)
        layout.addWidget(workspace_group)

        run_actions = QHBoxLayout()
        self.run_button = QPushButton("분석 시작")
        self.run_button.setDefault(True)
        self.run_button.clicked.connect(self._start_analysis)
        self.pause_button = QPushButton("일시정지")
        self.pause_button.setEnabled(False)
        self.pause_button.clicked.connect(self._toggle_pause)
        self.cancel_button = QPushButton("분석 정지")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self._cancel_analysis)
        run_actions.addWidget(self.run_button, 1)
        run_actions.addWidget(self.pause_button)
        run_actions.addWidget(self.cancel_button)
        layout.addLayout(run_actions)

        result_actions = QGroupBox("현재 분석 결과")
        result_action_layout = QHBoxLayout(result_actions)
        self.report_button = QPushButton("HTML 보고서…")
        self.report_button.setEnabled(False)
        self.report_button.clicked.connect(self._export_investigation_report)
        self.json_report_button = QPushButton("JSON 근거…")
        self.json_report_button.setEnabled(False)
        self.json_report_button.clicked.connect(self._export_investigation_json)
        self.case_button = QPushButton("사건에 추가…")
        self.case_button.setEnabled(False)
        self.case_button.clicked.connect(self._add_to_case)
        result_action_layout.addWidget(self.report_button)
        result_action_layout.addWidget(self.json_report_button)
        result_action_layout.addWidget(self.case_button)
        layout.addWidget(result_actions)
        layout.addStretch(1)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        scroll.setWidget(panel)
        scroll.setMinimumWidth(250)
        return scroll

    def _build_result_panel(self) -> QWidget:
        self.tabs = _ResultTabs()
        self.summary_view = QTextBrowser()
        self.summary_view.setOpenExternalLinks(False)
        self.tabs.addTab(self.summary_view, "요약")

        self.reverse_panel = QWidget()
        self.reverse_panel.setObjectName("ctfWorkspace")
        reverse_layout = QVBoxLayout(self.reverse_panel)
        reverse_layout.setContentsMargins(6, 6, 6, 6)
        reverse_layout.setSpacing(6)
        reverse_status_row = QHBoxLayout()
        self.reverse_decompiler_badge = QLabel("Ghidra: 분석 전")
        self.reverse_decompiler_badge.setStyleSheet(
            "padding: 4px 8px; border-radius: 4px; "
            "background: #6b7280; color: white; font-weight: 600;"
        )
        self.reverse_summary = QLabel(
            "PE 분석 후 함수 중심으로 의사코드 근사·Assembly·XREF를 함께 표시합니다."
        )
        self.reverse_summary.setWordWrap(False)
        self.reverse_summary.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.reverse_summary.setMinimumWidth(0)
        self.ghidra_run_button = QPushButton("Ghidra 실행 기록 열기")
        self.ghidra_run_button.setEnabled(False)
        self.ghidra_run_button.clicked.connect(self._open_ghidra_run)
        self.ctf_focus_button = QPushButton("분석 화면 넓게")
        self.ctf_focus_button.setCheckable(True)
        self.ctf_focus_button.toggled.connect(self._toggle_ctf_focus_mode)
        self.ctf_layout_reset_button = QPushButton("비율 초기화")
        self.ctf_layout_reset_button.setToolTip(
            "왼쪽 탐색기와 위·아래 코드 영역을 권장 시작 비율로 되돌립니다."
        )
        self.ctf_layout_reset_button.clicked.connect(self._reset_ctf_layout)
        reverse_status_row.addWidget(self.reverse_decompiler_badge)
        reverse_status_row.addWidget(self.reverse_summary, 1)
        reverse_status_row.addWidget(self.ghidra_run_button)
        reverse_status_row.addWidget(self.ctf_layout_reset_button)
        reverse_status_row.addWidget(self.ctf_focus_button)
        reverse_layout.addLayout(reverse_status_row)

        navigation_row = QHBoxLayout()
        self.ctf_back_button = QPushButton("← 뒤로")
        self.ctf_back_button.setToolTip("이전 위치 · Alt+← 또는 의사코드에서 Esc")
        self.ctf_back_button.setEnabled(False)
        self.ctf_back_button.clicked.connect(self._ctf_go_back)
        self.ctf_forward_button = QPushButton("앞으로 →")
        self.ctf_forward_button.setToolTip("다음 위치 · Alt+→")
        self.ctf_forward_button.setEnabled(False)
        self.ctf_forward_button.clicked.connect(self._ctf_go_forward)
        self.ctf_location_label = QLabel(
            "함수·XREF·문자열을 더블클릭해 코드나 파일 위치로 이동합니다."
        )
        self.ctf_location_label.setWordWrap(False)
        self.ctf_location_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.ctf_location_label.setMinimumWidth(0)
        self.ctf_location_label.setObjectName("ctfLocation")
        navigation_row.addWidget(self.ctf_back_button)
        navigation_row.addWidget(self.ctf_forward_button)
        navigation_row.addWidget(self.ctf_location_label, 1)
        self.ctf_code_view = QComboBox()
        self.ctf_code_view.addItem("의사코드", "pseudocode")
        self.ctf_code_view.addItem("분할 보기", "split")
        self.ctf_code_view.addItem("어셈블리 / 도구", "tools")
        self.ctf_code_view.setAccessibleName("함수 보기 방식")
        self.ctf_code_view.setToolTip("F5: 의사코드 · 분할 보기: 어셈블리와 의사코드를 함께 표시")
        navigation_row.addWidget(self.ctf_code_view)
        reverse_layout.addLayout(navigation_row)

        self.ctf_workspace_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.ctf_workspace_splitter.setChildrenCollapsible(False)
        self.ctf_workspace_splitter.setHandleWidth(5)
        self.reverse_browser = QWidget()
        self.reverse_browser.setObjectName("ctfExplorer")
        self.reverse_browser.setMinimumWidth(180)
        reverse_browser_layout = QVBoxLayout(self.reverse_browser)
        reverse_browser_layout.setContentsMargins(0, 0, 2, 0)
        reverse_browser_layout.setSpacing(5)
        explorer_filter_row = QHBoxLayout()
        self.reverse_search = QLineEdit()
        self.reverse_search.setPlaceholderText(
            "함수·문자열·Import·주소를 한 번에 검색"
        )
        self.reverse_search.textChanged.connect(self._filter_ctf_explorer)
        self.reverse_show_noise = QCheckBox("패딩·빈 함수")
        self.reverse_show_noise.setToolTip(
            "decoded_gap, INT3/NOP 패딩, 디코딩 불가 후보를 함수 목록에 포함합니다."
        )
        self.reverse_show_noise.toggled.connect(self._filter_reverse_functions)
        explorer_filter_row.addWidget(self.reverse_search, 1)
        explorer_filter_row.addWidget(self.reverse_show_noise)
        reverse_browser_layout.addLayout(explorer_filter_row)

        self.ctf_explorer_tabs = QTabWidget()
        self.reverse_function_tree = QTreeWidget()
        self.reverse_function_tree.setObjectName("ctfFunctionTree")
        self.reverse_function_tree.setHeaderLabels(
            ["Function", "Address", "Role", "Score", "Pseudo", "Insns", "Calls"]
        )
        self.reverse_function_tree.setAlternatingRowColors(True)
        self.reverse_function_tree.setUniformRowHeights(True)
        self.reverse_function_tree.setSelectionMode(QTreeWidget.SelectionMode.SingleSelection)
        self.reverse_function_tree.setContextMenuPolicy(
            Qt.ContextMenuPolicy.CustomContextMenu
        )
        self.reverse_function_tree.customContextMenuRequested.connect(
            self._show_function_context_menu
        )
        self.reverse_function_tree.itemSelectionChanged.connect(self._show_reverse_function)
        self.reverse_function_tree.itemDoubleClicked.connect(
            self._open_reverse_tree_location
        )
        rename_action = QAction("함수 이름 변경…", self.reverse_function_tree)
        rename_action.setShortcut(QKeySequence("F2"))
        rename_action.setShortcutContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        rename_action.triggered.connect(self._rename_selected_function)
        self.reverse_function_tree.addAction(rename_action)
        for hidden_column in (2, 4, 5, 6):
            self.reverse_function_tree.setColumnHidden(hidden_column, True)
        self.ctf_explorer_tabs.addTab(self.reverse_function_tree, "Functions")

        self.ctf_symbol_table = SymbolTable(4, value_column=2)
        self.ctf_symbol_table.setHorizontalHeaderLabels(
            ["Kind", "Address", "Name / Value", "XREFs"]
        )
        self.ctf_symbol_table.verticalHeader().setDefaultSectionSize(22)
        self.ctf_symbol_table.values_copied.connect(self._show_symbol_copy_status)
        self.ctf_symbol_table.cellDoubleClicked.connect(self._jump_from_ctf_symbol)
        self.ctf_explorer_tabs.addTab(self.ctf_symbol_table, "Strings / Exports")

        self.ctf_import_table = QTableWidget(0, 3)
        self.ctf_import_table.setHorizontalHeaderLabels(
            ["DLL", "Function", "IAT RVA"]
        )
        self.ctf_import_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.ctf_import_table.setAlternatingRowColors(True)
        self.ctf_import_table.verticalHeader().setDefaultSectionSize(22)
        self.ctf_import_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.ctf_import_table.cellDoubleClicked.connect(self._jump_from_ctf_import)
        self.ctf_explorer_tabs.addTab(self.ctf_import_table, "Imports")
        reverse_browser_layout.addWidget(self.ctf_explorer_tabs, 1)
        self.ctf_workspace_splitter.addWidget(self.reverse_browser)

        self.reverse_details = QSplitter(Qt.Orientation.Vertical)
        self.reverse_details.setChildrenCollapsible(False)
        self.reverse_details.setHandleWidth(5)
        self.reverse_details.setMinimumWidth(400)
        pseudo_panel = QWidget()
        pseudo_panel.setObjectName("pseudoPanel")
        pseudo_panel.setMinimumHeight(160)
        pseudo_layout = QVBoxLayout(pseudo_panel)
        pseudo_layout.setContentsMargins(4, 4, 0, 0)
        pseudo_layout.setSpacing(4)
        self.reverse_function_label = QLabel("왼쪽에서 함수를 선택하세요.")
        self.reverse_function_label.setWordWrap(False)
        self.reverse_function_label.setObjectName("ctfFunctionSummary")
        self.reverse_function_label.setStyleSheet(
            "font-weight: 600; padding: 4px 7px; border-left: 3px solid #0284c7;"
        )
        pseudo_layout.addWidget(self.reverse_function_label)
        self.reverse_pseudocode_source = QLabel("의사코드 출처: 분석 전")
        self.reverse_pseudocode_source.setStyleSheet("font-weight: 600;")
        pseudo_layout.addWidget(self.reverse_pseudocode_source)
        self.ctf_string_context = QWidget()
        string_context_layout = QHBoxLayout(self.ctf_string_context)
        string_context_layout.setContentsMargins(0, 0, 0, 0)
        self.ctf_string_context_label = QLabel()
        self.ctf_string_context_label.setTextFormat(Qt.TextFormat.PlainText)
        self.ctf_string_context_label.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        string_context_layout.addWidget(self.ctf_string_context_label, 1)
        self.ctf_string_xref_button = QPushButton("XREF")
        self.ctf_string_xref_button.setToolTip("이 문자열을 참조하는 함수와 위치 보기")
        self.ctf_string_xref_button.clicked.connect(self._show_string_xrefs)
        string_context_layout.addWidget(self.ctf_string_xref_button)
        self.ctf_string_bytes_button = QPushButton("원본 바이트")
        self.ctf_string_bytes_button.clicked.connect(self._show_active_string_bytes)
        string_context_layout.addWidget(self.ctf_string_bytes_button)
        self.ctf_string_context.hide()
        pseudo_layout.addWidget(self.ctf_string_context)
        self.reverse_pseudocode = QTextBrowser()
        self.reverse_pseudocode.setObjectName("codeView")
        self.reverse_pseudocode.setReadOnly(True)
        self.reverse_pseudocode.setOpenLinks(False)
        self.reverse_pseudocode.setOpenExternalLinks(False)
        self.reverse_pseudocode.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        self.reverse_pseudocode.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.reverse_pseudocode.anchorClicked.connect(self._jump_from_pseudocode_link)
        self.reverse_pseudocode.setContextMenuPolicy(
            Qt.ContextMenuPolicy.CustomContextMenu
        )
        self.reverse_pseudocode.customContextMenuRequested.connect(
            self._show_pseudocode_context_menu
        )
        self.reverse_pseudocode.cursorPositionChanged.connect(
            self._sync_pseudocode_cursor_to_assembly
        )
        pseudo_layout.addWidget(self.reverse_pseudocode, 1)
        self.reverse_details.addWidget(pseudo_panel)

        assembly_panel = QWidget()
        assembly_panel.setObjectName("assemblyPanel")
        assembly_layout = QVBoxLayout(assembly_panel)
        assembly_layout.setContentsMargins(0, 0, 0, 0)
        assembly_label = QLabel("Assembly · 더블클릭 이동 · 우클릭 형광 마커")
        assembly_label.setStyleSheet("font-weight: 600;")
        assembly_layout.addWidget(assembly_label)
        self.reverse_assembly_table = QTableWidget(0, 6)
        self.reverse_assembly_table.setObjectName("assemblyView")
        self.reverse_assembly_table.setHorizontalHeaderLabels(
            ["Address", "Bytes", "Mnemonic", "Operands", "Flow", "Target"]
        )
        self.reverse_assembly_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.reverse_assembly_table.setAlternatingRowColors(True)
        self.reverse_assembly_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.reverse_assembly_table.setFont(
            QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        )
        self.reverse_assembly_table.verticalHeader().setVisible(False)
        self.reverse_assembly_table.verticalHeader().setDefaultSectionSize(22)
        self.reverse_assembly_table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.Stretch
        )
        self.reverse_assembly_table.setContextMenuPolicy(
            Qt.ContextMenuPolicy.CustomContextMenu
        )
        self.reverse_assembly_table.customContextMenuRequested.connect(
            self._show_assembly_context_menu
        )
        self.reverse_assembly_table.cellDoubleClicked.connect(
            self._jump_from_reverse_assembly
        )
        self.reverse_assembly_table.cellClicked.connect(
            self._select_reverse_instruction
        )
        assembly_layout.addWidget(self.reverse_assembly_table, 1)
        assembly_panel.setMinimumHeight(120)
        self.ctf_lower_tabs = QTabWidget()
        self.ctf_lower_tabs.addTab(assembly_panel, "Assembly")

        linear_panel = QWidget()
        linear_layout = QVBoxLayout(linear_panel)
        linear_layout.setContentsMargins(0, 0, 0, 0)
        self.ctf_linear_summary = QLabel(
            "전체 디코딩 명령어를 주소 순서로 표시합니다."
        )
        self.ctf_linear_summary.setStyleSheet("font-weight: 600;")
        linear_layout.addWidget(self.ctf_linear_summary)
        self.ctf_linear_disassembly_table = QTableWidget(0, 5)
        self.ctf_linear_disassembly_table.setObjectName("linearAssemblyView")
        self.ctf_linear_disassembly_table.setHorizontalHeaderLabels(
            ["Address", "Bytes", "Mnemonic", "Operands", "Function"]
        )
        self.ctf_linear_disassembly_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.ctf_linear_disassembly_table.setAlternatingRowColors(True)
        self.ctf_linear_disassembly_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.ctf_linear_disassembly_table.setFont(
            QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        )
        self.ctf_linear_disassembly_table.verticalHeader().setVisible(False)
        self.ctf_linear_disassembly_table.verticalHeader().setDefaultSectionSize(22)
        self.ctf_linear_disassembly_table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.Stretch
        )
        self.ctf_linear_disassembly_table.setColumnWidth(0, 150)
        self.ctf_linear_disassembly_table.setColumnWidth(1, 220)
        self.ctf_linear_disassembly_table.setColumnWidth(2, 100)
        self.ctf_linear_disassembly_table.setColumnWidth(4, 210)
        self.ctf_linear_disassembly_table.setContextMenuPolicy(
            Qt.ContextMenuPolicy.CustomContextMenu
        )
        self.ctf_linear_disassembly_table.customContextMenuRequested.connect(
            self._show_linear_assembly_context_menu
        )
        self.ctf_linear_disassembly_table.cellDoubleClicked.connect(
            self._jump_from_ctf_linear_assembly
        )
        linear_layout.addWidget(self.ctf_linear_disassembly_table, 1)
        self.ctf_linear_tab_index = self.ctf_lower_tabs.addTab(
            linear_panel, "전체 코드 / Bytes"
        )

        call_graph_panel = QWidget()
        call_graph_layout = QVBoxLayout(call_graph_panel)
        call_graph_layout.setContentsMargins(0, 0, 0, 0)
        self.ctf_call_graph_summary = QLabel("선택한 함수의 Caller / Callee")
        self.ctf_call_graph_summary.setStyleSheet("font-weight: 600;")
        self.ctf_call_graph_summary.setWordWrap(True)
        self.ctf_call_graph_summary.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        call_graph_layout.addWidget(self.ctf_call_graph_summary)
        self.ctf_call_graph_table = QTableWidget(0, 6)
        self.ctf_call_graph_table.setHorizontalHeaderLabels(
            ["Direction", "Address", "Function", "Call Site", "Kind", "Computed"]
        )
        self._configure_reverse_table(self.ctf_call_graph_table, stretch_column=2)
        self.ctf_call_graph_table.cellDoubleClicked.connect(
            self._jump_from_call_graph
        )
        call_graph_layout.addWidget(self.ctf_call_graph_table, 1)
        path_controls = QHBoxLayout()
        self.ctf_call_path_target = QLineEdit()
        self.ctf_call_path_target.setPlaceholderText("대상 함수 주소 · 예: 0x140001200")
        self.ctf_call_path_depth = QSpinBox()
        self.ctf_call_path_depth.setRange(0, MAX_CALL_PATH_DEPTH)
        self.ctf_call_path_depth.setValue(16)
        self.ctf_call_path_depth.setToolTip("최대 호출 단계 수 · 0은 현재 함수만")
        self.ctf_call_path_button = QPushButton("호출 경로 찾기")
        self.ctf_call_path_button.clicked.connect(self._trace_ctf_call_path)
        self.ctf_call_path_target.returnPressed.connect(self._trace_ctf_call_path)
        path_controls.addWidget(self.ctf_call_path_target, 1)
        path_controls.addWidget(QLabel("최대 단계"))
        path_controls.addWidget(self.ctf_call_path_depth)
        path_controls.addWidget(self.ctf_call_path_button)
        call_graph_layout.addLayout(path_controls)
        self.ctf_call_path_summary = QLabel("선택 함수에서 대상 함수까지 정적 호출 경로")
        self.ctf_call_path_summary.setWordWrap(True)
        call_graph_layout.addWidget(self.ctf_call_path_summary)
        self.ctf_call_path_table = QTableWidget(0, 6)
        self.ctf_call_path_table.setHorizontalHeaderLabels(
            ["단계", "호출 함수", "대표 호출 주소", "대상 함수", "근거", "검토"]
        )
        self._configure_reverse_table(self.ctf_call_path_table, stretch_column=3)
        self.ctf_call_path_table.cellDoubleClicked.connect(self._jump_from_call_path)
        call_graph_layout.addWidget(self.ctf_call_path_table, 1)
        self.ctf_call_graph_tab_index = self.ctf_lower_tabs.addTab(
            call_graph_panel, "Call Graph"
        )

        variable_panel = QWidget()
        variable_layout = QVBoxLayout(variable_panel)
        variable_layout.setContentsMargins(0, 0, 0, 0)
        self.ctf_stack_summary = QLabel("Ghidra Stack Frame / Variables")
        self.ctf_stack_summary.setWordWrap(True)
        self.ctf_stack_summary.setStyleSheet("font-weight: 600;")
        variable_layout.addWidget(self.ctf_stack_summary)
        stack_note = QLabel("Ghidra가 복원한 변수와 스택 오프셋입니다. 실행 중 메모리 값은 포함하지 않습니다.")
        stack_note.setWordWrap(True)
        variable_layout.addWidget(stack_note)
        self.ctf_variable_table = QTableWidget(0, 7)
        self.ctf_variable_table.setHorizontalHeaderLabels(
            ["Kind", "Name", "Type", "Storage", "Offset", "Size", "First Use"]
        )
        self._configure_reverse_table(self.ctf_variable_table, stretch_column=3)
        variable_layout.addWidget(self.ctf_variable_table, 1)
        self.ctf_variable_tab_index = self.ctf_lower_tabs.addTab(
            variable_panel, "Stack / Variables"
        )

        data_flow_panel = QWidget()
        data_flow_layout = QVBoxLayout(data_flow_panel)
        data_flow_layout.setContentsMargins(0, 0, 0, 0)
        self.ctf_data_flow_summary = QLabel("선택 주소의 Data Flow")
        self.ctf_data_flow_summary.setWordWrap(True)
        self.ctf_data_flow_summary.setStyleSheet("font-weight: 600;")
        data_flow_layout.addWidget(self.ctf_data_flow_summary)
        self.ctf_data_flow_direction = QComboBox()
        self.ctf_data_flow_direction.addItem("양방향 · 정의와 사용", "both")
        self.ctf_data_flow_direction.addItem("역방향 · 이 값을 만든 연산", "backward")
        self.ctf_data_flow_direction.addItem("순방향 · 이 값을 사용하는 연산", "forward")
        self.ctf_data_flow_direction.currentIndexChanged.connect(
            self._refresh_data_flow_direction
        )
        data_flow_layout.addWidget(self.ctf_data_flow_direction)
        self.ctf_data_flow_table = QTableWidget(0, 7)
        self.ctf_data_flow_table.setHorizontalHeaderLabels(
            ["Address", "P-code", "Output", "Inputs", "Summary", "Constant", "상태"]
        )
        self._configure_reverse_table(self.ctf_data_flow_table, stretch_column=4)
        self.ctf_data_flow_table.cellDoubleClicked.connect(
            self._jump_from_data_flow
        )
        data_flow_layout.addWidget(self.ctf_data_flow_table, 2)
        data_flow_layout.addWidget(QLabel("Branch constraint 후보 · Solver 입력 전 검토 필요"))
        self.ctf_constraint_table = QTableWidget(0, 6)
        self.ctf_constraint_table.setHorizontalHeaderLabels(
            ["Address", "Target", "Expression", "Confidence", "Review", "정적 조건"]
        )
        self._configure_reverse_table(self.ctf_constraint_table, stretch_column=2)
        self.ctf_constraint_table.cellDoubleClicked.connect(
            self._jump_from_constraint
        )
        data_flow_layout.addWidget(self.ctf_constraint_table, 1)
        self.ctf_data_flow_tab_index = self.ctf_lower_tabs.addTab(
            data_flow_panel, "Data Flow"
        )

        hex_panel = QWidget()
        hex_layout = QVBoxLayout(hex_panel)
        hex_layout.setContentsMargins(0, 0, 0, 0)
        hex_controls = QHBoxLayout()
        self.ctf_hex_address = QLineEdit()
        self.ctf_hex_address.setPlaceholderText("주소 · 예: va:0x140001000 / file:0x200")
        self.ctf_hex_address.setToolTip("va:, rva:, file:로 주소 종류를 지정할 수 있습니다.")
        self.ctf_hex_go_button = QPushButton("이동")
        self.ctf_hex_go_button.clicked.connect(self._go_to_hex_address)
        self.ctf_hex_address.returnPressed.connect(self._go_to_hex_address)
        hex_controls.addWidget(QLabel("Address"))
        hex_controls.addWidget(self.ctf_hex_address, 1)
        hex_controls.addWidget(self.ctf_hex_go_button)
        hex_layout.addLayout(hex_controls)
        self.ctf_hex_summary = QLabel("파일 바이트를 읽기 전용으로 표시합니다.")
        self.ctf_hex_summary.setTextFormat(Qt.TextFormat.PlainText)
        self.ctf_hex_summary.setWordWrap(True)
        self.ctf_hex_summary.setStyleSheet("font-weight: 600;")
        hex_layout.addWidget(self.ctf_hex_summary)
        self.ctf_hex_table = QTableWidget(0, 7)
        self.ctf_hex_table.setHorizontalHeaderLabels(
            ["File Offset", "RVA", "VA", "Section", "Hex", "ASCII", "Interpretation"]
        )
        self._configure_reverse_table(self.ctf_hex_table, stretch_column=4)
        self.ctf_hex_table.setFont(
            QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        )
        self.ctf_hex_table.cellDoubleClicked.connect(self._jump_from_hex_data)
        hex_layout.addWidget(self.ctf_hex_table, 1)
        self.ctf_hex_tab_index = self.ctf_lower_tabs.addTab(hex_panel, "Hex / Data")

        runtime_panel = QWidget()
        runtime_layout = QVBoxLayout(runtime_panel)
        runtime_layout.setContentsMargins(0, 0, 0, 0)
        self.ctf_runtime_summary = QLabel("격리 실행 결과가 있으면 정적 함수에 겹쳐 표시합니다.")
        self.ctf_runtime_summary.setWordWrap(True)
        self.ctf_runtime_summary.setStyleSheet("font-weight: 600;")
        runtime_layout.addWidget(self.ctf_runtime_summary)
        self.ctf_runtime_table = QTableWidget(0, 6)
        self.ctf_runtime_table.setHorizontalHeaderLabels(
            ["Event", "Time", "Action", "API", "Static Address", "Mapping Reason"]
        )
        self._configure_reverse_table(self.ctf_runtime_table, stretch_column=3)
        self.ctf_runtime_table.cellDoubleClicked.connect(
            self._jump_from_runtime_overlay
        )
        runtime_layout.addWidget(self.ctf_runtime_table, 1)
        self.ctf_runtime_tab_index = self.ctf_lower_tabs.addTab(
            runtime_panel, "Runtime Overlay"
        )

        diff_panel = QWidget()
        diff_layout = QVBoxLayout(diff_panel)
        diff_layout.setContentsMargins(0, 0, 0, 0)
        diff_controls = QHBoxLayout()
        self.ctf_diff_open_button = QPushButton("이전 분석 JSON 비교…")
        self.ctf_diff_open_button.clicked.connect(self._open_binary_diff)
        self.ctf_diff_summary = QLabel("비교할 TWILIGHT 분석 JSON을 선택하세요.")
        self.ctf_diff_summary.setWordWrap(True)
        diff_controls.addWidget(self.ctf_diff_open_button)
        diff_controls.addWidget(self.ctf_diff_summary, 1)
        diff_layout.addLayout(diff_controls)
        self.ctf_diff_table = QTableWidget(0, 7)
        self.ctf_diff_table.setHorizontalHeaderLabels(
            ["Status", "Before", "After", "Before Name", "After Name", "Similarity", "Δ Insns"]
        )
        self._configure_reverse_table(self.ctf_diff_table, stretch_column=4)
        self.ctf_diff_table.cellDoubleClicked.connect(self._jump_from_binary_diff)
        diff_layout.addWidget(self.ctf_diff_table, 1)
        self.ctf_diff_tab_index = self.ctf_lower_tabs.addTab(
            diff_panel, "Binary Diff"
        )
        self.reverse_details.addWidget(self.ctf_lower_tabs)
        self.reverse_details.setSizes(list(CTF_DETAIL_SIZES))
        self.reverse_details.setStretchFactor(0, 5)
        self.reverse_details.setStretchFactor(1, 4)
        self.reverse_details.splitterMoved.connect(
            self._remember_ctf_detail_ratio
        )
        self.ctf_workspace_splitter.addWidget(self.reverse_details)

        self.ctf_reference_panel = QWidget()
        reference_layout = QVBoxLayout(self.ctf_reference_panel)
        self.reverse_reference_label = QLabel("선택한 함수의 XREF")
        self.reverse_reference_label.setWordWrap(True)
        reference_layout.addWidget(self.reverse_reference_label)
        self.reverse_reference_table = QTableWidget(0, 6)
        self.reverse_reference_table.setHorizontalHeaderLabels(
            ["Source", "Function", "Kind", "Target", "Symbol / Value", "Resolved"]
        )
        self.reverse_reference_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.reverse_reference_table.setAlternatingRowColors(True)
        self.reverse_reference_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.reverse_reference_table.verticalHeader().setVisible(False)
        self.reverse_reference_table.cellDoubleClicked.connect(
            self._jump_from_reverse_reference
        )
        reference_layout.addWidget(self.reverse_reference_table, 1)

        self.ctf_copilot_panel = QGroupBox("Local CTF Copilot · 읽기 전용")
        copilot_layout = QVBoxLayout(self.ctf_copilot_panel)
        copilot_profile_row = QHBoxLayout()
        self.ctf_copilot_provider = QComboBox()
        self.ctf_copilot_provider.addItem("Ollama", "ollama")
        self.ctf_copilot_provider.addItem("llama.cpp", "llama-cpp")
        self.ctf_copilot_provider.currentIndexChanged.connect(
            self._ctf_copilot_provider_changed
        )
        self.ctf_copilot_model = QLineEdit()
        self.ctf_copilot_model.setPlaceholderText("모델 이름 · 예: qwen3.5:4b")
        self.ctf_copilot_base_url = QLineEdit("http://127.0.0.1:11434")
        self.ctf_copilot_base_url.setPlaceholderText("Loopback model server")
        copilot_profile_row.addWidget(QLabel("Runtime"))
        copilot_profile_row.addWidget(self.ctf_copilot_provider)
        copilot_profile_row.addWidget(QLabel("Model"))
        copilot_profile_row.addWidget(self.ctf_copilot_model, 1)
        copilot_layout.addLayout(copilot_profile_row)
        copilot_endpoint_row = QHBoxLayout()
        copilot_endpoint_row.addWidget(QLabel("Loopback"))
        copilot_endpoint_row.addWidget(self.ctf_copilot_base_url, 1)
        copilot_layout.addLayout(copilot_endpoint_row)

        self.ctf_copilot_status = QLabel(
            "분석 결과와 이미 실행 중인 로컬 모델이 필요합니다. 자동 시작·다운로드 없음."
        )
        self.ctf_copilot_status.setWordWrap(True)
        self.ctf_copilot_status.setStyleSheet("color: palette(mid);")
        copilot_layout.addWidget(self.ctf_copilot_status)

        self.ctf_copilot_tabs = QTabWidget()
        copilot_chat_tab = QWidget()
        copilot_chat_layout = QVBoxLayout(copilot_chat_tab)
        self.ctf_copilot_output = QTextBrowser()
        self.ctf_copilot_output.setOpenLinks(False)
        self.ctf_copilot_output.setOpenExternalLinks(False)
        self.ctf_copilot_output.anchorClicked.connect(
            self._open_ctf_copilot_address
        )
        self.ctf_copilot_output.setHtml(
            "<p>문자열이나 함수에 대해 질문하면 Copilot이 읽기 전용 도구로 "
            "근거를 찾습니다. 답변의 주소를 누르면 코드 위치로 이동합니다.</p>"
        )
        copilot_chat_layout.addWidget(self.ctf_copilot_output, 1)

        self.ctf_copilot_question = QPlainTextEdit()
        self.ctf_copilot_question.setPlaceholderText(
            "예: Correct 문자열을 참조하는 검증 함수와 비교 조건을 근거 주소와 함께 찾아줘"
        )
        self.ctf_copilot_question.setMaximumHeight(84)
        self.ctf_copilot_question.setEnabled(False)
        copilot_chat_layout.addWidget(QLabel("질문"))
        copilot_chat_layout.addWidget(self.ctf_copilot_question)
        self.ctf_solver_request = QCheckBox("근거 기반 Python/Z3 Solver 초안도 요청")
        self.ctf_solver_request.setEnabled(False)
        self.ctf_solver_request.setToolTip(
            "초안만 생성합니다. 검토·별도 1회 승인이 없으면 실행되지 않습니다."
        )
        copilot_chat_layout.addWidget(self.ctf_solver_request)
        self.ctf_copilot_ask_button = QPushButton("Copilot에 묻기")
        self.ctf_copilot_ask_button.setEnabled(False)
        self.ctf_copilot_ask_button.clicked.connect(self._start_ctf_copilot)
        copilot_chat_layout.addWidget(self.ctf_copilot_ask_button)
        self.ctf_attempt_save_button = QPushButton("Agent Attempt 기록 저장")
        self.ctf_attempt_save_button.setEnabled(False)
        self.ctf_attempt_save_button.setToolTip(
            "질문 원문과 도구 원문은 제외하고 digest 기반 탐색 기록을 명시적으로 저장합니다."
        )
        self.ctf_attempt_save_button.clicked.connect(self._save_ctf_attempt)
        copilot_chat_layout.addWidget(self.ctf_attempt_save_button)
        self.ctf_copilot_tabs.addTab(copilot_chat_tab, "대화")

        solver_tab = QWidget()
        solver_layout = QVBoxLayout(solver_tab)
        self.ctf_solver_status = QLabel(
            "Solver Draft 없음 · 모델 답변만으로 코드를 실행하지 않습니다."
        )
        self.ctf_solver_status.setWordWrap(True)
        self.ctf_solver_status.setStyleSheet("color: palette(mid);")
        solver_layout.addWidget(self.ctf_solver_status)
        self.ctf_solver_code = QPlainTextEdit()
        self.ctf_solver_code.setReadOnly(True)
        self.ctf_solver_code.setPlaceholderText(
            "Copilot이 제안한 Solver Draft 전체 코드가 여기에 표시됩니다."
        )
        solver_layout.addWidget(self.ctf_solver_code, 1)
        self.ctf_solver_approval = QCheckBox(
            "표시된 코드와 SHA-256을 검토했고 이번 1회 실행을 승인"
        )
        self.ctf_solver_approval.setEnabled(False)
        self.ctf_solver_approval.toggled.connect(
            self._ctf_solver_approval_changed
        )
        solver_layout.addWidget(self.ctf_solver_approval)
        self.ctf_solver_run_button = QPushButton("검토한 Solver 1회 실행")
        self.ctf_solver_run_button.setEnabled(False)
        self.ctf_solver_run_button.clicked.connect(self._start_ctf_solver)
        solver_layout.addWidget(self.ctf_solver_run_button)
        self.ctf_solver_output = QTextBrowser()
        self.ctf_solver_output.setOpenLinks(False)
        self.ctf_solver_output.setOpenExternalLinks(False)
        self.ctf_solver_output.setHtml(
            "<p>실행 결과는 별도 제한 프로세스가 종료된 뒤 여기에 표시됩니다.</p>"
        )
        solver_layout.addWidget(self.ctf_solver_output, 1)
        self.ctf_copilot_tabs.addTab(solver_tab, "Solver")
        copilot_layout.addWidget(self.ctf_copilot_tabs, 1)

        self.ctf_context_tabs = self.ctf_lower_tabs
        self.ctf_xref_tab_index = self.ctf_context_tabs.addTab(
            self.ctf_reference_panel, "XREF"
        )
        self.ctf_copilot_scroll = QScrollArea()
        self.ctf_copilot_scroll.setWidgetResizable(True)
        self.ctf_copilot_scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        self.ctf_copilot_scroll.setWidget(self.ctf_copilot_panel)
        self.ctf_copilot_tab_index = self.ctf_context_tabs.addTab(
            self.ctf_copilot_scroll, "Copilot / Solver"
        )
        self.ctf_code_view.currentIndexChanged.connect(self._apply_ctf_code_view)
        self._apply_ctf_code_view()
        for widget, label, shortcut, handler in (
            (self.reverse_panel, "의사코드 보기", "F5", self._show_ctf_pseudocode),
            (self.reverse_panel, "이전 위치", "Alt+Left", self._ctf_go_back),
            (self.reverse_panel, "다음 위치", "Alt+Right", self._ctf_go_forward),
            (self.reverse_pseudocode, "이전 위치", "Esc", self._ctf_go_back),
        ):
            action = QAction(label, widget)
            action.setShortcut(QKeySequence(shortcut))
            action.setShortcutContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            action.triggered.connect(handler)
            widget.addAction(action)
        self.ctf_workspace_splitter.setStretchFactor(0, 1)
        self.ctf_workspace_splitter.setStretchFactor(1, 4)
        self.ctf_workspace_splitter.setSizes(list(CTF_WORKSPACE_SIZES))
        self.ctf_workspace_splitter.splitterMoved.connect(
            self._remember_ctf_explorer_ratio
        )
        reverse_layout.addWidget(self.ctf_workspace_splitter, 1)
        self.tabs.addTab(self.reverse_panel, "CTF Workspace")

        self.surface_graph = QWebEngineView()
        web_settings = self.surface_graph.settings()
        web_settings.setAttribute(QWebEngineSettings.WebAttribute.JavascriptEnabled, True)
        web_settings.setAttribute(
            QWebEngineSettings.WebAttribute.JavascriptCanOpenWindows, False
        )
        web_settings.setAttribute(
            QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls, False
        )
        web_settings.setAttribute(
            QWebEngineSettings.WebAttribute.LocalContentCanAccessFileUrls, False
        )
        self.surface_graph.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)
        self.surface_graph.setHtml(render_surface_map_html(None, nonce="initial"))
        self.tabs.addTab(self.surface_graph, "Attack Graph")

        self.surface_tree = QTreeWidget()
        self.surface_tree.setHeaderLabels(["Endpoint", "Method", "Status", "상태", "위험도"])
        self.surface_tree.setAlternatingRowColors(True)
        self.tabs.addTab(self.surface_tree, "Site Tree")

        self.findings_table = QTableWidget(0, 6)
        self.findings_table.setHorizontalHeaderLabels(
            ["Severity", "CVSS", "Endpoint", "발견 사항", "신뢰도", "출처"]
        )
        self.findings_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.findings_table.setAlternatingRowColors(True)
        self.findings_table.horizontalHeader().setStretchLastSection(True)
        self.tabs.addTab(self.findings_table, "취약 후보")

        self.disassembly_panel = QWidget()
        disassembly_layout = QVBoxLayout(self.disassembly_panel)
        self.disassembly_label = QLabel("PE 파일 분석 후 Entry Point 주변 코드를 표시합니다.")
        disassembly_layout.addWidget(self.disassembly_label)
        self.disassembly_table = QTableWidget(0, 6)
        self.disassembly_table.setHorizontalHeaderLabels(
            ["Address", "Bytes", "Mnemonic", "Operands", "Flow", "Target"]
        )
        self.disassembly_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.disassembly_table.setAlternatingRowColors(True)
        self.disassembly_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.disassembly_table.cellDoubleClicked.connect(
            self._jump_from_flat_disassembly
        )
        disassembly_layout.addWidget(self.disassembly_table, 1)
        self.tabs.addTab(self.disassembly_panel, "Disassembly")

        anti_panel = QWidget()
        anti_layout = QVBoxLayout(anti_panel)
        self.anti_debug_label = QLabel("정적 안티 디버깅 지표를 분석한 뒤 표시합니다.")
        anti_layout.addWidget(self.anti_debug_label)
        anti_splitter = QSplitter(Qt.Orientation.Vertical)
        self.anti_debug_table = QTableWidget(0, 5)
        self.anti_debug_table.setHorizontalHeaderLabels(
            ["Confidence", "Category", "Technique", "Evidence", "Interpretation"]
        )
        self.anti_debug_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.anti_debug_table.setAlternatingRowColors(True)
        self.import_table = QTableWidget(0, 4)
        self.import_table.setHorizontalHeaderLabels(["DLL", "Function", "Ordinal", "IAT RVA"])
        self.import_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.import_table.setAlternatingRowColors(True)
        anti_splitter.addWidget(self.anti_debug_table)
        anti_splitter.addWidget(self.import_table)
        anti_splitter.setSizes([420, 220])
        anti_layout.addWidget(anti_splitter, 1)
        self.tabs.addTab(anti_panel, "Anti-Debug")

        flow_tabs = QTabWidget()
        self.flow_tabs = flow_tabs
        flow_graph_panel = QWidget()
        flow_graph_layout = QVBoxLayout(flow_graph_panel)
        flow_scope_row = QHBoxLayout()
        flow_scope_row.addWidget(QLabel("함수 CFG 범위"))
        self.flow_function_selector = QComboBox()
        self.flow_function_selector.setMinimumWidth(360)
        self.flow_function_selector.addItem(
            "분석 후 디코딩된 함수 범위를 선택할 수 있습니다.",
            None,
        )
        self.flow_function_selector.currentIndexChanged.connect(
            self._flow_scope_changed
        )
        flow_scope_row.addWidget(self.flow_function_selector, 1)
        self.flow_scope_summary = QLabel(
            "함수를 선택하면 해당 범위의 연결된 Basic Block만 표시합니다."
        )
        self.flow_scope_summary.setWordWrap(True)
        flow_scope_row.addWidget(self.flow_scope_summary, 2)
        flow_graph_layout.addLayout(flow_scope_row)
        self.code_flow_graph = QWebEngineView()
        self._code_flow_page = _CodeFlowPage(self.code_flow_graph)
        self._code_flow_page.address_activated.connect(
            self._open_code_flow_address,
            Qt.ConnectionType.QueuedConnection,
        )
        self.code_flow_graph.setPage(self._code_flow_page)
        flow_settings = self.code_flow_graph.settings()
        flow_settings.setAttribute(QWebEngineSettings.WebAttribute.JavascriptEnabled, True)
        flow_settings.setAttribute(
            QWebEngineSettings.WebAttribute.JavascriptCanOpenWindows, False
        )
        flow_settings.setAttribute(
            QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls, False
        )
        flow_settings.setAttribute(
            QWebEngineSettings.WebAttribute.LocalContentCanAccessFileUrls, False
        )
        self.code_flow_graph.setContextMenuPolicy(Qt.ContextMenuPolicy.NoContextMenu)
        self.code_flow_graph.setHtml(render_code_flow_html(None, nonce="initial-flow"))
        flow_graph_layout.addWidget(self.code_flow_graph, 1)
        self.function_table = QTableWidget(0, 8)
        self.function_table.setHorizontalHeaderLabels(
            ["Name", "Recommended", "Role", "Start", "End", "Role Confidence", "Boundary Confidence", "Sources"]
        )
        self.block_table = QTableWidget(0, 5)
        self.block_table.setHorizontalHeaderLabels(
            ["Block", "Start", "End", "Instructions", "Terminator"]
        )
        self.edge_table = QTableWidget(0, 6)
        self.edge_table.setHorizontalHeaderLabels(
            ["Source", "Target", "Kind", "Scope", "Source Function", "Target Function"]
        )
        self.call_xref_table = QTableWidget(0, 6)
        self.call_xref_table.setHorizontalHeaderLabels(
            ["Call Site", "Target", "Target Kind", "Code Target", "Source Function", "Target Function"]
        )
        api_hash_panel = QWidget()
        api_hash_layout = QVBoxLayout(api_hash_panel)
        self.api_hash_summary = QLabel(
            "함수별 Hash Loop·Resolver 근거가 있는 상수만 고정 내장 API 사전과 대조합니다."
        )
        self.api_hash_summary.setWordWrap(True)
        api_hash_layout.addWidget(self.api_hash_summary)
        api_hash_filters = QHBoxLayout()
        self.api_hash_search = QLineEdit()
        self.api_hash_search.setPlaceholderText(
            "상수·Algorithm·API 후보·Instruction 검색"
        )
        self.api_hash_algorithm = QComboBox()
        self.api_hash_algorithm.addItem("all")
        self.api_hash_confidence = QComboBox()
        self.api_hash_confidence.addItems(["all", "high", "medium", "low"])
        api_hash_filters.addWidget(self.api_hash_search, 1)
        api_hash_filters.addWidget(self.api_hash_algorithm)
        api_hash_filters.addWidget(self.api_hash_confidence)
        api_hash_layout.addLayout(api_hash_filters)
        self.api_hash_table = QTableWidget(0, 8)
        self.api_hash_table.setHorizontalHeaderLabels(
            [
                "Address",
                "Function",
                "Constant",
                "Algorithm",
                "API Candidates",
                "Confidence",
                "Evidence",
                "Instruction",
            ]
        )
        api_hash_layout.addWidget(self.api_hash_table, 1)
        self.api_hash_search.textChanged.connect(
            self._filter_api_hash_rows
        )
        self.api_hash_algorithm.currentTextChanged.connect(
            self._filter_api_hash_rows
        )
        self.api_hash_confidence.currentTextChanged.connect(
            self._filter_api_hash_rows
        )
        self.api_hash_table.cellDoubleClicked.connect(
            self._jump_from_api_hash
        )
        for table in (
            self.function_table,
            self.block_table,
            self.edge_table,
            self.call_xref_table,
            self.api_hash_table,
        ):
            table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            table.setAlternatingRowColors(True)
        self.function_table.cellClicked.connect(self._select_flow_from_function)
        self.function_table.cellDoubleClicked.connect(self._open_reverse_from_function)
        self.block_table.cellDoubleClicked.connect(self._jump_from_cfg_block)
        self.edge_table.cellDoubleClicked.connect(self._jump_from_cfg_edge)
        self.call_xref_table.cellDoubleClicked.connect(self._jump_from_call_xref)
        flow_tabs.addTab(flow_graph_panel, "Graph")
        flow_tabs.addTab(self.function_table, "Functions")
        flow_tabs.addTab(self.block_table, "Basic Blocks")
        flow_tabs.addTab(self.edge_table, "CFG Edges")
        flow_tabs.addTab(self.call_xref_table, "Call XREF")
        flow_tabs.addTab(api_hash_panel, "API Hash")
        self.tabs.addTab(flow_tabs, "Code Flow")

        self.xref_table = QTableWidget(0, 5)
        self.xref_table.setHorizontalHeaderLabels(
            ["Source", "Target", "Kind", "Symbol", "Resolved"]
        )
        self.xref_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.xref_table.setAlternatingRowColors(True)
        self.xref_table.cellDoubleClicked.connect(self._jump_from_xref)
        self.tabs.addTab(self.xref_table, "XREF Index")

        self.review_table = QTableWidget(0, 10)
        self.review_table.setHorizontalHeaderLabels(
            [
                "Score",
                "Risk",
                "Source",
                "Reference",
                "Function",
                "Block",
                "Category",
                "Value",
                "Reason",
                "Uncertainty",
            ]
        )
        self.review_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.review_table.setAlternatingRowColors(True)
        self.review_table.cellDoubleClicked.connect(self._jump_from_review)
        self.review_table.cellClicked.connect(self._highlight_review_block)
        review_panel = QWidget()
        review_layout = QVBoxLayout(review_panel)
        review_filters = QHBoxLayout()
        self.review_search = QLineEdit()
        self.review_search.setPlaceholderText("주소·문자열·설명 검색")
        self.review_risk = QComboBox()
        self.review_risk.addItems(["all", "high", "medium", "low"])
        self.review_category = QComboBox()
        self.review_category.addItem("all")
        for widget in (self.review_search, self.review_risk, self.review_category):
            review_filters.addWidget(widget)
        self.review_search.textChanged.connect(self._filter_review_rows)
        self.review_risk.currentTextChanged.connect(self._filter_review_rows)
        self.review_category.currentTextChanged.connect(self._filter_review_rows)
        review_layout.addLayout(review_filters)
        self.review_summary = QLabel("표시 0/0 · Review Queue가 비어 있습니다.")
        self.review_summary.setWordWrap(True)
        review_layout.addWidget(self.review_summary)
        review_layout.addWidget(self.review_table, 1)
        self.tabs.addTab(review_panel, "Review Queue")

        self.symbol_table = SymbolTable(10, value_column=2)
        self.symbol_table.setHorizontalHeaderLabels(
            [
                "Address",
                "Kind",
                "Name / Value",
                "Encoding",
                "Category",
                "Risk",
                "XREFs",
                "Detail",
                "Interpretation",
                "Uncertainty",
            ]
        )
        self.symbol_table.values_copied.connect(self._show_symbol_copy_status)
        self.symbol_table.cellDoubleClicked.connect(self._jump_from_symbol)
        symbol_panel = QWidget()
        symbol_layout = QVBoxLayout(symbol_panel)
        symbol_filters = QHBoxLayout()
        self.symbol_search = QLineEdit()
        self.symbol_search.setPlaceholderText("Symbol·문자열·해석 검색")
        self.symbol_kind = QComboBox()
        self.symbol_kind.addItems(["all", "export", "string"])
        self.symbol_encoding = QComboBox()
        self.symbol_encoding.addItems(["all", "ascii", "utf-16le"])
        self.symbol_category = QComboBox()
        self.symbol_category.addItem("all")
        self.symbol_risk = QComboBox()
        self.symbol_risk.addItems(["all", "high", "medium", "low"])
        self.symbol_reference = QComboBox()
        self.symbol_reference.addItems(
            ["all", "referenced", "unreferenced"]
        )
        symbol_filters.addWidget(self.symbol_search, 1)
        symbol_filters.addWidget(self.symbol_kind)
        symbol_filters.addWidget(self.symbol_encoding)
        symbol_filters.addWidget(self.symbol_category)
        symbol_filters.addWidget(self.symbol_risk)
        symbol_filters.addWidget(self.symbol_reference)
        self.symbol_search.textChanged.connect(self._filter_symbol_rows)
        self.symbol_kind.currentTextChanged.connect(self._filter_symbol_rows)
        self.symbol_encoding.currentTextChanged.connect(
            self._filter_symbol_rows
        )
        self.symbol_category.currentTextChanged.connect(
            self._filter_symbol_rows
        )
        self.symbol_risk.currentTextChanged.connect(self._filter_symbol_rows)
        self.symbol_reference.currentTextChanged.connect(
            self._filter_symbol_rows
        )
        symbol_layout.addLayout(symbol_filters)
        symbol_layout.addWidget(self.symbol_table, 1)
        self.tabs.addTab(symbol_panel, "Symbols")

        pe_metadata_panel = QWidget()
        pe_metadata_layout = QVBoxLayout(pe_metadata_panel)
        self.pe_metadata_summary = QLabel(
            "PE 파일을 선택하면 Resource·Rich·Debug·Certificate 구조를 실행 없이 분석합니다."
        )
        self.pe_metadata_summary.setWordWrap(True)
        pe_metadata_layout.addWidget(self.pe_metadata_summary)
        pe_metadata_tabs = QTabWidget()
        self.pe_resource_table = QTableWidget(0, 10)
        self.pe_resource_table.setHorizontalHeaderLabels(
            [
                "#", "Path", "Type", "Name", "Language", "RVA", "Size",
                "Code page", "Marker", "SHA-256",
            ]
        )
        self.pe_debug_table = QTableWidget(0, 11)
        self.pe_debug_table.setHorizontalHeaderLabels(
            [
                "#", "Type", "Timestamp UTC", "Version", "Size", "CodeView",
                "PDB file", "Path redacted", "GUID", "Age", "SHA-256",
            ]
        )
        self.pe_rich_table = QTableWidget(0, 4)
        self.pe_rich_table.setHorizontalHeaderLabels(
            ["#", "Product ID", "Build", "Uses"]
        )
        self.pe_certificate_table = QTableWidget(0, 7)
        self.pe_certificate_table.setHorizontalHeaderLabels(
            [
                "#", "File offset", "Length", "Revision", "Type",
                "Payload size", "Payload SHA-256",
            ]
        )
        self.pe_authenticode_table = QTableWidget(0, 25)
        self.pe_authenticode_table.setHorizontalHeaderLabels(
            [
                "Status", "Trusted", "Signature", "Chain", "Revocation",
                "Source", "Catalog lookup", "Catalog algorithm",
                "Catalog member tag", "Catalog candidates", "Selected catalog",
                "Catalog inventory complete", "Adapter", "Status code", "Policy SHA-256",
                "Signer certificate SHA-256", "Certificate bytes",
                "Signer subject", "Timestamp", "Timestamp signers",
                "Timestamp certificate SHA-256", "Timestamp subject",
                "Total signatures", "Secondary signatures",
                "All indices verified",
            ]
        )
        self.pe_metadata_review_table = QTableWidget(0, 10)
        self.pe_metadata_review_table.setHorizontalHeaderLabels(
            [
                "Severity", "Confidence", "Title", "Resources", "Debug",
                "Certificates", "Fact", "Interpretation", "Uncertainty", "ID",
            ]
        )
        for table in (
            self.pe_resource_table,
            self.pe_debug_table,
            self.pe_rich_table,
            self.pe_certificate_table,
            self.pe_authenticode_table,
            self.pe_metadata_review_table,
        ):
            table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            table.setAlternatingRowColors(True)
        pe_metadata_tabs.addTab(self.pe_resource_table, "Resources")
        pe_metadata_tabs.addTab(self.pe_debug_table, "Debug Directory")
        pe_metadata_tabs.addTab(self.pe_rich_table, "Rich Header")
        pe_metadata_tabs.addTab(self.pe_certificate_table, "Certificates")
        pe_metadata_tabs.addTab(
            self.pe_authenticode_table,
            "Authenticode Trust",
        )
        pe_metadata_tabs.addTab(
            self.pe_metadata_review_table,
            "Review Candidates",
        )
        pe_metadata_layout.addWidget(pe_metadata_tabs, 1)
        self.tabs.addTab(pe_metadata_panel, "PE Provenance")
        self.pe_check_page = PeCheckPage(self.target_input.text)
        self.tabs.addTab(self.pe_check_page, "PE 구조 검사")
        self.binary_layout_page = BinaryLayoutPage()
        self.tabs.addTab(self.binary_layout_page, "ELF·Mach-O 구조")
        self.yara_page = YaraScanPage(self.target_input.text)
        self.tabs.addTab(self.yara_page, "YARA-X")

        packet_tabs = QTabWidget()
        self.packet_flow_table = QTableWidget(0, 7)
        self.packet_flow_table.setHorizontalHeaderLabels(
            ["Protocol", "Source", "SPort", "Destination", "DPort", "Packets", "Bytes"]
        )
        self.packet_dns_table = QTableWidget(0, 4)
        self.packet_dns_table.setHorizontalHeaderLabels(["Source", "Destination", "Query", "Type"])
        self.packet_http_table = QTableWidget(0, 5)
        self.packet_http_table.setHorizontalHeaderLabels(["Source", "Destination", "Method", "Host", "Path"])
        self.packet_tls_table = QTableWidget(0, 11)
        self.packet_tls_table.setHorizontalHeaderLabels(
            ["Source", "Destination", "SNI", "Legacy", "Supported", "Ciphers", "Extensions", "JA3", "JA3 Hash", "JA4", "JA4 Raw"]
        )
        self.packet_tls_server_table = QTableWidget(0, 6)
        self.packet_tls_server_table.setHorizontalHeaderLabels(
            ["Source", "Destination", "Legacy", "Selected Version", "Selected Cipher", "Extensions"]
        )
        self.packet_certificate_table = QTableWidget(0, 5)
        self.packet_certificate_table.setHorizontalHeaderLabels(
            ["Source", "Destination", "Index", "DER Bytes", "SHA-256"]
        )
        self.packet_review_table = QTableWidget(0, 7)
        self.packet_review_table.setHorizontalHeaderLabels(
            ["Risk", "Category", "Source", "Destination", "Value", "Reason", "Uncertainty"]
        )
        self.packet_timeline_table = QTableWidget(0, 8)
        self.packet_timeline_table.setHorizontalHeaderLabels(
            ["Relative ms", "Timestamp ns", "Packet", "Category", "Source", "Destination", "Summary", "Details"]
        )
        self.packet_correlation_table = QTableWidget(0, 14)
        self.packet_correlation_table.setHorizontalHeaderLabels(
            ["Risk", "Score", "Reasons", "Confidence", "Protocol", "Source", "SPort", "Destination", "DPort", "Domains", "Events", "Sources", "Alerts", "Conflicts"]
        )
        self.packet_drilldown_table = QTableWidget(0, 10)
        self.packet_drilldown_table.setHorizontalHeaderLabels(
            ["Timestamp", "Tool", "Event", "Source", "SPort", "Destination", "DPort", "Domain", "Alert", "Severity"]
        )
        for table in (self.packet_flow_table, self.packet_dns_table, self.packet_http_table,
                      self.packet_tls_table, self.packet_tls_server_table,
                      self.packet_certificate_table, self.packet_review_table, self.packet_timeline_table,
                      self.packet_correlation_table, self.packet_drilldown_table):
            table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            table.setAlternatingRowColors(True)
        packet_tabs.addTab(self.packet_flow_table, "Flows")
        packet_tabs.addTab(self.packet_dns_table, "DNS")
        packet_tabs.addTab(self.packet_http_table, "HTTP")
        packet_tabs.addTab(self.packet_tls_table, "TLS")
        packet_tabs.addTab(self.packet_tls_server_table, "TLS Server")
        packet_tabs.addTab(self.packet_certificate_table, "Certificates")
        packet_tabs.addTab(self.packet_review_table, "Review Queue")
        packet_tabs.addTab(self.packet_timeline_table, "Timeline")
        packet_tabs.addTab(self.packet_correlation_table, "Correlated Evidence")
        packet_tabs.addTab(self.packet_drilldown_table, "Evidence Drill-down")
        self.packet_correlation_table.currentCellChanged.connect(self._show_network_drilldown)
        self.tabs.addTab(packet_tabs, "Packet Analysis")

        har_panel = QWidget()
        har_layout = QVBoxLayout(har_panel)
        self.har_summary = QLabel(
            "HAR 파일을 선택하면 네트워크 재전송 없이 Request·Response 흐름을 분석합니다."
        )
        self.har_summary.setWordWrap(True)
        har_layout.addWidget(self.har_summary)
        har_tabs = QTabWidget()
        self.har_request_table = QTableWidget(0, 12)
        self.har_request_table.setHorizontalHeaderLabels(
            [
                "#", "Started", "Method", "URL (values redacted)", "Status", "MIME",
                "Duration ms", "Request bytes", "Response bytes", "Sensitive markers",
                "Missing security headers", "Cookie issues",
            ]
        )
        self.har_redirect_table = QTableWidget(0, 6)
        self.har_redirect_table.setHorizontalHeaderLabels(
            ["Source #", "Target #", "Status", "Source", "Target", "Cross-origin"]
        )
        self.har_review_table = QTableWidget(0, 8)
        self.har_review_table.setHorizontalHeaderLabels(
            [
                "Severity", "Confidence", "Title", "Entries", "Fact",
                "Interpretation", "Uncertainty", "ID",
            ]
        )
        for table in (
            self.har_request_table,
            self.har_redirect_table,
            self.har_review_table,
        ):
            table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            table.setAlternatingRowColors(True)
        har_tabs.addTab(self.har_request_table, "Request·Response")
        har_tabs.addTab(self.har_redirect_table, "Redirects")
        har_tabs.addTab(self.har_review_table, "Review Candidates")
        har_layout.addWidget(har_tabs, 1)
        self.tabs.addTab(har_panel, "HAR Analysis")

        self.bounty_page = BountyPage()
        self.tabs.addTab(self.bounty_page, "버그바운티 범위·JS")

        api_panel = QWidget()
        api_layout = QVBoxLayout(api_panel)
        self.openapi_summary = QLabel(
            "OpenAPI·Swagger 파일을 선택하면 Endpoint·인증·입력·응답 계약을 오프라인 분석합니다."
        )
        self.openapi_summary.setWordWrap(True)
        api_layout.addWidget(self.openapi_summary)
        api_tabs = QTabWidget()
        self.openapi_operation_table = QTableWidget(0, 13)
        self.openapi_operation_table.setHorizontalHeaderLabels(
            [
                "#", "Method", "Path", "Operation ID", "Security", "Schemes",
                "Servers", "Parameters", "Request content", "Responses",
                "Response content", "Path contract issues", "Tags",
            ]
        )
        self.openapi_security_table = QTableWidget(0, 6)
        self.openapi_security_table.setHorizontalHeaderLabels(
            ["Name", "Type", "Scheme", "Location", "Parameter", "OAuth flows"]
        )
        self.openapi_review_table = QTableWidget(0, 8)
        self.openapi_review_table.setHorizontalHeaderLabels(
            [
                "Severity", "Confidence", "Title", "Operations", "Fact",
                "Interpretation", "Uncertainty", "ID",
            ]
        )
        for table in (
            self.openapi_operation_table,
            self.openapi_security_table,
            self.openapi_review_table,
        ):
            table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            table.setAlternatingRowColors(True)
        api_tabs.addTab(self.openapi_operation_table, "Operations")
        api_tabs.addTab(self.openapi_security_table, "Security Schemes")
        api_tabs.addTab(self.openapi_review_table, "Review Candidates")
        api_layout.addWidget(api_tabs, 1)
        self.tabs.addTab(api_panel, "API Contract")

        graphql_panel = QWidget()
        graphql_layout = QVBoxLayout(graphql_panel)
        self.graphql_summary = QLabel(
            "GraphQL SDL·Operation 파일을 선택하면 Schema·Field·Variable·Directive 계약을 오프라인 분석합니다."
        )
        self.graphql_summary.setWordWrap(True)
        graphql_layout.addWidget(self.graphql_summary)
        graphql_tabs = QTabWidget()
        self.graphql_operation_table = QTableWidget(0, 11)
        self.graphql_operation_table.setHorizontalHeaderLabels(
            [
                "#", "Kind", "Name", "Anonymous", "Variables", "Directives",
                "Top-level fields", "Introspection", "Literal args",
                "Sensitive literal args", "Variable defaults",
            ]
        )
        self.graphql_field_table = QTableWidget(0, 10)
        self.graphql_field_table.setHorizontalHeaderLabels(
            [
                "Coordinate", "Root", "Type", "Arguments", "Directives",
                "Auth heuristic", "Sensitive name", "Deprecated",
                "Has default", "Parent kind",
            ]
        )
        self.graphql_type_table = QTableWidget(0, 6)
        self.graphql_type_table.setHorizontalHeaderLabels(
            [
                "Name", "Kind", "Fields", "Implements·Members",
                "Directives", "Sensitive fields",
            ]
        )
        self.graphql_review_table = QTableWidget(0, 9)
        self.graphql_review_table.setHorizontalHeaderLabels(
            [
                "Severity", "Confidence", "Title", "Operations", "Fields",
                "Fact", "Interpretation", "Uncertainty", "ID",
            ]
        )
        for table in (
            self.graphql_operation_table,
            self.graphql_field_table,
            self.graphql_type_table,
            self.graphql_review_table,
        ):
            table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            table.setAlternatingRowColors(True)
        graphql_tabs.addTab(self.graphql_operation_table, "Operations")
        graphql_tabs.addTab(self.graphql_field_table, "Schema Fields")
        graphql_tabs.addTab(self.graphql_type_table, "Types")
        graphql_tabs.addTab(self.graphql_review_table, "Review Candidates")
        graphql_layout.addWidget(graphql_tabs, 1)
        self.tabs.addTab(graphql_panel, "GraphQL Contract")

        self.case_dashboard_panel = QWidget()
        case_layout = QVBoxLayout(self.case_dashboard_panel)
        case_actions = QHBoxLayout()
        self.open_case_button = QPushButton("기존 사건 파일 열기…")
        self.open_case_button.clicked.connect(self._open_case_dashboard)
        case_actions.addWidget(self.open_case_button)
        self.case_html_report_button = QPushButton("사건 HTML 내보내기…")
        self.case_html_report_button.setEnabled(False)
        self.case_html_report_button.clicked.connect(self._export_case_handoff_html)
        case_actions.addWidget(self.case_html_report_button)
        self.case_json_report_button = QPushButton("사건 JSON 내보내기…")
        self.case_json_report_button.setEnabled(False)
        self.case_json_report_button.clicked.connect(self._export_case_handoff_json)
        case_actions.addWidget(self.case_json_report_button)
        self.case_integrity_button = QPushButton("사건 무결성 검증")
        self.case_integrity_button.setEnabled(False)
        self.case_integrity_button.clicked.connect(self._verify_case_integrity)
        case_actions.addWidget(self.case_integrity_button)
        case_actions.addStretch(1)
        case_layout.addLayout(case_actions)
        self.case_dashboard_summary = QLabel("사건 JSON을 열면 분석 간 변화와 반복 관찰값을 표시합니다.")
        self.case_dashboard_summary.setWordWrap(True)
        case_layout.addWidget(self.case_dashboard_summary)
        self.case_analysis_table = QTableWidget(0, 14)
        self.case_analysis_table.setHorizontalHeaderLabels(
            [
                "#", "Analysis", "Target", "Added", "Risk", "Delta", "Flows",
                "High/Medium", "Domains", "Alerts", "New Domains", "Removed Domains",
                "New Alerts", "Removed Alerts",
            ]
        )
        self.case_analysis_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.case_analysis_table.setAlternatingRowColors(True)
        case_layout.addWidget(self.case_analysis_table, 2)
        observation_tabs = QTabWidget()
        self.case_domain_table = QTableWidget(0, 7)
        self.case_alert_table = QTableWidget(0, 7)
        for table in (self.case_domain_table, self.case_alert_table):
            table.setHorizontalHeaderLabels(
                ["Observation", "Seen", "First", "Last", "Latest", "State", "Analyses"]
            )
            table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            table.setAlternatingRowColors(True)
        observation_tabs.addTab(self.case_domain_table, "Domains")
        observation_tabs.addTab(self.case_alert_table, "Alerts")
        self.case_correlation_table = QTableWidget(0, 7)
        self.case_correlation_table.setHorizontalHeaderLabels(
            ["Strength", "Score", "Analysis A", "Analysis B", "Shared", "Why linked", "Boundary"]
        )
        self.case_correlation_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.case_correlation_table.setAlternatingRowColors(True)
        observation_tabs.addTab(self.case_correlation_table, "Evidence Links")
        self.case_shared_indicator_table = QTableWidget(0, 7)
        self.case_shared_indicator_table.setHorizontalHeaderLabels(
            ["Type", "Indicator", "Weight", "Seen", "Analyses", "Sources", "Standalone link"]
        )
        self.case_shared_indicator_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.case_shared_indicator_table.setAlternatingRowColors(True)
        observation_tabs.addTab(self.case_shared_indicator_table, "Shared Indicators")
        self.case_progression_table = QTableWidget(0, 10)
        self.case_progression_table.setHorizontalHeaderLabels(
            [
                "#", "Analysis", "Added", "Risk Δ", "New", "Not observed",
                "Repeated", "New Links", "Summary", "Boundary",
            ]
        )
        self.case_progression_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.case_progression_table.setAlternatingRowColors(True)
        observation_tabs.addTab(self.case_progression_table, "Progression")
        self.case_change_table = QTableWidget(0, 8)
        self.case_change_table.setHorizontalHeaderLabels(
            [
                "#", "Analysis", "State", "Type", "Indicator", "Sources",
                "First seen", "Compared with",
            ]
        )
        self.case_change_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.case_change_table.setAlternatingRowColors(True)
        observation_tabs.addTab(self.case_change_table, "Indicator Changes")
        self.case_pivot_table = QTableWidget(0, 9)
        self.case_pivot_table.setHorizontalHeaderLabels(
            [
                "Priority", "Score", "Type", "Indicator", "Seen", "Analyses",
                "Sources", "Next check", "Boundary",
            ]
        )
        self.case_pivot_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.case_pivot_table.setAlternatingRowColors(True)
        observation_tabs.addTab(self.case_pivot_table, "Pivot Queue")
        case_integrity_panel = QWidget()
        case_integrity_layout = QVBoxLayout(case_integrity_panel)
        self.case_integrity_summary = QLabel(
            "사건 무결성 검증을 실행하면 원본과 플러그인 산출물의 현재 상태를 표시합니다."
        )
        self.case_integrity_summary.setWordWrap(True)
        case_integrity_layout.addWidget(self.case_integrity_summary)
        self.case_integrity_table = QTableWidget(0, 10)
        self.case_integrity_table.setHorizontalHeaderLabels(
            [
                "Status", "Analysis", "Kind", "Source", "Path",
                "Recorded SHA-256", "Current SHA-256", "Recorded Size",
                "Current Size", "Reason",
            ]
        )
        self.case_integrity_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.case_integrity_table.setAlternatingRowColors(True)
        case_integrity_layout.addWidget(self.case_integrity_table, 1)
        observation_tabs.addTab(case_integrity_panel, "Case Integrity")
        case_layout.addWidget(observation_tabs, 1)
        self.tabs.addTab(self.case_dashboard_panel, "Case Dashboard")

        self.comparison_panel = QWidget()
        comparison_layout = QVBoxLayout(self.comparison_panel)
        self.comparison_summary = QLabel(
            "같은 SHA-256의 파일을 다시 분석하면 직전 완료 이력과 자동 비교합니다."
        )
        self.comparison_summary.setWordWrap(True)
        comparison_layout.addWidget(self.comparison_summary)
        self.comparison_profile = QLabel(
            "Sysmon·Event 출처·Plugin 구성이 다르면 비교 신뢰도를 낮춰 표시합니다."
        )
        self.comparison_profile.setWordWrap(True)
        self.comparison_profile.setStyleSheet("color: palette(mid);")
        comparison_layout.addWidget(self.comparison_profile)
        self.comparison_category_table = QTableWidget(0, 6)
        self.comparison_category_table.setHorizontalHeaderLabels(
            ["영역", "신규", "재관찰 안 됨", "반복", "신규 예시", "재관찰 안 된 예시"]
        )
        self.comparison_category_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.comparison_category_table.setAlternatingRowColors(True)
        comparison_layout.addWidget(self.comparison_category_table, 1)
        self.comparison_priority_table = QTableWidget(0, 5)
        self.comparison_priority_table.setHorizontalHeaderLabels(
            ["Severity", "영역", "신규 관찰", "Source", "해석 경계"]
        )
        self.comparison_priority_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.comparison_priority_table.setAlternatingRowColors(True)
        comparison_layout.addWidget(self.comparison_priority_table, 1)
        self.tabs.addTab(self.comparison_panel, "재실행 비교")

        activity_panel = QWidget()
        activity_layout = QVBoxLayout(activity_panel)
        self.activity_summary = QLabel(
            "분석을 실행하면 승인값과 플러그인별 실제 실행·차단·미설치 상태를 표시합니다."
        )
        self.activity_summary.setWordWrap(True)
        activity_layout.addWidget(self.activity_summary)
        self.activity_table = QTableWidget(0, 11)
        self.activity_table.setHorizontalHeaderLabels(
            [
                "Plugin",
                "Runtime",
                "Risk",
                "Risk Approval",
                "Executor Approval",
                "Executed",
                "Status",
                "Message",
                "Command",
                "Executor Boundary",
                "Run Directory",
            ]
        )
        self.activity_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.activity_table.setAlternatingRowColors(True)
        activity_layout.addWidget(self.activity_table, 1)
        self.tabs.addTab(activity_panel, "Analysis Activity")

        self.analysis_policy_view = QTextBrowser()
        self.analysis_policy_view.setOpenExternalLinks(False)
        self.analysis_policy_view.setPlainText(
            "분석을 실행하면 적용된 정책, 유효 옵션, 당시 승인 상태와 재현 Digest를 표시합니다."
        )
        self.tabs.addTab(self.analysis_policy_view, "Analysis Policy")

        self.dynamic_panel = QWidget()
        dynamic_layout = QVBoxLayout(self.dynamic_panel)
        dynamic_actions = QHBoxLayout()
        self.dynamic_summary = QLabel(
            "Windows Sandbox 또는 VM Agent·ETW 동적 실행을 선택하면 격리 상태와 수집된 행위 Timeline을 표시합니다."
        )
        self.dynamic_summary.setWordWrap(True)
        self.dynamic_run_button = QPushButton("동적 세션 폴더 열기")
        self.dynamic_run_button.setEnabled(False)
        self.dynamic_run_button.clicked.connect(self._open_dynamic_run)
        dynamic_actions.addWidget(self.dynamic_summary, 1)
        dynamic_actions.addWidget(self.dynamic_run_button)
        dynamic_layout.addLayout(dynamic_actions)
        self.dynamic_facts_table = QTableWidget(0, 2)
        self.dynamic_facts_table.setHorizontalHeaderLabels(["항목", "값"])
        self.dynamic_facts_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.dynamic_facts_table.setAlternatingRowColors(True)
        dynamic_layout.addWidget(self.dynamic_facts_table)
        self.dynamic_behavior_summary = QLabel(
            "동적 결과가 있으면 프로세스 계보와 우선 조사 근거를 표시합니다."
        )
        self.dynamic_behavior_summary.setWordWrap(True)
        dynamic_layout.addWidget(self.dynamic_behavior_summary)
        self.dynamic_chain_table = QTableWidget(0, 10)
        self.dynamic_chain_table.setHorizontalHeaderLabels(
            ["#", "Time (UTC)", "Phase candidate", "Severity", "Process", "PID", "ATT&CK candidate", "Observed finding", "Target", "Reason"]
        )
        self.dynamic_chain_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.dynamic_chain_table.setAlternatingRowColors(True)
        dynamic_layout.addWidget(self.dynamic_chain_table, 1)
        dynamic_drilldown = QSplitter(Qt.Orientation.Horizontal)
        self.dynamic_process_tree = QTreeWidget()
        self.dynamic_process_tree.setHeaderLabels(
            ["Process", "PID", "Risk", "Score", "Events", "Source", "Command"]
        )
        self.dynamic_process_tree.setAlternatingRowColors(True)
        self.dynamic_process_tree.currentItemChanged.connect(
            self._filter_dynamic_process
        )
        dynamic_drilldown.addWidget(self.dynamic_process_tree)
        self.dynamic_finding_table = QTableWidget(0, 8)
        self.dynamic_finding_table.setHorizontalHeaderLabels(
            ["Severity", "Confidence", "ATT&CK candidate", "Process", "PID", "Title", "Target", "Reason"]
        )
        self.dynamic_finding_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.dynamic_finding_table.setAlternatingRowColors(True)
        dynamic_drilldown.addWidget(self.dynamic_finding_table)
        dynamic_drilldown.setSizes([420, 760])
        dynamic_layout.addWidget(dynamic_drilldown, 2)
        self.dynamic_event_filter_label = QLabel("전체 프로세스 이벤트")
        self.dynamic_event_filter_label.setStyleSheet("color: palette(mid);")
        dynamic_layout.addWidget(self.dynamic_event_filter_label)
        self.dynamic_event_table = QTableWidget(0, 8)
        self.dynamic_event_table.setHorizontalHeaderLabels(
            ["Time (UTC)", "Source", "Category", "Action", "Process", "PID", "Target", "Detail"]
        )
        self.dynamic_event_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.dynamic_event_table.setAlternatingRowColors(True)
        dynamic_layout.addWidget(self.dynamic_event_table, 2)
        self.tabs.addTab(self.dynamic_panel, "Dynamic Session")

        self.workspace_panel = QWidget()
        workspace_page_layout = QVBoxLayout(self.workspace_panel)
        workspace_actions = QHBoxLayout()
        workspace_open_page = QPushButton("작업공간 폴더 열기")
        workspace_open_page.clicked.connect(self._open_workspace_folder)
        workspace_refresh_page = QPushButton("새로고침")
        workspace_refresh_page.clicked.connect(self._refresh_workspace_view)
        workspace_rebuild_index = QPushButton("SQLite 인덱스 다시 만들기")
        workspace_rebuild_index.clicked.connect(self._rebuild_workspace_index)
        workspace_verify_index = QPushButton("인덱스 원본 검증")
        workspace_verify_index.clicked.connect(self._verify_workspace_index)
        workspace_actions.addWidget(workspace_open_page)
        workspace_actions.addWidget(workspace_refresh_page)
        workspace_actions.addWidget(workspace_rebuild_index)
        workspace_actions.addWidget(workspace_verify_index)
        workspace_actions.addStretch(1)
        workspace_page_layout.addLayout(workspace_actions)
        self.workspace_summary = QLabel()
        self.workspace_summary.setWordWrap(True)
        workspace_page_layout.addWidget(self.workspace_summary)
        self.workspace_tree = QTreeWidget()
        self.workspace_tree.setHeaderLabels(["영역", "위치", "용도"])
        self.workspace_tree.setAlternatingRowColors(True)
        self.workspace_tree.itemDoubleClicked.connect(self._open_workspace_item)
        workspace_page_layout.addWidget(self.workspace_tree)
        self.workspace_catalog_table = QTableWidget(0, 7)
        self.workspace_catalog_table.setHorizontalHeaderLabels(
            [
                "종류",
                "시간",
                "상태",
                "제목",
                "대상",
                "상대 경로",
                "Source SHA-256",
            ]
        )
        self.workspace_catalog_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.workspace_catalog_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.workspace_catalog_table.setAlternatingRowColors(True)
        self.workspace_catalog_table.cellDoubleClicked.connect(
            self._open_workspace_record
        )
        workspace_page_layout.addWidget(self.workspace_catalog_table, 1)
        self.tabs.addTab(self.workspace_panel, "Workspace Home")

        self.fuzz_panel = QWidget()
        fuzz_layout = QVBoxLayout(self.fuzz_panel)
        fuzz_actions = QHBoxLayout()
        fuzz_refresh = QPushButton("Fuzz 기록 새로고침")
        fuzz_refresh.clicked.connect(self._refresh_fuzzing_view)
        fuzz_create = QPushButton("현재 파일로 Job 생성")
        fuzz_create.clicked.connect(self._create_fuzz_job)
        fuzz_add_corpus = QPushButton("선택 Job에 Corpus 추가")
        fuzz_add_corpus.clicked.connect(self._add_fuzz_corpus)
        fuzz_record_crash = QPushButton("외부 Crash 기록")
        fuzz_record_crash.clicked.connect(self._record_fuzz_crash)
        fuzz_transition = QPushButton("외부 상태 기록")
        fuzz_transition.clicked.connect(self._transition_fuzz_job)
        fuzz_verify = QPushButton("선택 Job 무결성 검증")
        fuzz_verify.clicked.connect(self._verify_fuzz_job)
        for button in (
            fuzz_refresh,
            fuzz_create,
            fuzz_add_corpus,
            fuzz_record_crash,
            fuzz_transition,
            fuzz_verify,
        ):
            fuzz_actions.addWidget(button)
        fuzz_actions.addStretch(1)
        fuzz_layout.addLayout(fuzz_actions)
        self.fuzz_summary = QLabel(
            "외부 퍼징 Job·Corpus·Crash를 기록합니다. Twilight 설정은 ‘내장 입력 테스트’에서 검사할 수 있습니다."
        )
        self.fuzz_summary.setWordWrap(True)
        fuzz_layout.addWidget(self.fuzz_summary)
        self.fuzz_job_table = QTableWidget(0, 8)
        self.fuzz_job_table.setHorizontalHeaderLabels(
            [
                "상태",
                "갱신 시각",
                "이름",
                "Engine",
                "Target",
                "Corpus",
                "Crash",
                "Job ID",
            ]
        )
        self.fuzz_job_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.fuzz_job_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.fuzz_job_table.setAlternatingRowColors(True)
        self.fuzz_job_table.currentCellChanged.connect(
            self._show_selected_fuzz_job
        )
        fuzz_layout.addWidget(self.fuzz_job_table)
        fuzz_details = QTabWidget()
        self.fuzz_corpus_table = QTableWidget(0, 5)
        self.fuzz_corpus_table.setHorizontalHeaderLabels(
            ["추가 시각", "출처", "원본 이름", "Bytes", "SHA-256"]
        )
        self.fuzz_corpus_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.fuzz_corpus_table.setAlternatingRowColors(True)
        fuzz_details.addTab(self.fuzz_corpus_table, "Corpus")
        self.fuzz_crash_table = QTableWidget(0, 7)
        self.fuzz_crash_table.setHorizontalHeaderLabels(
            [
                "기록 시각",
                "유형",
                "Signature",
                "Bucket",
                "회차",
                "Input SHA-256",
                "Crash ID",
            ]
        )
        self.fuzz_crash_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.fuzz_crash_table.setAlternatingRowColors(True)
        fuzz_details.addTab(self.fuzz_crash_table, "Externally Reported Crash")
        self.crash_report_page = CrashReportPage()
        self.crash_report_page.record_requested.connect(self._record_fuzz_crash_report)
        fuzz_details.addTab(self.crash_report_page, "리포트 분류")

        self.fuzz_self_test_panel = QWidget()
        self_test_layout = QVBoxLayout(self.fuzz_self_test_panel)
        self_test_intro = QLabel(
            "분석 설정, PE 헤더, JSON·JSONL·CSV·TSV의 정상·오류 예시를 Twilight가 어떻게 읽는지 확인합니다."
        )
        self_test_intro.setWordWrap(True)
        self_test_layout.addWidget(self_test_intro)
        self_test_row = QHBoxLayout()
        self.fuzz_input_format = QComboBox()
        self.fuzz_input_format.setAccessibleName("입력 검사 유형")
        self.fuzz_input_format.addItem("Twilight 분석 설정", "policy")
        self.fuzz_input_format.addItem("PE 헤더 (내장 샘플)", "pe")
        self.fuzz_input_format.addItem("JSON 문서", "json")
        self.fuzz_input_format.addItem("JSONL 레코드", "jsonl")
        self.fuzz_input_format.addItem("CSV 표", "csv")
        self.fuzz_input_format.addItem("TSV 표", "tsv")
        self_test_row.addWidget(self.fuzz_input_format)
        self.fuzz_self_test_button = QPushButton("입력 테스트 실행")
        self.fuzz_self_test_button.clicked.connect(self._run_fuzz_self_test)
        self_test_row.addWidget(self.fuzz_self_test_button)
        self.fuzz_self_test_summary = QLabel("실행하면 검사 결과가 표시됩니다.")
        self.fuzz_self_test_summary.setWordWrap(True)
        self_test_row.addWidget(self.fuzz_self_test_summary, 1)
        self_test_layout.addLayout(self_test_row)

        self.fuzz_sample_controls = QWidget()
        sample_row = QHBoxLayout(self.fuzz_sample_controls)
        sample_row.setContentsMargins(0, 0, 0, 0)
        self.fuzz_sample_button = QPushButton("샘플 파일…")
        self.fuzz_sample_button.clicked.connect(self._choose_fuzz_input_sample)
        sample_row.addWidget(self.fuzz_sample_button)
        self.fuzz_seclists_sample = QPushButton("SecLists 예제")
        self.fuzz_seclists_sample.setToolTip(SECLISTS_TABLE_SOURCE)
        self.fuzz_seclists_sample.clicked.connect(
            lambda: self._set_fuzz_input_sample(None, example=SECLISTS_TABLE_EXAMPLE)
        )
        sample_row.addWidget(self.fuzz_seclists_sample)
        self.fuzz_sample_reset = QPushButton("기본 예제 사용")
        self.fuzz_sample_reset.clicked.connect(lambda: self._set_fuzz_input_sample(None))
        sample_row.addWidget(self.fuzz_sample_reset)
        self.fuzz_sample_label = QLabel()
        self.fuzz_sample_label.setTextFormat(Qt.TextFormat.PlainText)
        self.fuzz_sample_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        sample_row.addWidget(self.fuzz_sample_label, 1)
        self_test_layout.addWidget(self.fuzz_sample_controls)

        self.fuzz_self_test_table = QTableWidget(0, 5)
        self.fuzz_self_test_table.setHorizontalHeaderLabels(["검사", "예상", "결과", "판정", "상세"])
        self._configure_reverse_table(self.fuzz_self_test_table, stretch_column=0)
        self_test_layout.addWidget(self.fuzz_self_test_table, 1)
        self.fuzz_input_format.currentIndexChanged.connect(self._change_fuzz_input_format)
        self._change_fuzz_input_format()
        fuzz_details.addTab(self.fuzz_self_test_panel, "내장 입력 테스트")
        self.casr_report_page = CasrReportPage()
        fuzz_details.addTab(self.casr_report_page, "CASR 리포트")
        self.fuzz_authoring_page = FuzzAuthoringPage()
        fuzz_details.addTab(self.fuzz_authoring_page, "하네스·딕셔너리")
        self.exe_fuzz_page = ExeFuzzPage(self._exe_fuzz_candidate_source)
        fuzz_details.addTab(self.exe_fuzz_page, "EXE 퍼징 준비")

        fuzz_layout.addWidget(fuzz_details, 1)
        self.tabs.addTab(self.fuzz_panel, "Fuzzing Workspace")

        self.recovery_panel = QWidget()
        recovery_layout = QVBoxLayout(self.recovery_panel)
        recovery_actions = QHBoxLayout()
        refresh_recovery = QPushButton("복구 진단 새로고침")
        refresh_recovery.clicked.connect(self._refresh_recovery)
        export_recovery = QPushButton("Recovery JSON 내보내기")
        export_recovery.clicked.connect(self._export_recovery_report)
        recovery_actions.addWidget(refresh_recovery)
        recovery_actions.addWidget(export_recovery)
        recovery_actions.addStretch(1)
        recovery_layout.addLayout(recovery_actions)
        self.recovery_summary = QLabel(
            "실패·취소 이력을 분류해 안전한 다음 조치를 표시합니다. 자동 재실행이나 승인 확대는 하지 않습니다."
        )
        self.recovery_summary.setWordWrap(True)
        recovery_layout.addWidget(self.recovery_summary)
        self.recovery_table = QTableWidget(0, 7)
        self.recovery_table.setHorizontalHeaderLabels(
            [
                "시간", "상태", "분류", "마지막 단계", "대상", "오류 지문",
                "재시도 가능",
            ]
        )
        self.recovery_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.recovery_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.recovery_table.setSelectionMode(
            QTableWidget.SelectionMode.SingleSelection
        )
        self.recovery_table.setAlternatingRowColors(True)
        self.recovery_table.currentCellChanged.connect(
            self._show_selected_recovery
        )
        recovery_layout.addWidget(self.recovery_table, 1)
        self.recovery_detail = QTextBrowser()
        self.recovery_detail.setOpenExternalLinks(False)
        self.recovery_detail.setPlainText(
            "실패 또는 취소 이력을 선택하면 분류 근거와 안전한 다음 조치를 표시합니다."
        )
        recovery_layout.addWidget(self.recovery_detail, 1)
        self.tabs.addTab(self.recovery_panel, "Recovery Center")

        self.retention_panel = QWidget()
        retention_layout = QVBoxLayout(self.retention_panel)
        retention_actions = QHBoxLayout()
        retention_scan = QPushButton("정리 후보 미리보기")
        retention_scan.clicked.connect(self._refresh_retention)
        self.retention_export_button = QPushButton("Retention Plan JSON 내보내기")
        self.retention_export_button.setEnabled(False)
        self.retention_export_button.clicked.connect(
            self._export_retention_plan
        )
        self.retention_apply_button = QPushButton("검토한 후보 정리…")
        self.retention_apply_button.setEnabled(False)
        self.retention_apply_button.clicked.connect(
            self._apply_workspace_retention
        )
        retention_actions.addWidget(retention_scan)
        retention_actions.addWidget(self.retention_export_button)
        retention_actions.addWidget(self.retention_apply_button)
        retention_actions.addStretch(1)
        retention_layout.addLayout(retention_actions)
        self.retention_summary = QLabel(
            "작업공간을 수정하지 않고 오래된 임시파일·실패/취소 이력·Plugin 실행·동적 세션 후보를 계산합니다."
        )
        self.retention_summary.setWordWrap(True)
        retention_layout.addWidget(self.retention_summary)
        self.retention_table = QTableWidget(0, 7)
        self.retention_table.setHorizontalHeaderLabels(
            [
                "종류", "상대 경로", "경과", "크기", "항목 수",
                "Snapshot Digest", "후보 이유",
            ]
        )
        self.retention_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.retention_table.setAlternatingRowColors(True)
        retention_layout.addWidget(self.retention_table, 1)
        self.retention_detail = QTextBrowser()
        self.retention_detail.setOpenExternalLinks(False)
        self.retention_detail.setPlainText(
            "cases·reports·exports·완료 이력·workspace.json은 정리 대상에서 보호됩니다. "
            "미리보기만으로는 어떤 파일도 삭제되지 않습니다."
        )
        retention_layout.addWidget(self.retention_detail, 1)
        self.tabs.addTab(self.retention_panel, "Workspace Retention")

        self.schema_panel = QWidget()
        schema_layout = QVBoxLayout(self.schema_panel)
        schema_actions = QHBoxLayout()
        check_schema = QPushButton("Evidence JSON 호환성 검사…")
        check_schema.clicked.connect(self._check_evidence_file)
        self.schema_export_button = QPushButton("Compatibility JSON 내보내기")
        self.schema_export_button.setEnabled(False)
        self.schema_export_button.clicked.connect(
            self._export_compatibility_report
        )
        schema_actions.addWidget(check_schema)
        schema_actions.addWidget(self.schema_export_button)
        schema_actions.addStretch(1)
        schema_layout.addLayout(schema_actions)
        self.schema_summary = QLabel(
            "TWILIGHT Evidence JSON의 문서 유형·schema 버전·필수 구조와 근거 참조를 읽기 전용으로 검사합니다."
        )
        self.schema_summary.setWordWrap(True)
        schema_layout.addWidget(self.schema_summary)
        self.schema_table = QTableWidget(0, 5)
        self.schema_table.setHorizontalHeaderLabels(
            ["문서 계약", "Family", "현재", "지원 버전", "Document type"]
        )
        self.schema_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.schema_table.setAlternatingRowColors(True)
        schema_layout.addWidget(self.schema_table, 1)
        self.schema_detail = QTextBrowser()
        self.schema_detail.setOpenExternalLinks(False)
        self.schema_detail.setPlainText(
            "검사할 TWILIGHT JSON을 선택하세요. 원본은 변환·수정·재저장하지 않습니다."
        )
        schema_layout.addWidget(self.schema_detail, 1)
        self._populate_schema_contracts()
        self.tabs.addTab(self.schema_panel, "Evidence Compatibility")

        self.package_panel = QWidget()
        package_layout = QVBoxLayout(self.package_panel)
        package_actions = QHBoxLayout()
        self.package_verify_button = QPushButton("현재 패키지 검증")
        self.package_verify_button.setEnabled(self._package_root is not None)
        self.package_verify_button.clicked.connect(self._verify_current_package)
        select_package = QPushButton("다른 패키지 폴더 검증…")
        select_package.clicked.connect(self._select_package_directory)
        self.package_export_button = QPushButton("Package Health JSON 내보내기")
        self.package_export_button.setEnabled(False)
        self.package_export_button.clicked.connect(
            self._export_package_health_report
        )
        package_actions.addWidget(self.package_verify_button)
        package_actions.addWidget(select_package)
        package_actions.addWidget(self.package_export_button)
        package_actions.addStretch(1)
        package_layout.addLayout(package_actions)
        package_trust_actions = QHBoxLayout()
        self.package_signature_verify = QCheckBox(
            "Release Embedded Authenticode + 현재 Revocation 검증"
        )
        self.package_signature_verify.setToolTip(
            "필수 배포 파일의 서명과 현재 Revocation 정책을 실행 없이 검사합니다. Windows가 유효한 Cache를 재사용할 수 있습니다."
        )
        self.package_trust_approval = QCheckBox("이번 Trust 검증만 승인")
        self.package_trust_approval.setEnabled(False)
        self.package_trust_approval.setToolTip(
            "승인은 저장·복원되지 않으며 검증 시도 뒤 즉시 해제됩니다."
        )
        self.package_revocation_network_approval = QCheckBox(
            "이번 Revocation 네트워크만 승인"
        )
        self.package_revocation_network_approval.setEnabled(False)
        self.package_revocation_network_approval.setToolTip(
            "인증서가 지시하는 OCSP/CRL 조회를 이번 검증에만 승인합니다. 승인값은 저장되지 않습니다."
        )
        self.package_signature_verify.toggled.connect(
            self._package_signature_option_changed
        )
        self.package_expected_policy_digest = QLineEdit()
        self.package_expected_policy_digest.setPlaceholderText(
            "외부에서 받은 Trust Policy SHA-256 (Release 정책 필수)"
        )
        self.package_expected_policy_digest.setMaxLength(64)
        package_trust_actions.addWidget(self.package_signature_verify)
        package_trust_actions.addWidget(self.package_trust_approval)
        package_trust_actions.addWidget(
            self.package_revocation_network_approval
        )
        package_trust_actions.addWidget(self.package_expected_policy_digest, 1)
        package_layout.addLayout(package_trust_actions)
        update_approval_actions = QHBoxLayout()
        self.update_network_approval = QCheckBox(
            "이번 확인 네트워크 승인"
        )
        self.update_download_approval = QCheckBox(
            "이번 ZIP 다운로드 승인"
        )
        self.update_package_trust_approval = QCheckBox(
            "이번 Update Package Trust 승인"
        )
        self.update_package_revocation_approval = QCheckBox(
            "이번 Update Revocation 네트워크 승인"
        )
        self.update_release_metadata_digest = QLineEdit()
        self.update_release_metadata_digest.setPlaceholderText(
            "검토한 Release Metadata SHA-256 (Stage 필수)"
        )
        self.update_release_metadata_digest.setMaxLength(64)
        self.update_stable_only = QCheckBox("Stable만")
        for approval in (
            self.update_network_approval,
            self.update_download_approval,
            self.update_package_trust_approval,
            self.update_package_revocation_approval,
        ):
            approval.setToolTip(
                "이 승인은 작업 한 번 뒤 즉시 해제되며 저장·복원되지 않습니다."
            )
        update_approval_actions.addWidget(self.update_network_approval)
        update_approval_actions.addWidget(self.update_download_approval)
        update_approval_actions.addWidget(
            self.update_package_trust_approval
        )
        update_approval_actions.addWidget(
            self.update_package_revocation_approval
        )
        update_approval_actions.addWidget(
            self.update_release_metadata_digest, 1
        )
        update_approval_actions.addWidget(self.update_stable_only)
        update_approval_actions.addStretch(1)
        package_layout.addLayout(update_approval_actions)
        update_actions = QHBoxLayout()
        self.update_check_button = QPushButton("새 Release 확인")
        self.update_check_button.clicked.connect(self._check_trusted_update)
        self.update_releases_button = QPushButton("공식 릴리스 열기")
        self.update_releases_button.clicked.connect(self._open_update_releases)
        self.update_stage_button = QPushButton("검증 후 새 폴더에 Stage…")
        self.update_stage_button.clicked.connect(self._stage_trusted_update)
        self.update_export_button = QPushButton("Update Evidence JSON 내보내기")
        self.update_export_button.setEnabled(False)
        self.update_export_button.clicked.connect(
            self._export_update_report
        )
        update_actions.addWidget(self.update_check_button)
        update_actions.addWidget(self.update_releases_button)
        update_actions.addWidget(self.update_stage_button)
        update_actions.addWidget(self.update_export_button)
        update_actions.addStretch(1)
        package_layout.addLayout(update_actions)
        self.update_summary = QLabel(
            "새 Release를 확인하거나, 저장소 접근 권한이 있는 GitHub 계정으로 "
            "공식 릴리스를 열어 ZIP을 받으세요. 자동 확인·다운로드·설치는 없습니다."
        )
        self.update_summary.setWordWrap(True)
        package_layout.addWidget(self.update_summary)
        initial_package = (
            f"패키지 Manifest 감지: {self._package_root}"
            if self._package_root is not None
            else "개발 실행 환경입니다. 검증할 Windows 패키지 폴더를 선택하세요."
        )
        self.package_summary = QLabel(initial_package)
        self.package_summary.setWordWrap(True)
        package_layout.addWidget(self.package_summary)
        self.package_health_table = QTableWidget(0, 6)
        self.package_health_table.setHorizontalHeaderLabels(
            [
                "상태", "경로", "기록 크기", "현재 크기",
                "기록 SHA-256", "현재 SHA-256",
            ]
        )
        self.package_health_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.package_health_table.setAlternatingRowColors(True)
        package_layout.addWidget(self.package_health_table, 1)
        self.package_detail = QTextBrowser()
        self.package_detail.setOpenExternalLinks(False)
        self.package_detail.setPlainText(
            "검증은 Manifest에 기록된 배포 파일만 읽습니다. Workspace와 user-data는 검사·교체 범위에서 제외됩니다."
        )
        package_layout.addWidget(self.package_detail, 1)
        self.tabs.addTab(self.package_panel, "Package Health")

        self.raw_json = QPlainTextEdit()
        self.raw_json.setReadOnly(True)
        self.raw_json.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.tabs.addTab(self.raw_json, "원본 JSON")

        self.tool_manager = ToolManagerWidget()
        self.tool_manager.tools_changed.connect(self._refresh_ghidra_status)
        self._refresh_ghidra_status()
        self.tabs.addTab(self.tool_manager, "플러그인·도구 설치")

        history_panel = QWidget()
        history_layout = QVBoxLayout(history_panel)
        self.history_table = QTableWidget(0, 5)
        self.history_table.setHorizontalHeaderLabels(
            ["시간", "상태", "대상", "SHA-256", "요약"]
        )
        self.history_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.history_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.history_table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self.history_table.setAlternatingRowColors(True)
        self.history_table.doubleClicked.connect(lambda _index: self._open_history())
        history_layout.addWidget(self.history_table, 1)
        history_actions = QHBoxLayout()
        refresh_history = QPushButton("이력 새로고침")
        refresh_history.clicked.connect(self._refresh_history)
        open_history = QPushButton("선택 결과 열기")
        open_history.clicked.connect(self._open_history)
        history_actions.addWidget(refresh_history)
        history_actions.addWidget(open_history)
        history_actions.addStretch(1)
        history_layout.addLayout(history_actions)
        self.tabs.addTab(history_panel, "분석 이력")
        self._refresh_history()
        return self._wrap_result_navigation()

    def _wrap_result_navigation(self) -> QWidget:
        categories = {
            "요약": "개요",
            "CTF Workspace": "리버싱",
            "Disassembly": "리버싱",
            "Code Flow": "리버싱",
            "XREF Index": "리버싱",
            "Review Queue": "리버싱",
            "Symbols": "리버싱",
            "PE Provenance": "리버싱",
            "PE 구조 검사": "리버싱",
            "ELF·Mach-O 구조": "리버싱",
            "Anti-Debug": "리버싱",
            "Attack Graph": "웹",
            "Site Tree": "웹",
            "취약 후보": "웹",
            "HAR Analysis": "웹",
            "버그바운티 범위·JS": "웹",
            "API Contract": "웹",
            "GraphQL Contract": "웹",
            "Packet Analysis": "네트워크",
            "Case Dashboard": "사건 조사",
            "재실행 비교": "사건 조사",
            "분석 이력": "사건 조사",
            "Workspace Home": "사건 조사",
            "Fuzzing Workspace": "사건 조사",
            "YARA-X": "리버싱",
            "Analysis Activity": "실행 상태",
            "Analysis Policy": "실행 상태",
            "Dynamic Session": "실행 상태",
            "플러그인·도구 설치": "실행 상태",
            "Recovery Center": "실행 상태",
            "Workspace Retention": "실행 상태",
            "Evidence Compatibility": "실행 상태",
            "Package Health": "실행 상태",
            "원본 JSON": "개요",
        }
        shell = QWidget()
        layout = QHBoxLayout(shell)
        layout.setContentsMargins(0, 0, 0, 0)
        self.result_splitter = QSplitter(Qt.Orientation.Horizontal)
        self.result_navigation = QTreeWidget()
        self.result_navigation.setHeaderLabel("분석 탐색기")
        self.result_navigation.setMinimumWidth(190)
        roots: dict[str, QTreeWidgetItem] = {}
        for category in ("개요", "리버싱", "웹", "네트워크", "사건 조사", "실행 상태"):
            root = QTreeWidgetItem([category])
            root.setFlags(root.flags() & ~Qt.ItemFlag.ItemIsSelectable)
            self.result_navigation.addTopLevelItem(root)
            roots[category] = root
        for index in range(self.tabs.count()):
            title = self.tabs.tabText(index)
            widget = self.tabs.widget(index)
            item = QTreeWidgetItem([title])
            item.setData(0, Qt.ItemDataRole.UserRole, index)
            roots[categories.get(title, "개요")].addChild(item)
            self._result_page_items[widget] = item
        self.result_navigation.expandAll()
        self.result_navigation.currentItemChanged.connect(self._navigate_result)
        self.tabs.tabBar().hide()
        self.result_splitter.addWidget(self.result_navigation)
        self.result_scroll = QScrollArea()
        self.result_scroll.setWidgetResizable(True)
        self.result_scroll.setMinimumWidth(400)
        self.result_scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        self.result_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.result_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.result_scroll.setWidget(self.tabs)
        self.result_splitter.addWidget(self.result_scroll)
        self.result_splitter.setStretchFactor(0, 1)
        self.result_splitter.setStretchFactor(1, 1)
        self.result_splitter.setSizes(list(RESULT_NAVIGATION_SIZES))
        self.result_splitter.splitterMoved.connect(
            self._remember_result_splitter_ratio
        )
        layout.addWidget(self.result_splitter)
        self._select_result_page(self.summary_view)
        return shell

    @Slot(object, object)
    def _navigate_result(self, current, _previous) -> None:
        if current is None:
            return
        index = current.data(0, Qt.ItemDataRole.UserRole)
        if isinstance(index, int):
            self.tabs.setCurrentIndex(index)
            self.ctf_focus_button.setChecked(
                self.tabs.widget(index) is self.reverse_panel
            )

    def _select_result_page(self, widget: QWidget) -> None:
        self.tabs.setCurrentWidget(widget)
        if hasattr(self, "ctf_focus_button"):
            self.ctf_focus_button.setChecked(widget is self.reverse_panel)
        item = self._result_page_items.get(widget)
        if item is not None and hasattr(self, "result_navigation"):
            self.result_navigation.setCurrentItem(item)

    @Slot()
    def _reset_ctf_layout(self) -> None:
        self._ctf_explorer_ratio = CTF_WORKSPACE_SIZES[0] / sum(CTF_WORKSPACE_SIZES)
        self._ctf_detail_ratio = CTF_DETAIL_SIZES[0] / sum(CTF_DETAIL_SIZES)
        self.ctf_workspace_splitter.setSizes(list(CTF_WORKSPACE_SIZES))
        if self.ctf_code_view.currentData() == "split":
            self.reverse_details.setSizes(list(CTF_DETAIL_SIZES))
        self.statusBar().showMessage(
            "CTF Workspace 비율을 초기화했습니다. 분할선을 드래그해 자유롭게 조정할 수 있습니다."
        )

    @Slot()
    def _apply_ctf_code_view(self) -> None:
        mode = self.ctf_code_view.currentData()
        self.reverse_details.widget(0).setVisible(mode != "tools")
        self.ctf_context_tabs.setVisible(mode != "pseudocode")
        if mode == "split":
            self._apply_splitter_ratio(self.reverse_details, self._ctf_detail_ratio)

    def _set_ctf_code_view(self, mode: str) -> None:
        self.ctf_code_view.setCurrentIndex(self.ctf_code_view.findData(mode))

    @Slot()
    def _show_ctf_pseudocode(self) -> None:
        if self._ctf_view_before_string_data is not None:
            self.statusBar().showMessage("이 문자열에는 참조 함수가 없습니다. 함수나 다른 참조를 선택하세요.")
            return
        self._set_ctf_code_view("pseudocode")
        self.reverse_pseudocode.setFocus(Qt.FocusReason.ShortcutFocusReason)
        self.reverse_pseudocode.ensureCursorVisible()

    def _restore_ctf_view_after_string_data(self) -> None:
        saved = self._ctf_view_before_string_data
        if saved is not None:
            self._ctf_view_before_string_data = None
            mode, tab = saved
            self.ctf_code_view.setEnabled(True)
            self.ctf_context_tabs.setCurrentIndex(tab)
            self._set_ctf_code_view(mode)

    def _open_ctf_tool_tab(self, index: int) -> None:
        if self.ctf_code_view.currentData() == "pseudocode":
            self._set_ctf_code_view("split")
        self.ctf_context_tabs.setCurrentIndex(index)

    @Slot(bool)
    def _toggle_theme(self, dark: bool) -> None:
        self._dark_theme = dark
        self.setStyleSheet(DARK_STYLESHEET if dark else LIGHT_STYLESHEET)
        self.theme_toggle_button.setText("라이트 모드" if dark else "다크 모드")
        self.statusBar().showMessage(
            "다크 모드로 전환했습니다." if dark else "라이트 모드로 전환했습니다."
        )

    @Slot()
    def _open_update_center(self) -> None:
        """Keep trusted-update controls reachable from every workspace mode."""
        self._select_result_page(self.package_panel)
        self.update_check_button.setFocus(Qt.FocusReason.ShortcutFocusReason)
        self.statusBar().showMessage(
            "업데이트 센터를 열었습니다. 네트워크 승인 후 새 Release 확인을 누르세요."
        )

    @Slot(bool)
    def _toggle_ctf_focus_mode(self, focused: bool) -> None:
        if not hasattr(self, "result_navigation"):
            return
        if focused:
            self._main_nonfocus_ratio = self._leading_splitter_ratio(
                self.main_splitter, self._main_nonfocus_ratio
            )
            self._result_nonfocus_ratio = self._leading_splitter_ratio(
                self.result_splitter, self._result_nonfocus_ratio
            )
        self.result_navigation.setVisible(not focused)
        if hasattr(self, "analysis_control_panel"):
            self.analysis_control_panel.setVisible(not focused)
        self.ctf_focus_button.setText(
            "전체 메뉴 보기" if focused else "분석 화면 넓게"
        )
        if focused and hasattr(self, "main_splitter"):
            self.main_splitter.setSizes(
                [0, max(1, self.main_splitter.width())]
            )
        if focused and hasattr(self, "result_splitter"):
            self.result_splitter.setSizes([0, max(1, self.result_splitter.width())])
        if not focused:
            QTimer.singleShot(0, self._restore_nonfocus_splitter_ratios)

    @Slot(int, int)
    def _remember_main_splitter_ratio(self, _position: int = 0, _index: int = 0) -> None:
        if self._restoring_splitter_ratios:
            return
        if hasattr(self, "ctf_focus_button") and self.ctf_focus_button.isChecked():
            return
        self._main_nonfocus_ratio = self._leading_splitter_ratio(
            self.main_splitter, self._main_nonfocus_ratio
        )

    @Slot(int, int)
    def _remember_result_splitter_ratio(
        self, _position: int = 0, _index: int = 0
    ) -> None:
        if self._restoring_splitter_ratios:
            return
        if hasattr(self, "ctf_focus_button") and self.ctf_focus_button.isChecked():
            return
        self._result_nonfocus_ratio = self._leading_splitter_ratio(
            self.result_splitter, self._result_nonfocus_ratio
        )

    @Slot(int, int)
    def _remember_ctf_explorer_ratio(
        self, _position: int = 0, _index: int = 0
    ) -> None:
        if self._restoring_splitter_ratios:
            return
        self._ctf_explorer_ratio = self._leading_splitter_ratio(
            self.ctf_workspace_splitter, self._ctf_explorer_ratio
        )

    @Slot(int, int)
    def _remember_ctf_detail_ratio(
        self, _position: int = 0, _index: int = 0
    ) -> None:
        if self._restoring_splitter_ratios or self.ctf_code_view.currentData() != "split":
            return
        self._ctf_detail_ratio = self._leading_splitter_ratio(
            self.reverse_details, self._ctf_detail_ratio
        )

    @staticmethod
    def _leading_splitter_ratio(splitter: QSplitter, fallback: float) -> float:
        sizes = splitter.sizes()
        total = sum(sizes)
        if len(sizes) != 2 or total <= 0 or sizes[0] <= 0:
            return fallback
        return max(0.05, min(0.8, sizes[0] / total))

    @staticmethod
    def _apply_splitter_ratio(splitter: QSplitter, ratio: float) -> None:
        sizes = splitter.sizes()
        total = sum(sizes)
        if total <= 0:
            total = max(2, splitter.width() - splitter.handleWidth())
        leading = max(1, min(total - 1, round(total * ratio)))
        splitter.setSizes([leading, total - leading])

    @Slot()
    def _restore_nonfocus_splitter_ratios(self) -> None:
        self._restoring_splitter_ratios = True
        try:
            focused = (
                hasattr(self, "ctf_focus_button")
                and self.ctf_focus_button.isChecked()
            )
            if (
                not focused
                and self.analysis_control_panel.isVisible()
                and self.result_navigation.isVisible()
            ):
                self._apply_splitter_ratio(
                    self.main_splitter, self._main_nonfocus_ratio
                )
                self._apply_splitter_ratio(
                    self.result_splitter, self._result_nonfocus_ratio
                )
            self._apply_splitter_ratio(
                self.ctf_workspace_splitter, self._ctf_explorer_ratio
            )
            if self.ctf_code_view.currentData() == "split":
                self._apply_splitter_ratio(self.reverse_details, self._ctf_detail_ratio)
        finally:
            self._restoring_splitter_ratios = False

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        if hasattr(self, "main_splitter"):
            QTimer.singleShot(0, self._restore_nonfocus_splitter_ratios)

    @Slot()
    def _browse_target(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "분석할 파일 선택")
        if path:
            self.target_input.setText(path)

    @Slot()
    def _browse_workspace(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "작업공간 선택")
        if path:
            self.workspace_input.setText(path)

    @Slot(str)
    def _workspace_changed(self, _value: str = "") -> None:
        self._refresh_history()
        self._refresh_workspace_view()

    @Slot()
    def _open_workspace_folder(self) -> None:
        try:
            snapshot = WorkspaceLayout(
                self.workspace_input.text().strip() or "workspaces"
            ).initialize()
        except OSError as exc:
            QMessageBox.critical(self, "작업공간 열기 실패", str(exc))
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(snapshot.root))
        self._refresh_workspace_view()

    @Slot(object, int)
    def _open_workspace_item(self, item, _column: int) -> None:
        path = item.data(0, Qt.ItemDataRole.UserRole) if item is not None else None
        if isinstance(path, str) and path:
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    @Slot(int, int)
    def _open_workspace_record(self, row: int, _column: int) -> None:
        if row < 0 or row >= len(self._workspace_records):
            return
        record = self._workspace_records[row]
        root = WorkspaceLayout(
            self.workspace_input.text().strip() or "workspaces"
        ).root
        candidate = root / Path(record.relative_path)
        try:
            resolved = candidate.resolve(strict=False)
        except OSError:
            return
        if resolved != root and root not in resolved.parents:
            return
        if candidate.exists():
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(candidate)))

    @Slot()
    def _rebuild_workspace_index(self, *, silent: bool = False) -> None:
        layout = WorkspaceLayout(self.workspace_input.text().strip() or "workspaces")
        try:
            layout.initialize()
            database = WorkspaceDatabase(layout.root)
            current = database.inspect()
            replace_invalid = False
            if current.exists and not current.healthy:
                if silent:
                    raise WorkspaceDatabaseError(current.message)
                answer = QMessageBox.question(
                    self,
                    "잘못된 Workspace SQLite 교체",
                    (
                        f"{current.message}\n\n"
                        "원본 JSON·로그·캡처·보고서는 변경하지 않고 잘못된 파생 "
                        "workspace.sqlite3만 새 카탈로그로 교체할까요?"
                    ),
                    QMessageBox.StandardButton.Yes
                    | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if answer != QMessageBox.StandardButton.Yes:
                    return
                replace_invalid = True
            status = database.rebuild(replace_invalid=replace_invalid)
        except (OSError, WorkspaceDatabaseError) as exc:
            if not silent:
                QMessageBox.critical(self, "Workspace SQLite 재구축 실패", str(exc))
            else:
                self.statusBar().showMessage(f"Workspace SQLite 갱신 실패: {exc}")
            self._refresh_workspace_view()
            return
        self._refresh_workspace_view()
        if not silent:
            self.statusBar().showMessage(
                f"Workspace SQLite 인덱스를 {status.record_count}건으로 다시 만들었습니다."
            )

    @Slot()
    def _verify_workspace_index(self) -> None:
        layout = WorkspaceLayout(self.workspace_input.text().strip() or "workspaces")
        status = WorkspaceDatabase(layout.root).inspect(verify_sources=True)
        self._refresh_workspace_view()
        if status.healthy and status.fresh:
            self.statusBar().showMessage(
                f"Workspace SQLite 원본 {status.verified_count}건이 모두 일치합니다."
            )
            return
        QMessageBox.warning(
            self,
            "Workspace SQLite 원본 검증",
            (
                f"{status.message}\n\n검증 {status.verified_count} · "
                f"변경 {status.changed_count} · 누락 {status.missing_count}\n"
                "SQLite는 파생 인덱스입니다. 원본을 확인한 뒤 인덱스를 다시 만드세요."
            ),
        )

    @Slot()
    def _refresh_fuzzing_view(self) -> None:
        if not hasattr(self, "fuzz_job_table"):
            return
        selected = self._selected_fuzz_job()
        selected_id = str(selected.get("job_id", "")) if selected else ""
        layout = WorkspaceLayout(self.workspace_input.text().strip() or "workspaces")
        if not layout.root.exists():
            self._fuzz_jobs = []
            self._fuzz_corpus = []
            self._fuzz_crashes = []
            self.fuzz_job_table.setRowCount(0)
            self.fuzz_corpus_table.setRowCount(0)
            self.fuzz_crash_table.setRowCount(0)
            return
        try:
            self._fuzz_jobs = FuzzingWorkspace(layout.root).list_jobs(limit=500)
        except (OSError, FuzzingError) as exc:
            self._fuzz_jobs = []
            self.fuzz_summary.setText(f"Fuzzing Workspace를 읽지 못했습니다: {exc}")
        self.fuzz_job_table.setRowCount(len(self._fuzz_jobs))
        selected_row = 0
        for row_index, job in enumerate(self._fuzz_jobs):
            statistics = job.get("statistics")
            target = job.get("target")
            values = (
                job.get("status", ""),
                job.get("updated_at", ""),
                job.get("name", ""),
                job.get("engine", ""),
                target.get("name", "") if isinstance(target, dict) else "",
                (
                    statistics.get("corpus_entries", 0)
                    if isinstance(statistics, dict)
                    else 0
                ),
                (
                    statistics.get("crash_records", 0)
                    if isinstance(statistics, dict)
                    else 0
                ),
                job.get("job_id", ""),
            )
            self._set_table_row(self.fuzz_job_table, row_index, values)
            if job.get("job_id") == selected_id:
                selected_row = row_index
        self.fuzz_job_table.resizeColumnsToContents()
        if self._fuzz_jobs:
            self.fuzz_job_table.setCurrentCell(selected_row, 0)
        else:
            self._fuzz_corpus = []
            self._fuzz_crashes = []
            self.fuzz_corpus_table.setRowCount(0)
            self.fuzz_crash_table.setRowCount(0)
            self.fuzz_summary.setText(
                "등록된 외부 Fuzz Job이 없습니다. 리포트 분류와 내장 입력 테스트는 Job 없이 실행할 수 있습니다."
            )

    @Slot(int, int, int, int)
    def _show_selected_fuzz_job(
        self,
        current_row: int,
        _current_column: int,
        _previous_row: int,
        _previous_column: int,
    ) -> None:
        if current_row < 0 or current_row >= len(self._fuzz_jobs):
            return
        job = self._fuzz_jobs[current_row]
        job_id = str(job.get("job_id", ""))
        workspace = FuzzingWorkspace(
            self.workspace_input.text().strip() or "workspaces"
        )
        try:
            self._fuzz_corpus = workspace.list_corpus(job_id, limit=1_000)
            self._fuzz_crashes = workspace.list_crashes(job_id, limit=1_000)
        except (OSError, FuzzingError) as exc:
            self.fuzz_summary.setText(f"선택한 Fuzz Job을 읽지 못했습니다: {exc}")
            return
        statistics = job.get("statistics")
        unique_buckets = (
            statistics.get("unique_crash_buckets", 0)
            if isinstance(statistics, dict)
            else 0
        )
        self.fuzz_summary.setText(
            f"{job.get('name', '')} · {job.get('engine', '')} · "
            f"reported status {job.get('status', '')}\n"
            f"Corpus {len(self._fuzz_corpus)}건 · Crash {len(self._fuzz_crashes)}건 · "
            f"Bucket {unique_buckets}개\n"
            "Job 상태와 Crash는 외부 실행기가 보고한 기록입니다."
        )
        self.fuzz_corpus_table.setRowCount(len(self._fuzz_corpus))
        for row_index, entry in enumerate(self._fuzz_corpus):
            stored = entry.get("object")
            values = (
                entry.get("created_at", ""),
                entry.get("origin", ""),
                entry.get("source_name", ""),
                stored.get("bytes", 0) if isinstance(stored, dict) else 0,
                stored.get("sha256", "") if isinstance(stored, dict) else "",
            )
            self._set_table_row(self.fuzz_corpus_table, row_index, values)
        self.fuzz_corpus_table.resizeColumnsToContents()
        self.fuzz_crash_table.setRowCount(len(self._fuzz_crashes))
        for row_index, crash in enumerate(self._fuzz_crashes):
            facts = crash.get("reported_facts")
            bucket = crash.get("bucket")
            stored_input = crash.get("input")
            values = (
                crash.get("recorded_at", ""),
                facts.get("crash_type", "") if isinstance(facts, dict) else "",
                facts.get("signature", "") if isinstance(facts, dict) else "",
                bucket.get("bucket_id", "") if isinstance(bucket, dict) else "",
                bucket.get("occurrence", 0) if isinstance(bucket, dict) else 0,
                (
                    stored_input.get("sha256", "")
                    if isinstance(stored_input, dict)
                    else ""
                ),
                crash.get("crash_id", ""),
            )
            self._set_table_row(self.fuzz_crash_table, row_index, values)
        self.fuzz_crash_table.resizeColumnsToContents()

    @Slot()
    def _change_fuzz_input_format(self) -> None:
        self.fuzz_sample_controls.setVisible(self.fuzz_input_format.currentData() not in ("policy", "pe"))
        self._set_fuzz_input_sample(None)

    def _set_fuzz_input_sample(self, path: Path | None, *, example: str = "default") -> None:
        self._fuzz_input_sample = path
        self._fuzz_input_example = example
        if path is not None:
            label = f"샘플: {path.name}"
        elif example == SECLISTS_TABLE_EXAMPLE:
            label = "SecLists · HTML 표 태그 이름 9개"
        else:
            label = "기본 예제 · UTF-8 · 파일은 64 KiB 이하"
        self.fuzz_sample_label.setText(label)
        self.fuzz_sample_reset.setEnabled(path is not None or example != "default")
        self.fuzz_self_test_table.setRowCount(0)
        self.fuzz_self_test_summary.setText("실행하면 검사 결과가 표시됩니다.")

    @Slot()
    def _choose_fuzz_input_sample(self) -> None:
        kind = self.fuzz_input_format.currentData()
        if kind in ("policy", "pe"):
            return
        choice, _ = QFileDialog.getOpenFileName(
            self, "입력 테스트에 쓸 샘플 파일", "", f"{kind.upper()} (*.{kind})",
        )
        if choice:
            self._set_fuzz_input_sample(Path(choice))

    @Slot()
    def _run_fuzz_self_test(self) -> None:
        kind = self.fuzz_input_format.currentData()
        table = self.fuzz_self_test_table
        try:
            if kind == "policy":
                results = run_policy_input_tests()
            elif kind == "pe":
                results = run_pe_input_tests()
            else:
                results = run_document_input_tests(kind, self._fuzz_input_sample, example=self._fuzz_input_example)
        except DocumentInputError as exc:
            table.setRowCount(0)
            self.fuzz_self_test_summary.setText(f"샘플을 검사할 수 없습니다: {exc}")
            return
        passed = sum(case.passed for case in results)
        self.fuzz_self_test_summary.setText(
            f"{self.fuzz_input_format.currentText()} · {len(results)}건 · "
            f"통과 {passed} · 실패 {len(results) - passed}"
        )
        labels = {"accepted": "수락", "rejected": "거부", "changed": "값 변경", "error": "예외"}
        table.setRowCount(len(results))
        for row, case in enumerate(sorted(results, key=lambda item: item.passed)):
            self._set_table_row(table, row, (
                case.name, labels[case.expected], labels[case.actual],
                "통과" if case.passed else "실패", case.detail,
            ))
        table.scrollToTop()

    @Slot()
    def _create_fuzz_job(self) -> None:
        target = self.target_input.text().strip()
        if not target or is_http_url(target) or not Path(target).expanduser().is_file():
            target, _ = QFileDialog.getOpenFileName(
                self,
                "Fuzz Job 대상 파일 선택",
            )
        if not target:
            return
        engine, accepted = QInputDialog.getText(
            self,
            "Fuzz Engine",
            "외부 Engine/Adapter 식별자:",
            text="libfuzzer",
        )
        if not accepted:
            return
        profile, accepted = QInputDialog.getText(
            self,
            "Harness Profile",
            "Harness Profile 식별자:",
            text="default-harness",
        )
        if not accepted:
            return
        layout = WorkspaceLayout(self.workspace_input.text().strip() or "workspaces")
        try:
            layout.initialize()
            job = FuzzingWorkspace(layout.root).create_job(
                target,
                engine=engine,
                harness_profile=profile,
            )
        except (OSError, FuzzingError) as exc:
            QMessageBox.critical(self, "Fuzz Job 생성 실패", str(exc))
            return
        self._rebuild_workspace_index(silent=True)
        self.statusBar().showMessage(
            f"Fuzz Job을 구성했습니다: {job['job_id']} · 대상은 실행하지 않았습니다."
        )

    @Slot()
    def _add_fuzz_corpus(self) -> None:
        job = self._selected_fuzz_job()
        if job is None:
            QMessageBox.information(self, "Fuzz Corpus", "먼저 Fuzz Job을 선택하세요.")
            return
        source, _ = QFileDialog.getOpenFileName(self, "Corpus 입력 파일 선택")
        if not source:
            return
        try:
            result = FuzzingWorkspace(
                self.workspace_input.text().strip() or "workspaces"
            ).add_corpus(str(job["job_id"]), source)
        except (OSError, FuzzingError) as exc:
            QMessageBox.critical(self, "Fuzz Corpus 추가 실패", str(exc))
            return
        self._rebuild_workspace_index(silent=True)
        action = "중복 확인" if result.deduplicated else "보존"
        self.statusBar().showMessage(
            f"Corpus 입력을 {action}했습니다: {result.document['entry_id']}"
        )

    @Slot()
    def _record_fuzz_crash(self) -> None:
        job = self._selected_fuzz_job()
        if job is None:
            QMessageBox.information(self, "Fuzz Crash", "먼저 Fuzz Job을 선택하세요.")
            return
        source, _ = QFileDialog.getOpenFileName(self, "외부 Crash 입력 파일 선택")
        if not source:
            return
        crash_type, accepted = QInputDialog.getText(
            self,
            "외부 Crash 유형",
            "Engine이 보고한 Crash 유형:",
        )
        if not accepted:
            return
        signature, accepted = QInputDialog.getText(
            self,
            "외부 Crash Signature",
            "Engine이 보고한 Signature/Bucket 근거:",
        )
        if not accepted:
            return
        self._store_fuzz_crash(str(job["job_id"]), source, {"crash_type": crash_type, "signature": signature})

    @Slot(object)
    def _record_fuzz_crash_report(self, row: CrashReportRow) -> None:
        job = self._selected_fuzz_job()
        if job is None:
            QMessageBox.information(self, "Crash 리포트", "먼저 기록할 Fuzz Job을 선택하세요.")
            return
        if row.classification is None or row.snapshot is None:
            return
        source, _ = QFileDialog.getOpenFileName(self, "이미 있는 외부 Crash 입력 파일 선택")
        if source:
            self._store_fuzz_crash(
                str(job["job_id"]), source, row.classification.record_crash_kwargs(), report=row.snapshot,
            )

    def _store_fuzz_crash(
        self, job_id: str, source: str, fields: dict[str, str], *, report: CrashReportSnapshot | None = None,
    ) -> None:
        try:
            crash = FuzzingWorkspace(
                self.workspace_input.text().strip() or "workspaces"
            ).record_crash(
                job_id,
                source,
                report=report,
                **fields,
            )
        except (OSError, FuzzingError) as exc:
            QMessageBox.critical(self, "Fuzz Crash 기록 실패", str(exc))
            return
        self._rebuild_workspace_index(silent=True)
        self.statusBar().showMessage(
            f"외부 Crash를 기록했습니다: {crash['crash_id']} · 재현하지 않았습니다."
        )

    @Slot()
    def _transition_fuzz_job(self) -> None:
        job = self._selected_fuzz_job()
        if job is None:
            QMessageBox.information(self, "Fuzz 상태", "먼저 Fuzz Job을 선택하세요.")
            return
        status, accepted = QInputDialog.getItem(
            self,
            "외부 Fuzz 상태",
            "외부 실행기가 보고한 새 상태:",
            ["running", "paused", "completed", "failed", "cancelled"],
            0,
            False,
        )
        if not accepted:
            return
        reason, accepted = QInputDialog.getText(
            self,
            "상태 기록 근거",
            "외부 상태를 기록하는 이유:",
        )
        if not accepted:
            return
        try:
            updated = FuzzingWorkspace(
                self.workspace_input.text().strip() or "workspaces"
            ).transition_job(str(job["job_id"]), status, reason=reason)
        except (OSError, FuzzingError) as exc:
            QMessageBox.critical(self, "Fuzz 상태 기록 실패", str(exc))
            return
        self._rebuild_workspace_index(silent=True)
        self.statusBar().showMessage(
            f"외부 상태를 {updated['status']}로 기록했습니다. 프로세스는 시작하지 않았습니다."
        )

    @Slot()
    def _verify_fuzz_job(self) -> None:
        job = self._selected_fuzz_job()
        if job is None:
            QMessageBox.information(self, "Fuzz 검증", "먼저 Fuzz Job을 선택하세요.")
            return
        try:
            report = FuzzingWorkspace(
                self.workspace_input.text().strip() or "workspaces"
            ).verify_job(str(job["job_id"]))
        except (OSError, FuzzingError) as exc:
            QMessageBox.critical(self, "Fuzz 무결성 검증 실패", str(exc))
            return
        counts = report["counts"]
        message = (
            f"검증 {counts['verified']} · 변경 {counts['changed']} · "
            f"누락 {counts['missing']} · 잘못됨 {counts['invalid']}\n\n"
            "읽기 전용 시점 검증이며 파일 실행·복구·Crash 재현·취약점 확정을 "
            "수행하지 않았습니다."
        )
        if report["healthy"]:
            QMessageBox.information(self, "Fuzz 무결성 검증", message)
        else:
            QMessageBox.warning(self, "Fuzz 무결성 검증", message)

    def _selected_fuzz_job(self) -> dict | None:
        if not hasattr(self, "fuzz_job_table"):
            return None
        row = self.fuzz_job_table.currentRow()
        if row < 0 or row >= len(self._fuzz_jobs):
            return None
        return self._fuzz_jobs[row]

    @Slot()
    def _refresh_workspace_view(self) -> None:
        if not hasattr(self, "workspace_summary"):
            return
        layout = WorkspaceLayout(self.workspace_input.text().strip() or "workspaces")
        if not layout.root.exists():
            self.workspace_summary.setText(
                f"아직 생성되지 않은 작업공간: {layout.root}\n분석 시작 또는 폴더 열기를 누르면 사건 구조를 생성합니다."
            )
            self.workspace_tree.clear()
            self._workspace_records = []
            self.workspace_catalog_table.setRowCount(0)
            self._refresh_fuzzing_view()
            return
        try:
            snapshot = layout.snapshot()
        except OSError as exc:
            self.workspace_summary.setText(f"작업공간을 읽지 못했습니다: {exc}")
            return
        self.workspace_summary.setText(
            f"{snapshot.name}\n{snapshot.root}\n"
            f"분석 이력 {snapshot.history_count}건 · 도구 실행 {snapshot.run_count}건 · "
            f"동적 세션 {snapshot.dynamic_session_count}건 · Fuzz Job "
            f"{snapshot.fuzz_job_count}건 · 사건 {snapshot.case_count}건 · "
            f"보고서 {snapshot.report_count}건\n"
            f"SQLite 파생 인덱스 {snapshot.index_status} · {snapshot.index_count}건 · "
            f"마지막 재구축 {snapshot.indexed_at or '-'}\n"
            "JSON·로그·캡처·보고서가 원본이며 SQLite는 언제든 다시 만들 수 있습니다."
        )
        purposes = (
            "완료·실패·취소 분석 이력", "플러그인 실행별 원본 로그",
            "Windows Sandbox 격리 실행과 행위 Telemetry",
            "실행과 분리된 Fuzzing Job·Corpus·Crash 기록",
            "여러 분석을 묶은 사건 파일", "HTML/PDF 조사 보고서", "수동 내보내기 산출물",
        )
        self.workspace_tree.clear()
        for path, purpose in zip(snapshot.directories, purposes):
            item = QTreeWidgetItem([Path(path).name, path, purpose])
            item.setData(0, Qt.ItemDataRole.UserRole, path)
            self.workspace_tree.addTopLevelItem(item)
        for column in range(3):
            self.workspace_tree.resizeColumnToContents(column)
        database = WorkspaceDatabase(layout.root)
        try:
            self._workspace_records = database.list_records(limit=500)
        except WorkspaceDatabaseError:
            self._workspace_records = []
        self.workspace_catalog_table.setRowCount(len(self._workspace_records))
        for row_index, record in enumerate(self._workspace_records):
            values = (
                record.kind,
                record.created_at,
                record.status,
                record.title,
                record.target,
                record.relative_path,
                record.source_sha256,
            )
            self._set_table_row(
                self.workspace_catalog_table,
                row_index,
                values,
            )
        self.workspace_catalog_table.resizeColumnsToContents()
        self._refresh_fuzzing_view()

    @Slot()
    def _target_changed(self) -> None:
        url = is_http_url(self.target_input.text().strip())
        self.target_kind.setText("대상 유형: Web URL" if url else "대상 유형: File")
        self.map_site.setEnabled(url)
        self.approve_network.setEnabled(url)
        self.allow_private.setEnabled(url)
        self.decompile_with_ghidra.setEnabled(not url)
        self.verify_authenticode_offline.setEnabled(not url)
        self.approve_authenticode_trust.setEnabled(not url)
        self.check_authenticode_revocation_online.setEnabled(not url)
        self.approve_authenticode_network.setEnabled(not url)
        self.dynamic_sandbox.setEnabled(not url)
        self.dynamic_vm_agent.setEnabled(not url)
        self.approve_dynamic_execution.setEnabled(not url)
        self.dynamic_anti_debug.setEnabled(not url)
        self.approve_dynamic_anti_debug.setEnabled(not url)
        self.dynamic_network.setEnabled(not url)
        self.dynamic_sysmon.setEnabled(not url)
        self.accept_sysmon_eula.setEnabled(not url)
        self.dynamic_duration.setEnabled(not url)
        if not url:
            self.map_site.setChecked(False)
            self.approve_network.setChecked(False)
            self.allow_private.setChecked(False)
        else:
            self.decompile_with_ghidra.setChecked(False)
            self.verify_authenticode_offline.setChecked(False)
            self.approve_authenticode_trust.setChecked(False)
            self.check_authenticode_revocation_online.setChecked(False)
            self.approve_authenticode_network.setChecked(False)
            self.dynamic_sandbox.setChecked(False)
            self.dynamic_vm_agent.setChecked(False)
            self.approve_dynamic_execution.setChecked(False)
            self.dynamic_anti_debug.setChecked(False)
            self.approve_dynamic_anti_debug.setChecked(False)
            self.dynamic_network.setChecked(False)
            self.dynamic_sysmon.setChecked(False)
            self.accept_sysmon_eula.setChecked(False)
        self._authenticode_options_changed()
        self._dynamic_options_changed()

    @Slot(bool)
    def _sandbox_toggled(self, checked: bool) -> None:
        if checked and self.dynamic_vm_agent.isChecked():
            self.dynamic_vm_agent.setChecked(False)
        self._dynamic_options_changed()

    @Slot(bool)
    def _vm_agent_toggled(self, checked: bool) -> None:
        if checked and self.dynamic_sandbox.isChecked():
            self.dynamic_sandbox.setChecked(False)
        self._dynamic_options_changed()

    @Slot()
    def _browse_vm_agent_profile(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "VM Agent Profile 선택",
            "",
            "JSON (*.json);;모든 파일 (*)",
        )
        if not path:
            return
        self.vm_agent_profile_input.setText(path)
        availability = detect_vm_agent(path)
        self.vm_agent_status_label.setText(availability.message)

    @Slot(bool)
    def _authenticode_options_changed(self, _checked: bool = False) -> None:
        is_file = not is_http_url(self.target_input.text().strip())
        enabled = (
            is_file
            and self.verify_authenticode_offline.isChecked()
        )
        self.approve_authenticode_trust.setEnabled(enabled)
        self.check_authenticode_revocation_online.setEnabled(enabled)
        if not enabled:
            self.approve_authenticode_trust.setChecked(False)
            self.check_authenticode_revocation_online.setChecked(False)
        network_enabled = (
            enabled and self.check_authenticode_revocation_online.isChecked()
        )
        self.approve_authenticode_network.setEnabled(network_enabled)
        if not network_enabled:
            self.approve_authenticode_network.setChecked(False)

    @Slot(bool)
    def _dynamic_options_changed(self, _checked: bool = False) -> None:
        is_file = not is_http_url(self.target_input.text().strip())
        sandbox_enabled = is_file and self.dynamic_sandbox.isChecked()
        vm_enabled = is_file and self.dynamic_vm_agent.isChecked()
        enabled = sandbox_enabled or vm_enabled
        self.approve_dynamic_execution.setEnabled(enabled)
        self.dynamic_network.setEnabled(enabled)
        self.dynamic_duration.setEnabled(enabled)
        self.dynamic_sysmon.setEnabled(sandbox_enabled)
        self.dynamic_anti_debug.setEnabled(vm_enabled)
        self.approve_dynamic_anti_debug.setEnabled(
            vm_enabled and self.dynamic_anti_debug.isChecked()
        )
        self.accept_sysmon_eula.setEnabled(
            sandbox_enabled and self.dynamic_sysmon.isChecked()
        )
        self.vm_agent_profile_input.setEnabled(vm_enabled)
        self.vm_agent_profile_browse.setEnabled(vm_enabled)
        if not enabled:
            self.approve_dynamic_execution.setChecked(False)
            self.dynamic_network.setChecked(False)
        if not vm_enabled:
            self.dynamic_anti_debug.setChecked(False)
            self.approve_dynamic_anti_debug.setChecked(False)
        elif not self.dynamic_anti_debug.isChecked():
            self.approve_dynamic_anti_debug.setChecked(False)
        if not sandbox_enabled:
            self.dynamic_sysmon.setChecked(False)
            self.accept_sysmon_eula.setChecked(False)
        elif not self.dynamic_sysmon.isChecked():
            self.accept_sysmon_eula.setChecked(False)

    @Slot()
    def _apply_selected_policy(self) -> None:
        selector = self.policy_selector.currentData()
        if not isinstance(selector, str):
            return
        try:
            policy = load_policy(selector)
            self._apply_policy_to_controls(policy)
        except AnalysisPolicyError as exc:
            QMessageBox.warning(self, "분석 정책 적용 실패", str(exc))

    @Slot()
    def _load_policy_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "TWILIGHT Analysis Policy 선택",
            "",
            "JSON (*.json);;모든 파일 (*)",
        )
        if not path:
            return
        try:
            policy = load_policy(path)
            self._apply_policy_to_controls(policy)
        except AnalysisPolicyError as exc:
            QMessageBox.warning(self, "분석 정책 불러오기 실패", str(exc))

    @Slot()
    def _save_current_policy(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self,
            "현재 분석 설정을 정책 JSON으로 저장",
            "twilight-analysis-policy.json",
            "JSON (*.json)",
        )
        if not path:
            return
        target = self.target_input.text().strip().casefold()
        applicable = ("url",) if target.startswith(("http://", "https://")) else ("file",)
        try:
            policy = policy_from_options(
                Path(path).stem[:64] or "Custom Policy",
                "Saved from the TWILIGHT GUI. Every approval must be confirmed again per run.",
                self._current_policy_options(),
                applicable_targets=applicable,
                source="gui-export",
            )
            saved = write_policy(policy, path)
        except (OSError, AnalysisPolicyError) as exc:
            QMessageBox.critical(self, "분석 정책 저장 실패", str(exc))
            return
        self.statusBar().showMessage(f"Analysis Policy를 저장했습니다: {saved}")

    def _apply_policy_to_controls(self, policy: AnalysisPolicy) -> None:
        target = self.target_input.text().strip().casefold()
        target_kind = "url" if target.startswith(("http://", "https://")) else "file"
        if target and "any" not in policy.applicable_targets and target_kind not in policy.applicable_targets:
            raise AnalysisPolicyError(
                f"{policy.name} 정책은 현재 {target_kind} 대상에 적용할 수 없습니다"
            )
        options = policy.options
        self.recommended.setChecked(bool(options["with_recommended"]))
        self.decompile_with_ghidra.setChecked(
            bool(options["decompile_with_ghidra"])
        )
        self.verify_authenticode_offline.setChecked(
            bool(options["verify_authenticode_offline"])
        )
        self.check_authenticode_revocation_online.setChecked(
            bool(options["check_authenticode_revocation_online"])
        )
        self.map_site.setChecked(bool(options["map_site"]))
        self.max_pages.setValue(int(options["crawl_max_pages"]))
        self.max_depth.setValue(int(options["crawl_max_depth"]))
        self.dynamic_sandbox.setChecked(bool(options["dynamic_sandbox"]))
        self.dynamic_vm_agent.setChecked(bool(options["dynamic_vm_agent"]))
        self.dynamic_anti_debug.setChecked(
            bool(options["dynamic_anti_debug_observation"])
        )
        self.dynamic_duration.setValue(int(options["dynamic_duration_seconds"]))
        self.dynamic_network.setChecked(bool(options["dynamic_allow_network"]))
        self.dynamic_sysmon.setChecked(bool(options["dynamic_use_sysmon"]))
        self._policy_plugin_ids = tuple(str(value) for value in options["plugin_ids"])

        self.approve_network.setChecked(False)
        self.allow_private.setChecked(False)
        self.approve_risk.setChecked(False)
        self.approve_isolated_execution.setChecked(False)
        self.approve_authenticode_trust.setChecked(False)
        self.approve_authenticode_network.setChecked(False)
        self.approve_dynamic_execution.setChecked(False)
        self.approve_dynamic_anti_debug.setChecked(False)
        self.accept_sysmon_eula.setChecked(False)
        self.vm_agent_profile_input.clear()
        self._selected_policy = policy
        self._authenticode_options_changed()
        self._dynamic_options_changed()
        plugin_note = (
            f" · 고정 Plugin {', '.join(self._policy_plugin_ids)}"
            if self._policy_plugin_ids
            else ""
        )
        self.policy_status_label.setText(
            f"{policy.name} · {policy.digest[:16]} · 위험 승인 전부 해제{plugin_note}\n"
            "Network·사설 Scope·Active Plugin·WSL2/Docker/VM·Authenticode Trust·"
            "Authenticode OCSP/CRL Network·Sandbox/VM Agent 실행·"
            "Anti-Debug Observer·Sysmon EULA는 "
            "실행마다 다시 확인해야 합니다."
        )

    def _current_policy_options(self) -> dict[str, object]:
        selected_plugins = tuple(self.tool_manager.selected_plugin_ids())
        plugin_ids = list(
            dict.fromkeys((*self._policy_plugin_ids, *selected_plugins))
        )
        options = dict(MANAGED_DEFAULTS)
        options.update(
            {
                "map_site": self.map_site.isChecked(),
                "crawl_max_pages": self.max_pages.value(),
                "crawl_max_depth": self.max_depth.value(),
                "with_recommended": self.recommended.isChecked(),
                "plugin_ids": plugin_ids,
                "verify_authenticode_offline": (
                    self.verify_authenticode_offline.isChecked()
                ),
                "check_authenticode_revocation_online": (
                    self.check_authenticode_revocation_online.isChecked()
                ),
                "decompile_with_ghidra": self.decompile_with_ghidra.isChecked(),
                "dynamic_sandbox": self.dynamic_sandbox.isChecked(),
                "dynamic_vm_agent": self.dynamic_vm_agent.isChecked(),
                "dynamic_anti_debug_observation": (
                    self.dynamic_anti_debug.isChecked()
                ),
                "dynamic_allow_network": self.dynamic_network.isChecked(),
                "dynamic_duration_seconds": self.dynamic_duration.value(),
                "dynamic_use_sysmon": self.dynamic_sysmon.isChecked(),
            }
        )
        return options

    @Slot()
    def _start_analysis(self) -> None:
        if (
            self._ctf_copilot_worker is not None
            and self._ctf_copilot_worker.isRunning()
        ):
            QMessageBox.information(
                self,
                "CTF Copilot 진행 중",
                "현재 로컬 모델 응답이 끝난 뒤 새 분석을 시작하세요.",
            )
            return
        if self._update_worker is not None:
            QMessageBox.information(
                self,
                "Trusted Update 진행 중",
                "현재 Update 확인 또는 Stage가 끝난 뒤 분석을 시작하세요.",
            )
            return
        if self.dynamic_network.isChecked():
            answer = QMessageBox.warning(
                self,
                "동적 세션 Network 확인",
                "격리 동적 세션 Network를 켜면 대상이 Host의 내부 Network에 접근할 수 "
                "있습니다. 소유·허가 범위에서 이 연결이 꼭 필요한 경우에만 계속하세요.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        plugin_ids = tuple(
            dict.fromkeys(
                (
                    *self._policy_plugin_ids,
                    *self.tool_manager.selected_plugin_ids(),
                )
            )
        )
        request = AnalysisRequest(
            target=self.target_input.text().strip(),
            approve_network=self.approve_network.isChecked(),
            allow_private_target=self.allow_private.isChecked(),
            map_site=self.map_site.isChecked(),
            crawl_max_pages=self.max_pages.value(),
            crawl_max_depth=self.max_depth.value(),
            with_recommended=self.recommended.isChecked(),
            plugin_ids=plugin_ids,
            workspace=Path(self.workspace_input.text().strip() or "workspaces"),
            approve_risk=self.approve_risk.isChecked(),
            approve_isolated_execution=self.approve_isolated_execution.isChecked(),
            verify_authenticode_offline=(
                self.verify_authenticode_offline.isChecked()
            ),
            approve_authenticode_trust=(
                self.approve_authenticode_trust.isChecked()
            ),
            check_authenticode_revocation_online=(
                self.check_authenticode_revocation_online.isChecked()
            ),
            approve_authenticode_network=(
                self.approve_authenticode_network.isChecked()
            ),
            decompile_with_ghidra=self.decompile_with_ghidra.isChecked(),
            dynamic_sandbox=self.dynamic_sandbox.isChecked(),
            dynamic_vm_agent=self.dynamic_vm_agent.isChecked(),
            vm_agent_profile=(
                Path(self.vm_agent_profile_input.text().strip())
                if (
                    self.dynamic_vm_agent.isChecked()
                    and self.vm_agent_profile_input.text().strip()
                )
                else None
            ),
            approve_dynamic_execution=self.approve_dynamic_execution.isChecked(),
            dynamic_anti_debug_observation=(
                self.dynamic_anti_debug.isChecked()
            ),
            approve_dynamic_anti_debug_observation=(
                self.approve_dynamic_anti_debug.isChecked()
            ),
            dynamic_allow_network=self.dynamic_network.isChecked(),
            dynamic_duration_seconds=self.dynamic_duration.value(),
            dynamic_use_sysmon=self.dynamic_sysmon.isChecked(),
            accept_sysmon_eula=self.accept_sysmon_eula.isChecked(),
        )
        effective_policy = self._selected_policy or policy_from_options(
            "GUI Ad-hoc",
            "Options captured directly from this GUI run.",
            request_options(request),
            source="gui-ad-hoc",
        )
        request = replace(
            request,
            policy_snapshot=snapshot_for_request(request, effective_policy),
        )
        try:
            request.validate()
        except ValueError as exc:
            QMessageBox.warning(self, "분석 설정 확인", str(exc))
            return

        try:
            WorkspaceLayout(request.workspace).initialize()
        except OSError as exc:
            QMessageBox.critical(self, "작업공간 생성 실패", str(exc))
            return

        if is_http_url(request.target):
            try:
                scope_file = self.bounty_page.scope_file_for_analysis(request.workspace)
            except (ScopeError, OSError) as exc:
                QMessageBox.warning(self, "범위 확인", f"버그바운티 범위 규칙을 확인하세요: {exc}")
                return
            if scope_file is not None:
                request = replace(request, scope_file=scope_file)

        self._set_running(True)
        self._active_request = request
        self._last_progress = 0
        self._last_stage = "분석 준비"
        self.summary_view.setHtml("<p>분석을 준비하고 있습니다…</p>")
        activity_status = (
                "능동 검사 및 격리 Executor 승인됨 · 실제 실행 여부 확인 중…"
                if request.approve_risk and request.approve_isolated_execution
                else "능동 검사 승인됨 · 격리 Executor는 승인하지 않음"
                if request.approve_risk
                else "격리 Executor 승인됨 · 능동 검사는 승인하지 않음"
                if request.approve_isolated_execution
                else "능동 검사·격리 Executor 승인 안 함 · 읽기 전용 Host 분석만 요청합니다."
        )
        if request.approve_authenticode_trust:
            activity_status += (
                " · Authenticode Trust Store 조회 승인됨"
            )
        if request.approve_authenticode_network:
            activity_status += " · Authenticode OCSP/CRL 네트워크 승인됨"
        if request.dynamic_sandbox or request.dynamic_vm_agent:
            backend = (
                "Windows Sandbox"
                if request.dynamic_sandbox
                else "VM Agent ETW"
            )
            activity_status += (
                f" · {backend} 실행 승인됨"
                if request.approve_dynamic_execution
                else f" · {backend} 선택됨, 실행 승인 안 함"
            )
        if request.dynamic_anti_debug_observation:
            activity_status += (
                " · 동적 Anti-Debug Observer 승인됨"
                if request.approve_dynamic_anti_debug_observation
                else " · 동적 Anti-Debug 선택됨, Observer 승인 안 함"
            )
        self.active_status_label.setText(activity_status)
        self._worker = AnalysisWorker(request, self)
        self._worker.result_ready.connect(self._analysis_finished)
        self._worker.failed.connect(self._analysis_failed)
        self._worker.cancelled.connect(self._analysis_cancelled)
        self._worker.progress_changed.connect(self._analysis_progress)
        self._worker.finished.connect(self._worker_finished)
        self._worker.start()

    @Slot(object)
    def _analysis_finished(self, result) -> None:
        history_error = None
        if self._active_request is not None:
            try:
                HistoryStore(self._active_request.workspace).record_success(
                    self._active_request, result
                )
            except OSError as exc:
                history_error = exc
        self._display_result(result)
        self._rebuild_workspace_index(silent=True)
        self.statusBar().showMessage(
            f"분석 완료 · 이력 저장 실패: {history_error}"
            if history_error is not None
            else "분석을 완료했습니다."
        )
        self._refresh_history()
        self._refresh_workspace_view()

    def _display_result(self, result) -> None:
        self._current_result = result
        self.report_button.setEnabled(
            isinstance(result, (AnalysisResult, IntegratedAnalysisResult))
        )
        self.json_report_button.setEnabled(
            isinstance(result, (AnalysisResult, IntegratedAnalysisResult))
        )
        self.case_button.setEnabled(isinstance(result, IntegratedAnalysisResult))
        self.summary_view.setHtml(summary_html(result))
        self.raw_json.setPlainText(result_json(result))
        self.surface_graph.setHtml(
            render_surface_map_html(getattr(result, "surface_map", None))
        )
        self._populate_surface(result)
        self._populate_findings(result)
        self._populate_disassembly(result)
        self._populate_anti_debug(result)
        self._populate_control_flow(result)
        self._populate_reverse_workspace(result)
        self._populate_pe_metadata_analysis(result)
        self._populate_packet_analysis(result)
        self._populate_har_analysis(result)
        self._populate_openapi_analysis(result)
        self._populate_graphql_analysis(result)
        self._populate_activity(result)
        self._populate_analysis_policy(result)
        self._populate_dynamic_analysis(result)
        self._populate_history_comparison(result)
        self._select_result_page(
            self.reverse_panel
            if getattr(getattr(result, "primary", result), "disassembly", None)
            else self.summary_view
        )

    def _populate_analysis_policy(self, result) -> None:
        primary = getattr(result, "primary", result)
        snapshot = getattr(primary, "analysis_policy", None)
        if not isinstance(snapshot, dict):
            self.analysis_policy_view.setPlainText(
                "이 구버전 결과에는 Analysis Policy Snapshot이 없습니다. 기존 Evidence는 그대로 호환됩니다."
            )
            return
        options = snapshot.get("options")
        options = options if isinstance(options, dict) else {}
        approvals = snapshot.get("run_authorizations")
        approvals = approvals if isinstance(approvals, dict) else {}
        lines = [
            str(snapshot.get("name") or "Analysis Policy"),
            "",
            f"Source: {snapshot.get('source') or '-'}",
            f"Policy Digest: {snapshot.get('policy_digest') or '-'}",
            f"Run Configuration Digest: {snapshot.get('run_configuration_digest') or '-'}",
            f"재실행 시 새 승인 필요: {'예' if snapshot.get('replay_requires_fresh_approval') else '아니오'}",
            "",
            "유효 옵션:",
            json.dumps(options, ensure_ascii=False, indent=2),
            "",
            "이 실행에서 기록된 승인 상태:",
            json.dumps(approvals, ensure_ascii=False, indent=2),
            "",
            str(snapshot.get("boundary") or ""),
        ]
        self.analysis_policy_view.setPlainText("\n".join(lines))

    @Slot()
    def _export_investigation_report(self) -> None:
        if not isinstance(
            self._current_result, (AnalysisResult, IntegratedAnalysisResult)
        ):
            QMessageBox.information(self, "HTML 보고서", "먼저 분석을 완료하세요.")
            return
        primary = getattr(self._current_result, "primary", self._current_result)
        default_name = str(
            WorkspaceLayout(self.workspace_input.text().strip() or "workspaces").default_report_path(
                f"twilight-investigation-{primary.analysis_id}.html"
            )
        )
        path, _ = QFileDialog.getSaveFileName(
            self, "통합 조사 보고서 저장", default_name, "HTML (*.html)"
        )
        if not path:
            return
        try:
            saved = write_investigation_report(self._current_result, path)
        except OSError as exc:
            QMessageBox.critical(self, "보고서 저장 실패", str(exc))
            return
        self._rebuild_workspace_index(silent=True)
        self.statusBar().showMessage(f"HTML 보고서를 저장했습니다: {saved}")

    @Slot()
    def _export_investigation_json(self) -> None:
        if not isinstance(
            self._current_result, (AnalysisResult, IntegratedAnalysisResult)
        ):
            QMessageBox.information(self, "JSON 근거", "먼저 분석을 완료하세요.")
            return
        primary = getattr(self._current_result, "primary", self._current_result)
        default_name = str(
            WorkspaceLayout(self.workspace_input.text().strip() or "workspaces").default_export_path(
                f"twilight-investigation-{primary.analysis_id}.json"
            )
        )
        path, _ = QFileDialog.getSaveFileName(
            self, "통합 조사 JSON 저장", default_name, "JSON (*.json)"
        )
        if not path:
            return
        try:
            saved = write_investigation_json(self._current_result, path)
        except OSError as exc:
            QMessageBox.critical(self, "JSON 저장 실패", str(exc))
            return
        self._rebuild_workspace_index(silent=True)
        self.statusBar().showMessage(f"JSON 조사 근거를 저장했습니다: {saved}")

    @Slot()
    def _add_to_case(self) -> None:
        if not isinstance(self._current_result, IntegratedAnalysisResult):
            QMessageBox.information(self, "사건 작업공간", "먼저 심화 분석을 완료하세요.")
            return
        default_name = str(
            WorkspaceLayout(self.workspace_input.text().strip() or "workspaces").default_case_path()
        )
        path, _ = QFileDialog.getSaveFileName(
            self, "새 사건 생성 또는 기존 사건 선택", default_name, "TWILIGHT Case (*.json)"
        )
        if not path:
            return
        try:
            document = add_analysis_to_case(path, self._current_result)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            QMessageBox.critical(self, "사건 저장 실패", str(exc))
            return
        summary = case_summary(document)
        comparison = document["analyses"][-1].get("comparison_to_previous")
        detail = f"분석 {summary['analysis_count']}건 · 최대 위험 {summary['max_risk']}"
        if comparison:
            detail += f" · 위험 변화 {comparison['risk_delta']:+d}"
        self._populate_case_dashboard(document, Path(path))
        self._select_result_page(self.case_dashboard_panel)
        self._rebuild_workspace_index(silent=True)
        self.statusBar().showMessage(f"사건 작업공간을 갱신했습니다: {detail}")

    @Slot()
    def _open_case_dashboard(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "TWILIGHT 사건 열기", "", "TWILIGHT Case (*.json)"
        )
        if not path:
            return
        try:
            document = load_case(path)
            self._populate_case_dashboard(document, Path(path))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            QMessageBox.critical(self, "사건 열기 실패", str(exc))
            return
        self._select_result_page(self.case_dashboard_panel)
        self.statusBar().showMessage(f"사건 대시보드를 열었습니다: {path}")

    @Slot()
    def _export_case_handoff_html(self) -> None:
        if self._current_case_document is None or self._current_case_path is None:
            QMessageBox.information(self, "사건 HTML", "먼저 사건 파일을 여세요.")
            return
        default_name = str(
            WorkspaceLayout(
                self.workspace_input.text().strip() or "workspaces"
            ).default_report_path(
                f"twilight-case-handoff-{self._current_case_path.stem}.html"
            )
        )
        path, _ = QFileDialog.getSaveFileName(
            self, "사건 Handoff HTML 저장", default_name, "HTML (*.html)"
        )
        if not path:
            return
        try:
            saved = write_case_handoff_report(
                self._current_case_document,
                path,
                source_path=self._current_case_path,
            )
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, "사건 HTML 저장 실패", str(exc))
            return
        self._rebuild_workspace_index(silent=True)
        self.statusBar().showMessage(f"사건 Handoff HTML을 저장했습니다: {saved}")

    @Slot()
    def _export_case_handoff_json(self) -> None:
        if self._current_case_document is None or self._current_case_path is None:
            QMessageBox.information(self, "사건 JSON", "먼저 사건 파일을 여세요.")
            return
        default_name = str(
            WorkspaceLayout(
                self.workspace_input.text().strip() or "workspaces"
            ).default_export_path(
                f"twilight-case-handoff-{self._current_case_path.stem}.json"
            )
        )
        path, _ = QFileDialog.getSaveFileName(
            self, "사건 Handoff JSON 저장", default_name, "JSON (*.json)"
        )
        if not path:
            return
        try:
            saved = write_case_handoff_json(
                self._current_case_document,
                path,
                source_path=self._current_case_path,
            )
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, "사건 JSON 저장 실패", str(exc))
            return
        self._rebuild_workspace_index(silent=True)
        self.statusBar().showMessage(f"사건 Handoff JSON을 저장했습니다: {saved}")

    @Slot()
    def _verify_case_integrity(self) -> None:
        if self._current_case_document is None or self._current_case_path is None:
            QMessageBox.information(self, "사건 무결성", "먼저 사건 파일을 여세요.")
            return
        try:
            current = load_case(self._current_case_path)
            if current != self._current_case_document:
                raise ValueError(
                    "사건 파일이 열린 뒤 변경되었습니다. 다시 연 뒤 검증하세요."
                )
            report = build_case_integrity(
                self._current_case_document,
                source_path=self._current_case_path,
            )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            QMessageBox.critical(self, "사건 무결성 검증 실패", str(exc))
            return
        self._populate_case_integrity(report)
        self.statusBar().showMessage(report["summary"])

    def _populate_case_dashboard(self, document: dict, source: Path | None = None) -> None:
        dashboard = build_case_dashboard(document)
        self._current_case_document = copy.deepcopy(document)
        self._current_case_path = source
        enabled = source is not None
        self.case_html_report_button.setEnabled(enabled)
        self.case_json_report_button.setEnabled(enabled)
        self.case_integrity_button.setEnabled(enabled)
        self.case_integrity_table.setRowCount(0)
        self.case_integrity_summary.setText(
            "검증 대기 · 파일을 실행·복사하지 않으며 URL·UNC·장치 경로·심볼릭 링크는 자동 접근하지 않습니다."
        )
        summary = dashboard["summary"]
        case = dashboard["case"]
        source_text = f" · {source}" if source is not None else ""
        self.case_dashboard_summary.setText(
            f"{case['name'] or 'Unnamed case'}{source_text}\n"
            f"분석 {summary['analysis_count']}건 · 사건 최대 위험 {summary['max_risk']} · "
            f"최신 위험 {summary['latest_max_risk']} ({summary['latest_risk_delta']:+d}) · "
            f"도메인 {summary['unique_domain_count']}개(반복 {summary['recurring_domain_count']}) · "
            f"Alert {summary['unique_alert_count']}개(반복 {summary['recurring_alert_count']})\n"
            f"근거 연결 {summary['correlation_link_count']}건(강한 연결 {summary['strong_correlation_count']}) · "
            f"공통 지표 {summary['shared_indicator_count']}개 · "
            f"변화 {summary['progression_change_count']}건 · Pivot {summary['pivot_count']}개\n"
            "Progression은 사건 추가 순서이며 실제 공격 시각·인과관계가 아닙니다. "
            "연결 점수와 Pivot은 수동 조사 우선순위이며 악성 확정이 아닙니다."
        )
        rows = dashboard["analyses"]
        self.case_analysis_table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            levels = row["risk_levels"]
            values = (
                row["sequence"], row["analysis_id"], row["target_name"] or row["target_path"],
                row["added_at"], row["max_risk"], f"{row['risk_delta']:+d}", row["flow_count"],
                f"{levels['high']}/{levels['medium']}", row["domain_count"], row["alert_count"],
                ", ".join(row["new_domains"]), ", ".join(row["removed_domains"]),
                ", ".join(row["new_alerts"]), ", ".join(row["removed_alerts"]),
            )
            self._set_table_row(self.case_analysis_table, row_index, values)
        self.case_analysis_table.resizeColumnsToContents()

        for table, observations in (
            (self.case_domain_table, dashboard["domains"]),
            (self.case_alert_table, dashboard["alerts"]),
        ):
            table.setRowCount(len(observations))
            for row_index, row in enumerate(observations):
                values = (
                    row["value"], row["seen_count"], row["first_analysis_id"],
                    row["last_analysis_id"], "yes" if row["present_in_latest"] else "no",
                    row["state"], ", ".join(row["analysis_ids"]),
                )
                self._set_table_row(table, row_index, values)
            table.resizeColumnsToContents()

        correlation = dashboard["correlation"]
        edges = correlation["edges"]
        self.case_correlation_table.setRowCount(len(edges))
        for row_index, edge in enumerate(edges):
            values = (
                edge["strength"], edge["score"], edge["source_analysis_id"],
                edge["target_analysis_id"], edge["shared_count"], edge["reason"],
                "조사 후보 · 악성/인과 미확정",
            )
            self._set_table_row(self.case_correlation_table, row_index, values)
            strength_item = self.case_correlation_table.item(row_index, 0)
            if strength_item is not None and edge["strength"] == "strong":
                strength_item.setForeground(QColor("#d64545"))
        self.case_correlation_table.resizeColumnsToContents()

        indicators = correlation["shared_indicators"]
        self.case_shared_indicator_table.setRowCount(len(indicators))
        for row_index, indicator in enumerate(indicators):
            values = (
                indicator["type_label"], indicator["value"], indicator["weight"],
                indicator["analysis_count"], ", ".join(indicator["analysis_ids"]),
                ", ".join(indicator["sources"]),
                "yes" if indicator["standalone_link_allowed"] else "no · support only",
            )
            self._set_table_row(self.case_shared_indicator_table, row_index, values)
        self.case_shared_indicator_table.resizeColumnsToContents()

        progression = dashboard["progression"]
        steps = progression["steps"]
        self.case_progression_table.setRowCount(len(steps))
        for row_index, step in enumerate(steps):
            counts = step["counts"]
            values = (
                step["sequence"], step["analysis_id"], step["added_at"],
                f"{step['risk_delta']:+d}", counts["added"],
                counts["not_reobserved"], counts["repeated"],
                counts["new_links"], step["summary"],
                "사건 추가 순서 · 인과 미확정",
            )
            self._set_table_row(self.case_progression_table, row_index, values)
        self.case_progression_table.resizeColumnsToContents()

        changes = progression["changes"]
        self.case_change_table.setRowCount(len(changes))
        for row_index, change in enumerate(changes):
            values = (
                change["sequence"], change["analysis_id"], change["state"],
                change["type_label"], change["value"],
                ", ".join(change["sources"]),
                change["first_seen_analysis_id"],
                change["compared_with"] or "-",
            )
            self._set_table_row(self.case_change_table, row_index, values)
        self.case_change_table.resizeColumnsToContents()

        pivots = progression["pivots"]
        self.case_pivot_table.setRowCount(len(pivots))
        for row_index, pivot in enumerate(pivots):
            values = (
                pivot["priority"], pivot["score"], pivot["type_label"],
                pivot["value"], pivot["analysis_count"],
                ", ".join(pivot["analysis_ids"]),
                ", ".join(pivot["sources"]), pivot["next_check"],
                pivot["boundary"],
            )
            self._set_table_row(self.case_pivot_table, row_index, values)
            priority_item = self.case_pivot_table.item(row_index, 0)
            if priority_item is not None and pivot["priority"] == "high":
                priority_item.setForeground(QColor("#d64545"))
        self.case_pivot_table.resizeColumnsToContents()

    def _populate_case_integrity(self, report: dict) -> None:
        self.case_integrity_summary.setText(
            f"{report['summary']}\n"
            "정상은 현재 바이트가 기록 SHA-256과 같다는 뜻이며, "
            "파일의 안전성·진위·연속 보관 또는 악성 여부를 보증하지 않습니다."
        )
        rows = report["artifacts"]
        self.case_integrity_table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            values = (
                row["status_label"], row["analysis_id"], row["kind"], row["source"],
                row["path"], row["recorded_sha256"] or "-",
                row["current_sha256"] or "-",
                row["recorded_size_bytes"]
                if row["recorded_size_bytes"] is not None
                else "-",
                row["current_size_bytes"]
                if row["current_size_bytes"] is not None
                else "-",
                row["reason"],
            )
            self._set_table_row(self.case_integrity_table, row_index, values)
            status_item = self.case_integrity_table.item(row_index, 0)
            if status_item is not None and row["status"] in {"changed", "missing"}:
                status_item.setForeground(QColor("#d64545"))
            elif status_item is not None and row["status"] == "verified":
                status_item.setForeground(QColor("#16803a"))
        self.case_integrity_table.resizeColumnsToContents()

    @staticmethod
    def _set_table_row(table: QTableWidget, row: int, values) -> None:
        for column, value in enumerate(values):
            item = QTableWidgetItem(str(value))
            item.setToolTip(str(value))
            table.setItem(row, column, item)

    @Slot(object)
    def _analysis_failed(self, failure) -> None:
        if not isinstance(failure, dict):
            failure = build_failure_record(
                status="failed",
                summary=str(failure),
                stage=self._last_stage,
                progress_percent=self._last_progress,
            )
        message = str(failure.get("message") or "알 수 없는 분석 오류")
        title = str(failure.get("title") or "분석에 실패했습니다.")
        actions = failure.get("actions")
        actions = actions if isinstance(actions, list) else []
        detail = "\n".join(f"- {item}" for item in actions[:4])
        self.statusBar().showMessage(
            f"분석 실패 · {failure.get('category', 'internal_error')} · "
            f"오류 지문 {failure.get('fingerprint', '-')}"
        )
        self.summary_view.setPlainText(
            f"{title}\n\n{message}\n\n안전한 다음 조치\n{detail}"
        )
        QMessageBox.critical(
            self,
            "TWILIGHT 분석 오류",
            f"{title}\n\n{message}\n\n안전한 다음 조치\n{detail}",
        )
        self._record_terminal_history(
            "failed", message, failure=failure
        )
        self._select_result_page(self.recovery_panel)

    @Slot()
    def _analysis_cancelled(self) -> None:
        failure = build_failure_record(
            status="cancelled",
            summary="사용자 요청으로 분석을 취소했습니다.",
            stage=self._last_stage,
            progress_percent=self._last_progress,
        )
        self.statusBar().showMessage("분석이 안전하게 취소되었습니다.")
        self.summary_view.setHtml("<p>사용자 요청으로 분석을 취소했습니다.</p>")
        self._record_terminal_history(
            "cancelled",
            "사용자 요청으로 분석을 취소했습니다.",
            failure=failure,
        )
        self._select_result_page(self.recovery_panel)

    @Slot(int, str)
    def _analysis_progress(self, percent: int, stage: str) -> None:
        self._last_progress = max(0, min(100, int(percent)))
        self._last_stage = str(stage)
        self.progress.setRange(0, 100)
        self.progress.setValue(percent)
        self.progress.setFormat(f"{percent}% · {stage}")
        self.progress.setTextVisible(True)
        self.statusBar().showMessage(stage)

    @Slot()
    def _cancel_analysis(self) -> None:
        if self._worker is None or not self._worker.isRunning():
            return
        self._worker.request_cancel()
        self.cancel_button.setEnabled(False)
        self.pause_button.setEnabled(False)
        self.statusBar().showMessage("현재 작업을 정리하고 있습니다…")

    @Slot()
    def _toggle_pause(self) -> None:
        if self._worker is None or not self._worker.isRunning():
            return
        if self._worker.is_paused():
            self._worker.request_resume()
            self.pause_button.setText("일시정지")
            self.statusBar().showMessage("분석을 계속합니다…")
        else:
            self._worker.request_pause()
            self.pause_button.setText("계속")
            self.statusBar().showMessage(
                "일시정지 예약됨 · 현재 단일 작업이 끝나면 다음 단계 전에 대기합니다."
            )

    @Slot()
    def _worker_finished(self) -> None:
        self.approve_authenticode_trust.setChecked(False)
        self.approve_authenticode_network.setChecked(False)
        self._set_running(False)
        if self._worker is not None:
            self._worker.deleteLater()
            self._worker = None
        self.pause_button.setText("일시정지")
        self._active_request = None

    def _set_running(self, running: bool) -> None:
        self.run_button.setEnabled(not running)
        self.pause_button.setEnabled(running)
        self.cancel_button.setEnabled(running)
        self.target_input.setEnabled(not running)
        if running:
            self.progress.setRange(0, 0)
            self.progress.setTextVisible(True)
            self.statusBar().showMessage("분석 중…")
        else:
            self.progress.setRange(0, 1)
            self.progress.setValue(0)
            self.progress.setTextVisible(False)

    def _history_store(self) -> HistoryStore:
        return HistoryStore(Path(self.workspace_input.text().strip() or "workspaces"))

    @Slot()
    def _refresh_history(self) -> None:
        try:
            self._history_entries = self._history_store().list()
        except OSError as exc:
            self.statusBar().showMessage(f"이력을 읽을 수 없습니다: {exc}")
            return
        self.history_table.setRowCount(len(self._history_entries))
        for row_index, entry in enumerate(self._history_entries):
            for column, value in enumerate(
                (
                    entry.created_at,
                    entry.status,
                    entry.target,
                    entry.target_sha256[:16] if entry.target_sha256 else "-",
                    entry.summary,
                )
            ):
                self.history_table.setItem(row_index, column, QTableWidgetItem(value))
        self.history_table.resizeColumnsToContents()
        self._refresh_recovery()

    @Slot()
    def _refresh_recovery(self) -> None:
        workspace = Path(self.workspace_input.text().strip() or "workspaces")
        try:
            report = build_recovery_report(workspace)
        except (OSError, ValueError) as exc:
            self.statusBar().showMessage(f"복구 진단을 읽을 수 없습니다: {exc}")
            return
        self._recovery_report = report
        entries = report.get("entries")
        self._recovery_entries = (
            [row for row in entries if isinstance(row, dict)]
            if isinstance(entries, list)
            else []
        )
        counts = report.get("counts")
        counts = counts if isinstance(counts, dict) else {}
        workspace_state = report.get("workspace")
        workspace_state = (
            workspace_state if isinstance(workspace_state, dict) else {}
        )
        self.recovery_summary.setText(
            f"실패 {counts.get('failed', 0)}건 · 취소 {counts.get('cancelled', 0)}건 · "
            f"읽을 수 없는 이력 {workspace_state.get('invalid_history', 0)}건 · "
            f"남은 임시 파일 {workspace_state.get('incomplete_temporary_files', 0)}건\n"
            "자동 재실행·권한 상승·Network/Plugin/Sandbox 승인 확대와 임시 파일 삭제는 수행하지 않습니다."
        )
        self.recovery_table.setRowCount(len(self._recovery_entries))
        for row_index, entry in enumerate(self._recovery_entries):
            values = (
                entry.get("created_at", ""),
                entry.get("status", ""),
                entry.get("category", ""),
                entry.get("stage", ""),
                entry.get("target", ""),
                entry.get("fingerprint", ""),
                "예" if entry.get("retryable") else "아니오",
            )
            self._set_table_row(self.recovery_table, row_index, values)
            status_item = self.recovery_table.item(row_index, 1)
            if status_item is not None and entry.get("status") == "failed":
                status_item.setForeground(QColor("#d64545"))
            elif status_item is not None:
                status_item.setForeground(QColor("#b7791f"))
        self.recovery_table.resizeColumnsToContents()
        if not self._recovery_entries:
            self.recovery_detail.setPlainText(
                "실패·취소 이력이 없습니다. 완료 분석은 Recovery Center에 포함하지 않습니다."
            )

    def _show_selected_recovery(self, *_args) -> None:
        row = self.recovery_table.currentRow()
        if row < 0 or row >= len(self._recovery_entries):
            return
        entry = self._recovery_entries[row]
        actions = entry.get("actions")
        actions = actions if isinstance(actions, list) else []
        options = entry.get("requested_options")
        options = options if isinstance(options, dict) else {}
        lines = [
            str(entry.get("title") or ""),
            "",
            f"상태: {entry.get('status', '')}",
            f"분류: {entry.get('category', '')}",
            f"마지막 단계: {entry.get('stage') or '기록 없음'}",
            f"진행률: {entry.get('progress_percent') if entry.get('progress_percent') is not None else '기록 없음'}",
            f"오류 유형: {entry.get('error_type') or '기록 없음'}",
            f"오류 지문: {entry.get('fingerprint') or '-'}",
            f"대상: {entry.get('target') or '-'}",
            "",
            "기록된 메시지:",
            str(entry.get("message") or ""),
            "",
            "안전한 다음 조치:",
            *[f"- {item}" for item in actions],
            "",
            "요청 옵션(민감 값 제외):",
            json.dumps(options, ensure_ascii=False, indent=2),
            "",
            str(entry.get("boundary") or ""),
        ]
        self.recovery_detail.setPlainText("\n".join(lines))

    @Slot()
    def _refresh_retention(self) -> None:
        workspace = Path(self.workspace_input.text().strip() or "workspaces")
        try:
            plan = build_retention_plan(workspace)
        except (OSError, WorkspaceRetentionError) as exc:
            self._retention_plan = {}
            self.retention_export_button.setEnabled(False)
            self.retention_apply_button.setEnabled(False)
            self.retention_table.setRowCount(0)
            self.retention_summary.setText(
                f"정리 후보를 계산할 수 없습니다: {exc}"
            )
            self.retention_detail.setPlainText(
                "기존 작업공간을 선택하거나 분석을 한 번 실행해 작업공간을 생성하세요."
            )
            self._select_result_page(self.retention_panel)
            return
        self._retention_plan = plan
        candidates = plan.get("candidates")
        candidates = candidates if isinstance(candidates, list) else []
        scan = plan.get("scan")
        scan = scan if isinstance(scan, dict) else {}
        self.retention_export_button.setEnabled(True)
        self.retention_apply_button.setEnabled(bool(candidates))
        self.retention_summary.setText(
            f"정리 후보 {scan.get('candidate_count', 0)}건 · "
            f"{scan.get('candidate_bytes', 0)} bytes · "
            f"검사 항목 {scan.get('entries_scanned', 0)}건 · "
            f"확인 불가 {scan.get('unverifiable', 0)}건\n"
            "아직 삭제된 파일은 없습니다. 적용 시에도 Preview 이후 바뀐 후보는 건너뜁니다."
        )
        self.retention_table.setRowCount(len(candidates))
        for row_index, row in enumerate(candidates):
            if not isinstance(row, dict):
                continue
            age_seconds = int(row.get("age_seconds") or 0)
            age = (
                f"{age_seconds // 86400}일"
                if age_seconds >= 86400
                else f"{age_seconds // 3600}시간"
            )
            values = (
                row.get("kind", ""),
                row.get("relative_path", ""),
                age,
                row.get("size_bytes", 0),
                row.get("entry_count", 0),
                row.get("snapshot_digest", ""),
                row.get("reason", ""),
            )
            self._set_table_row(self.retention_table, row_index, values)
        self.retention_table.resizeColumnsToContents()
        skipped = scan.get("skipped")
        skipped = skipped if isinstance(skipped, list) else []
        lines = [
            f"Plan Digest: {plan.get('plan_digest', '')}",
            "",
            "보호 범위:",
            "- cases · reports · exports 전체",
            "- completed 또는 구조를 확인할 수 없는 History",
            "- workspace.json 및 Symbolic link/Reparse point",
            "",
        ]
        if skipped:
            lines.append("확인 불가로 제외한 경로:")
            lines.extend(
                f"- {row.get('relative_path', '')}: {row.get('reason', '')}"
                for row in skipped[:100]
                if isinstance(row, dict)
            )
            lines.append("")
        lines.append(str(plan.get("boundary") or ""))
        self.retention_detail.setPlainText("\n".join(lines))
        self._select_result_page(self.retention_panel)
        self.statusBar().showMessage(
            f"Workspace Retention 미리보기 완료: {len(candidates)}개 후보"
        )

    @Slot()
    def _export_retention_plan(self) -> None:
        if not self._retention_plan:
            QMessageBox.information(
                self,
                "Workspace Retention",
                "먼저 정리 후보 미리보기를 실행하세요.",
            )
            return
        workspace = Path(self.workspace_input.text().strip() or "workspaces")
        default_path = WorkspaceLayout(workspace).default_export_path(
            "twilight-workspace-retention-plan.json"
        )
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Workspace Retention Plan JSON 저장",
            str(default_path),
            "JSON (*.json)",
        )
        if not path:
            return
        try:
            saved = write_retention_json(self._retention_plan, path)
        except OSError as exc:
            QMessageBox.critical(self, "Retention Plan 저장 실패", str(exc))
            return
        self.statusBar().showMessage(f"Retention Plan을 저장했습니다: {saved}")
        self._refresh_workspace_view()

    @Slot()
    def _apply_workspace_retention(self) -> None:
        candidates = self._retention_plan.get("candidates")
        candidates = candidates if isinstance(candidates, list) else []
        if not candidates:
            QMessageBox.information(
                self,
                "Workspace Retention",
                "적용할 정리 후보가 없습니다. 미리보기를 다시 실행하세요.",
            )
            return
        total_bytes = sum(
            int(row.get("size_bytes") or 0)
            for row in candidates
            if isinstance(row, dict)
        )
        answer = QMessageBox.question(
            self,
            "Workspace 정리 승인",
            f"미리보기의 후보 {len(candidates)}건({total_bytes} bytes)을 "
            "삭제 대상으로 다시 검증합니다.\n\n"
            "cases·reports·exports·완료 이력은 보호되며, 미리보기 이후 바뀐 "
            "후보는 삭제하지 않습니다. 이 실행에 한해 정리를 승인할까요?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        workspace = Path(self.workspace_input.text().strip() or "workspaces")
        try:
            result = apply_retention_plan(
                workspace,
                self._retention_plan,
                approve_cleanup=True,
            )
        except (OSError, WorkspaceRetentionError) as exc:
            QMessageBox.critical(self, "Workspace 정리 실패", str(exc))
            return
        self._retention_result = result
        result_path = WorkspaceLayout(workspace).default_export_path(
            "twilight-workspace-retention-result-"
            f"{str(result.get('source_plan_digest') or '')[:12]}.json"
        )
        saved = None
        try:
            saved = write_retention_json(result, result_path)
        except OSError as exc:
            QMessageBox.warning(
                self,
                "Workspace 정리 결과 저장 실패",
                "정리는 완료됐지만 감사 JSON을 저장하지 못했습니다.\n"
                f"{exc}",
            )
        counts = result.get("counts")
        counts = counts if isinstance(counts, dict) else {}
        self._refresh_workspace_view()
        self._refresh_retention()
        self.retention_detail.setPlainText(
            "마지막 정리 결과\n\n"
            f"삭제 {counts.get('removed', 0)} · "
            f"변경되어 건너뜀 {counts.get('changed', 0)} · "
            f"이미 없음 {counts.get('missing', 0)} · "
            f"차단 {counts.get('blocked', 0)}\n"
            f"감사 JSON: {saved or '저장 실패'}\n\n"
            "정리 승인은 이번 실행에만 사용됐으며 저장·재사용되지 않았습니다."
        )
        QMessageBox.information(
            self,
            "Workspace 정리 완료",
            f"삭제 {counts.get('removed', 0)}건 · "
            f"변경/없음/차단 "
            f"{counts.get('changed', 0) + counts.get('missing', 0) + counts.get('blocked', 0)}건",
        )

    def _populate_schema_contracts(self) -> None:
        contracts = self._schema_manifest.get("contracts")
        rows = (
            [row for row in contracts if isinstance(row, dict)]
            if isinstance(contracts, list)
            else []
        )
        self.schema_table.setRowCount(len(rows))
        for row_index, contract in enumerate(rows):
            supported = contract.get("supported_versions")
            values = (
                contract.get("title", ""),
                contract.get("family", ""),
                contract.get("current_version", ""),
                ", ".join(supported) if isinstance(supported, list) else "",
                contract.get("document_type") or "(signature detected)",
            )
            self._set_table_row(self.schema_table, row_index, values)
        self.schema_table.resizeColumnsToContents()

    @Slot()
    def _check_evidence_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            "TWILIGHT Evidence JSON 선택",
            "",
            "JSON (*.json);;모든 파일 (*)",
        )
        if not path:
            return
        try:
            report = inspect_evidence_file(path)
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, "Evidence 호환성 검사 실패", str(exc))
            return
        self._schema_report = report
        self._schema_source_path = Path(path).resolve()
        self.schema_export_button.setEnabled(True)
        detected = report.get("detected")
        detected = detected if isinstance(detected, dict) else {}
        compatibility = report.get("compatibility")
        compatibility = (
            compatibility if isinstance(compatibility, dict) else {}
        )
        counts = report.get("counts")
        counts = counts if isinstance(counts, dict) else {}
        self.schema_summary.setText(
            f"{detected.get('title', 'Unrecognized JSON')} · "
            f"schema {detected.get('schema_version') or '-'} · "
            f"상태 {compatibility.get('status', 'invalid')} · "
            f"오류 {counts.get('errors', 0)}건 · "
            f"경고 {counts.get('warnings', 0)}건\n"
            "호환 판정은 진위·안전성·악성 여부·보관 연속성을 증명하지 않습니다."
        )
        checks = report.get("checks")
        checks = checks if isinstance(checks, list) else []
        lines = [
            f"Source: {report.get('source', {}).get('name', '')}",
            f"SHA-256: {report.get('source', {}).get('sha256') or '계산 안 됨'}",
            f"열기 가능: {'예' if compatibility.get('safe_to_open') else '아니오'}",
            "자동 변환: 수행하지 않음",
            "",
        ]
        if checks:
            lines.extend(
                f"[{row.get('severity', '')}] {row.get('path', '')} · "
                f"{row.get('code', '')}: {row.get('message', '')}"
                for row in checks
                if isinstance(row, dict)
            )
        else:
            lines.append("구조·참조 호환성 오류가 발견되지 않았습니다.")
        lines.extend(
            [
                "",
                "검사는 JSON 구조만 읽으며 파일·Plugin·외부 참조·Network를 실행하지 않습니다.",
            ]
        )
        self.schema_detail.setPlainText("\n".join(lines))
        self._select_result_page(self.schema_panel)
        self.statusBar().showMessage(
            f"Evidence 호환성 검사 완료: {compatibility.get('status', 'invalid')}"
        )

    @Slot()
    def _export_compatibility_report(self) -> None:
        if not self._schema_report:
            QMessageBox.information(
                self,
                "Evidence Compatibility",
                "먼저 Evidence JSON 호환성 검사를 실행하세요.",
            )
            return
        workspace = Path(self.workspace_input.text().strip() or "workspaces")
        default_path = WorkspaceLayout(workspace).default_export_path(
            "twilight-evidence-compatibility.json"
        )
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Evidence Compatibility JSON 저장",
            str(default_path),
            "JSON (*.json)",
        )
        if not path:
            return
        destination = (
            Path(path)
            if Path(path).suffix.casefold() == ".json"
            else Path(path).with_suffix(".json")
        )
        if (
            self._schema_source_path is not None
            and destination.resolve() == self._schema_source_path
        ):
            QMessageBox.critical(
                self,
                "Compatibility JSON 저장 실패",
                "Compatibility Report는 검사한 원본 Evidence JSON을 덮어쓸 수 없습니다.",
            )
            return
        try:
            saved = write_compatibility_json(self._schema_report, path)
        except OSError as exc:
            QMessageBox.critical(
                self, "Compatibility JSON 저장 실패", str(exc)
            )
            return
        self.statusBar().showMessage(
            f"Evidence Compatibility JSON을 저장했습니다: {saved}"
        )
        self._refresh_workspace_view()

    @Slot()
    def _check_trusted_update(self) -> None:
        self._start_trusted_update("check")

    @Slot()
    def _open_update_releases(self) -> None:
        url = UPDATE_RELEASES_URL
        manual = self._update_report.get("manual_download")
        if (
            self._update_report.get("status") == "manual-download"
            and isinstance(manual, dict)
        ):
            try:
                validate_update_document(self._update_report)
            except UpdateError:
                pass
            else:
                url = manual["release_url"]
        if not QDesktopServices.openUrl(QUrl(url)):
            QMessageBox.information(self, "공식 릴리스", f"브라우저에서 {url}을 여세요.")

    @Slot()
    def _stage_trusted_update(self) -> None:
        destination: Path | None = None
        if (
            self.update_network_approval.isChecked()
            and self.update_download_approval.isChecked()
            and self.update_package_trust_approval.isChecked()
            and self.update_package_revocation_approval.isChecked()
        ):
            expected_digest = (
                self.package_expected_policy_digest.text().strip()
            )
            if (
                len(expected_digest) != 64
                or any(
                    character not in "0123456789abcdef"
                    for character in expected_digest
                )
            ):
                QMessageBox.critical(
                    self,
                    "Trust Policy 고정값 필요",
                    "이 GitHub Release와 독립된 경로에서 받은 "
                    "PACKAGE_TRUST_POLICY.json의 소문자 SHA-256 64자리를 "
                    "먼저 입력하세요.",
                )
                return
            expected_release_digest = (
                self.update_release_metadata_digest.text().strip()
            )
            if (
                len(expected_release_digest) != 64
                or any(
                    character not in "0123456789abcdef"
                    for character in expected_release_digest
                )
            ):
                QMessageBox.critical(
                    self,
                    "Release Metadata 고정값 필요",
                    "별도로 검토한 update check Evidence의 Release Metadata "
                    "SHA-256 64자리를 먼저 입력하세요.",
                )
                return
            parent = QFileDialog.getExistingDirectory(
                self,
                "검증된 Update를 둘 상위 폴더 선택",
                str(Path.cwd()),
            )
            if not parent:
                return
            name, accepted = QInputDialog.getText(
                self,
                "Update Stage 폴더",
                "새 폴더 이름:",
                text="Twilight-update-stage",
            )
            name = name.strip()
            if not accepted:
                return
            if (
                not name
                or name in {".", ".."}
                or Path(name).name != name
                or any(ord(character) < 0x20 for character in name)
            ):
                QMessageBox.critical(
                    self,
                    "Update Stage 경로 오류",
                    "상위 폴더 안에 만들 단일 새 폴더 이름을 입력하세요.",
                )
                return
            destination = Path(parent) / name
            if destination.exists() or destination.is_symlink():
                QMessageBox.critical(
                    self,
                    "Update Stage 경로 오류",
                    "Stage 대상은 아직 존재하지 않는 새 폴더여야 합니다.",
                )
                return
        self._start_trusted_update("stage", destination=destination)

    def _start_trusted_update(
        self,
        operation: str,
        *,
        destination: Path | None = None,
    ) -> None:
        if self._worker is not None and self._worker.isRunning():
            QMessageBox.information(
                self,
                "분석 진행 중",
                "현재 분석이 끝난 뒤 Update 확인 또는 Stage를 시작하세요.",
            )
            return
        if self._update_worker is not None:
            QMessageBox.information(
                self,
                "Trusted Update 진행 중",
                "현재 Update 확인 또는 Stage가 끝날 때까지 기다리세요.",
            )
            return
        self._update_worker = UpdateWorker(
            operation,
            destination=destination,
            approve_network=self.update_network_approval.isChecked(),
            approve_download=self.update_download_approval.isChecked(),
            approve_package_trust=(
                self.update_package_trust_approval.isChecked()
            ),
            approve_package_revocation_network=(
                self.update_package_revocation_approval.isChecked()
            ),
            expected_trust_policy_sha256=(
                self.package_expected_policy_digest.text().strip() or None
            ),
            expected_release_metadata_sha256=(
                self.update_release_metadata_digest.text().strip() or None
            ),
            stable_only=self.update_stable_only.isChecked(),
            parent=self,
        )
        self._update_worker.result_ready.connect(
            self._trusted_update_finished
        )
        self._update_worker.failed.connect(self._trusted_update_failed)
        self._update_worker.finished.connect(
            self._trusted_update_worker_finished
        )
        self.update_check_button.setEnabled(False)
        self.update_stage_button.setEnabled(False)
        self.update_export_button.setEnabled(False)
        self._update_report = {}
        for option in (
            self.update_network_approval,
            self.update_download_approval,
            self.update_package_trust_approval,
            self.update_package_revocation_approval,
            self.update_stable_only,
        ):
            option.setEnabled(False)
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(True)
        self.progress.setFormat("Trusted Update 확인 중…")
        self.statusBar().showMessage(
            "고정 GitHub Release와 명시적 승인 범위를 확인하고 있습니다."
        )
        self._update_worker.start()

    @Slot(object)
    def _trusted_update_finished(self, document: object) -> None:
        self._reset_update_approvals()
        if not isinstance(document, dict):
            self._trusted_update_failed(
                "Trusted Update worker returned an invalid document."
            )
            return
        self._update_report = document
        self.update_export_button.setEnabled(True)
        status = str(document.get("status") or "unknown")
        lines = [
            f"Trusted Update: {status}",
            str(document.get("message") or ""),
        ]
        manual = document.get("manual_download")
        if status == "manual-download" and isinstance(manual, dict):
            lines = [
                f"새 버전 {manual['version']} · 수동 다운로드",
                f"공식 릴리스에서 {manual['package_name']}과 {manual['checksum_name']}을 받으세요.",
                "이 사전 릴리스에는 서명 검증용 Trust Policy가 없어 Stage할 수 없습니다.",
            ]
        release = document.get("release")
        if isinstance(release, dict):
            package = release.get("package")
            package = package if isinstance(package, dict) else {}
            lines.append(
                f"Release {release.get('version', '-')} · "
                f"{package.get('name', '-')} · GitHub SHA-256 "
                f"{str(package.get('sha256') or '')[:16]}…"
            )
            lines.append(
                "Release Metadata SHA-256: "
                f"{release.get('release_metadata_sha256', '')}"
            )
        if status == "staged":
            lines.extend(
                [
                    f"Stage: {document.get('destination', '')}",
                    (
                        "독립 고정값과 일치한 Trust Policy SHA-256: "
                        f"{document.get('expected_trust_policy_digest', '')}"
                    ),
                    (
                        "검토 고정값과 일치한 Release Metadata SHA-256: "
                        f"{document.get('expected_release_metadata_sha256', '')}"
                    ),
                    "설치·실행·권한 상승·재시작 예약은 수행하지 않았습니다.",
                ]
            )
        else:
            lines.append(
                "백그라운드 확인·자동 다운로드·자동 설치는 활성화되지 않았습니다."
            )
        self.update_summary.setText("\n".join(lines))
        self.statusBar().showMessage(f"Trusted Update 완료: {status}")

    @Slot(str)
    def _trusted_update_failed(self, message: str) -> None:
        self._reset_update_approvals()
        self.update_summary.setText(
            "업데이트 작업이 중단됐습니다. 릴리스를 확인하려면 저장소 접근 권한이 "
            "있는 GitHub 계정으로 로그인한 뒤 ‘공식 릴리스 열기’를 이용하세요."
        )
        QMessageBox.critical(self, "Trusted Update 실패", message)
        self.statusBar().showMessage("Trusted Update 실패")

    @Slot()
    def _trusted_update_worker_finished(self) -> None:
        if self._update_worker is not None:
            self._update_worker.deleteLater()
            self._update_worker = None
        self.update_check_button.setEnabled(True)
        self.update_stage_button.setEnabled(
            self._update_report.get("status") != "manual-download"
        )
        for option in (
            self.update_network_approval,
            self.update_download_approval,
            self.update_package_trust_approval,
            self.update_package_revocation_approval,
            self.update_stable_only,
        ):
            option.setEnabled(True)
        if self._worker is None:
            self.progress.setRange(0, 1)
            self.progress.setValue(0)
            self.progress.setTextVisible(False)

    def _reset_update_approvals(self) -> None:
        self.update_network_approval.setChecked(False)
        self.update_download_approval.setChecked(False)
        self.update_package_trust_approval.setChecked(False)
        self.update_package_revocation_approval.setChecked(False)

    @Slot()
    def _export_update_report(self) -> None:
        if not self._update_report:
            QMessageBox.information(
                self,
                "Trusted Update",
                "먼저 Update 확인 또는 Stage를 실행하세요.",
            )
            return
        workspace = Path(self.workspace_input.text().strip() or "workspaces")
        default_path = WorkspaceLayout(workspace).default_export_path(
            "twilight-update-evidence.json"
        )
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Trusted Update Evidence JSON 저장",
            str(default_path),
            "JSON (*.json)",
        )
        if not path:
            return
        try:
            saved = write_update_json(self._update_report, path)
        except (OSError, UpdateError) as exc:
            QMessageBox.critical(
                self,
                "Trusted Update Evidence 저장 실패",
                str(exc),
            )
            return
        self.statusBar().showMessage(
            f"Trusted Update Evidence를 저장했습니다: {saved}"
        )
        self._refresh_workspace_view()

    @Slot()
    def _verify_current_package(self) -> None:
        if self._package_root is None:
            QMessageBox.information(
                self,
                "Package Health",
                "현재 실행에서 패키지 Manifest를 찾지 못했습니다. 다른 패키지 폴더를 선택하세요.",
            )
            return
        self._verify_package_directory(self._package_root)

    @Slot()
    def _select_package_directory(self) -> None:
        path = QFileDialog.getExistingDirectory(
            self,
            "TWILIGHT Windows 패키지 폴더 선택",
            str(self._package_root or Path.cwd()),
        )
        if not path:
            return
        self._verify_package_directory(Path(path))

    def _verify_package_directory(self, package_root: Path) -> None:
        verify_signatures = self.package_signature_verify.isChecked()
        approve_trust = self.package_trust_approval.isChecked()
        approve_revocation_network = (
            self.package_revocation_network_approval.isChecked()
        )
        if verify_signatures and not approve_trust:
            QMessageBox.information(
                self,
                "Package Trust 승인 필요",
                "Release Authenticode 검증은 매번 별도의 일회성 승인이 필요합니다.",
            )
            return
        if verify_signatures and not approve_revocation_network:
            QMessageBox.information(
                self,
                "Package Revocation 네트워크 승인 필요",
                "Release 현재 Revocation 검증은 별도의 일회성 네트워크 승인이 필요합니다.",
            )
            return
        expected_policy_digest = (
            self.package_expected_policy_digest.text().strip() or None
        )
        try:
            report = inspect_package(
                package_root,
                verify_signatures=verify_signatures,
                approve_trust_verification=approve_trust,
                approve_revocation_network=approve_revocation_network,
                expected_policy_sha256=expected_policy_digest,
            )
        except (OSError, PackageLifecycleError) as exc:
            QMessageBox.critical(self, "패키지 검증 실패", str(exc))
            return
        finally:
            if verify_signatures:
                self.package_trust_approval.setChecked(False)
                self.package_revocation_network_approval.setChecked(False)
        self._package_root = package_root.resolve()
        self._package_report = report
        self.package_verify_button.setEnabled(True)
        self.package_export_button.setEnabled(True)
        package = report.get("package")
        package = package if isinstance(package, dict) else {}
        provenance = package.get("build_provenance")
        provenance = provenance if isinstance(provenance, dict) else {}
        application_identity = package.get("application_identity")
        application_identity = (
            application_identity
            if isinstance(application_identity, dict)
            else {}
        )
        counts = report.get("counts")
        counts = counts if isinstance(counts, dict) else {}
        trust = report.get("trust")
        trust = trust if isinstance(trust, dict) else {}
        trust_policy = trust.get("policy")
        trust_policy = trust_policy if isinstance(trust_policy, dict) else {}
        trust_publisher = trust.get("publisher")
        trust_publisher = (
            trust_publisher if isinstance(trust_publisher, dict) else {}
        )
        trust_timestamp_authority = trust.get("timestamp_authority")
        trust_timestamp_authority = (
            trust_timestamp_authority
            if isinstance(trust_timestamp_authority, dict)
            else {}
        )
        signature_verification = trust.get("signature_verification")
        signature_verification = (
            signature_verification
            if isinstance(signature_verification, dict)
            else {}
        )
        state = "정상" if report.get("healthy") else "변경 감지"
        self.package_summary.setText(
            f"{package.get('id', 'TWILIGHT')} {package.get('twilight_version', '-')} · {state}\n"
            f"정상 {counts.get('verified', 0)} · 변경 {counts.get('modified', 0)} · "
            f"누락 {counts.get('missing', 0)} · 예상 밖 {counts.get('unexpected', 0)} · "
            f"확인 불가 {counts.get('unreadable', 0)}"
            f"\nTrust {trust.get('status', 'unknown')} · "
            f"설치 가능 {'yes' if report.get('installable') else 'no'} · "
            f"Release-ready {'yes' if report.get('release_ready') else 'no'} · "
            f"Icon identity "
            f"{'verified' if application_identity.get('valid') else application_identity.get('status', 'unmeasured')}"
            + (
                "\nSource Build Lock "
                f"{str(provenance.get('source_build_lock_digest', ''))[:16]}… · "
                f"{provenance.get('dependency_profile', '-')} "
                f"{str(provenance.get('dependency_digest', ''))[:16]}…"
                if provenance
                else "\nSource Build Provenance 기록 없음"
            )
        )
        files = report.get("files")
        files = files if isinstance(files, list) else []
        self.package_health_table.setRowCount(len(files))
        for row_index, row in enumerate(files):
            if not isinstance(row, dict):
                continue
            values = (
                row.get("status", ""),
                row.get("path", ""),
                row.get("expected_bytes"),
                row.get("actual_bytes"),
                row.get("expected_sha256") or "",
                row.get("actual_sha256") or "",
            )
            self._set_table_row(
                self.package_health_table,
                row_index,
                tuple("" if value is None else str(value) for value in values),
            )
            state_item = self.package_health_table.item(row_index, 0)
            if state_item is not None and row.get("status") != "verified":
                state_item.setForeground(QColor("#d64545"))
        self.package_health_table.resizeColumnsToContents()
        problems = [
            row for row in files
            if isinstance(row, dict) and row.get("status") != "verified"
        ]
        lines = [
            f"Package root: {report.get('root', {}).get('path', '')}",
            f"Source commit: {package.get('source_commit') or '기록 없음'}",
            f"Inventory healthy: {'yes' if report.get('healthy') else 'no'}",
            f"Trust status: {trust.get('status', 'unknown')}",
            f"Installable: {'yes' if report.get('installable') else 'no'}",
            f"Release-ready under policy: {'yes' if report.get('release_ready') else 'no'}",
            (
                "Application identity: "
                f"{application_identity.get('status', 'unmeasured')}"
            ),
            (
                "Application icon PNG SHA-256: "
                f"{application_identity.get('master_sha256') or '기록 없음'}"
            ),
            (
                "Application icon ICO SHA-256: "
                f"{application_identity.get('windows_sha256') or '기록 없음'}"
            ),
            "Application icon is publisher authentication: no",
            f"Trust profile: {trust_policy.get('profile') or 'legacy-unsigned'}",
            f"Trust policy digest: {trust_policy.get('policy_digest') or '기록 없음'}",
            (
                "Pinned publisher subject: "
                f"{trust_publisher.get('subject') or '기록 없음'}"
            ),
            (
                "Pinned publisher certificate SHA-256: "
                f"{trust_publisher.get('leaf_certificate_sha256') or '기록 없음'}"
            ),
            (
                "Pinned timestamp authority subject: "
                f"{trust_timestamp_authority.get('subject') or '기록 없음'}"
            ),
            (
                "Pinned timestamp authority certificate SHA-256: "
                f"{trust_timestamp_authority.get('leaf_certificate_sha256') or '기록 없음'}"
            ),
            (
                "External policy digest match: "
                f"{'yes' if trust_policy.get('external_digest_match') else 'no'}"
            ),
            f"Trust decision: {trust.get('message', '')}",
        ]
        if provenance:
            lines.extend(
                [
                    (
                        "Source build lock: "
                        f"{provenance.get('source_build_lock_digest', '')}"
                    ),
                    (
                        "Dependency profile: "
                        f"{provenance.get('dependency_profile', '')}"
                    ),
                    (
                        "Dependency digest: "
                        f"{provenance.get('dependency_digest', '')}"
                    ),
                    (
                        "Source archive reproducibility: "
                        f"{provenance.get('source_archive_reproducibility', '')}"
                    ),
                    "Binary reproducibility proven: no",
                    "Dependency artifact hashes locked: no",
                ]
            )
        else:
            lines.append("Source build provenance: 기록 없음")
        signature_rows = signature_verification.get("files")
        signature_rows = (
            signature_rows if isinstance(signature_rows, list) else []
        )
        if signature_rows:
            lines.extend(["", "Release signature evidence:"])
            for signature_row in signature_rows[:64]:
                if not isinstance(signature_row, dict):
                    continue
                lines.append(
                    f"- [{signature_row.get('status', '')}] "
                    f"{signature_row.get('path', '')} · "
                    f"subject={signature_row.get('signer_subject') or 'not extracted'} · "
                    f"certificate={signature_row.get('signer_certificate_sha256') or 'not extracted'} · "
                    f"timestamp={signature_row.get('timestamp_present')} · "
                    f"tsa={signature_row.get('timestamp_subject') or 'not extracted'} · "
                    f"tsa-match={signature_row.get('timestamp_authority_requirement_met')} · "
                    f"secondary={signature_row.get('secondary_signature_count')} · "
                    f"inventory-match={signature_row.get('signature_inventory_requirement_met')}"
                )
        lines.append("")
        if problems:
            lines.extend(
                f"[{row.get('status', '')}] {row.get('path', '')}: {row.get('message', '')}"
                for row in problems[:100]
            )
        else:
            lines.append("Manifest에 기록된 모든 배포 파일의 크기와 SHA-256이 일치합니다.")
        lines.extend(
            [
                "",
                "Workspace와 user-data는 사용자 데이터이므로 패키지 무결성 범위에서 제외됩니다.",
                "Manifest Hash 일치는 코드 서명이나 게시자 신원을 증명하지 않습니다. Embedded Trust Policy도 외부 Digest 없이 스스로를 인증하지 못합니다.",
                "현재 Revocation 정책은 별도 네트워크 승인을 요구하지만 Windows가 유효한 Cache를 재사용할 수 있어 실제 OCSP/CRL 접속을 증명하지 않습니다.",
                "Source ZIP 재현성은 DLL·EXE의 바이트 재현성을 뜻하지 않습니다.",
                "ZIP과 함께 제공된 GitHub Actions SHA-256도 확인하세요.",
            ]
        )
        self.package_detail.setPlainText("\n".join(lines))
        self._select_result_page(self.package_panel)
        self.statusBar().showMessage(f"Package Health 검사 완료: {state}")

    @Slot(bool)
    def _package_signature_option_changed(self, enabled: bool) -> None:
        self.package_trust_approval.setEnabled(enabled)
        self.package_revocation_network_approval.setEnabled(enabled)
        if not enabled:
            self.package_trust_approval.setChecked(False)
            self.package_revocation_network_approval.setChecked(False)

    @Slot()
    def _export_package_health_report(self) -> None:
        if not self._package_report:
            QMessageBox.information(
                self,
                "Package Health",
                "먼저 패키지 검증을 실행하세요.",
            )
            return
        workspace = Path(self.workspace_input.text().strip() or "workspaces")
        default_path = WorkspaceLayout(workspace).default_export_path(
            "twilight-package-health.json"
        )
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Package Health JSON 저장",
            str(default_path),
            "JSON (*.json)",
        )
        if not path:
            return
        try:
            saved = write_package_health_json(self._package_report, path)
        except OSError as exc:
            QMessageBox.critical(self, "Package Health JSON 저장 실패", str(exc))
            return
        self.statusBar().showMessage(f"Package Health JSON을 저장했습니다: {saved}")
        self._refresh_workspace_view()

    @Slot()
    def _export_recovery_report(self) -> None:
        self._refresh_recovery()
        workspace = Path(self.workspace_input.text().strip() or "workspaces")
        default_path = (
            WorkspaceLayout(workspace)
            .default_export_path("twilight-recovery-report.json")
        )
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Recovery JSON 저장",
            str(default_path),
            "JSON (*.json)",
        )
        if not path:
            return
        try:
            saved = write_recovery_json(self._recovery_report, path)
        except OSError as exc:
            QMessageBox.critical(self, "Recovery JSON 저장 실패", str(exc))
            return
        self.statusBar().showMessage(f"Recovery JSON을 저장했습니다: {saved}")
        self._refresh_workspace_view()

    @Slot()
    def _open_history(self, *_args) -> None:
        row = self.history_table.currentRow()
        if row < 0 or row >= len(self._history_entries):
            QMessageBox.information(self, "분석 이력", "먼저 이력 행을 선택하세요.")
            return
        try:
            document = HistoryStore.load(self._history_entries[row])
        except (OSError, UnicodeError, ValueError, TypeError) as exc:
            QMessageBox.critical(self, "이력 열기 실패", str(exc))
            return
        if document.get("status") in ("failed", "cancelled"):
            self.target_input.setText(str(document.get("target", "")))
            self._refresh_recovery()
            recovery_id = str(document.get("id") or "")
            for index, entry in enumerate(self._recovery_entries):
                if str(entry.get("id") or "") == recovery_id:
                    self.recovery_table.selectRow(index)
                    self._show_selected_recovery(index, 0, -1, -1)
                    break
            self.raw_json.setPlainText(
                json.dumps(document, ensure_ascii=False, indent=2)
            )
            self._select_result_page(self.recovery_panel)
            self.statusBar().showMessage(
                f"{document.get('status')} 이력을 Recovery Center에서 열었습니다: "
                f"{document.get('created_at', '')}"
            )
            return
        try:
            result = HistoryStore.restore_document(document)
        except (OSError, UnicodeError, ValueError, TypeError) as exc:
            QMessageBox.critical(self, "이력 열기 실패", str(exc))
            return
        self._display_result(result)
        self.raw_json.setPlainText(json.dumps(document, ensure_ascii=False, indent=2))
        self.target_input.setText(str(document.get("target", "")))
        self._select_result_page(self.summary_view)
        self.statusBar().showMessage(
            f"저장된 분석 이력을 복원했습니다: {document.get('created_at', '')} · {document.get('target', '')}"
        )

    def _populate_history_comparison(self, result) -> None:
        primary = result.primary if isinstance(result, IntegratedAnalysisResult) else result
        comparison = getattr(primary, "history_comparison", None)
        comparison = comparison if isinstance(comparison, dict) else {}
        self.comparison_category_table.setRowCount(0)
        self.comparison_priority_table.setRowCount(0)
        if not comparison:
            self.comparison_summary.setText(
                "이 결과에는 재실행 비교가 없습니다. 같은 파일을 다시 분석하면 직전 완료 이력을 기준선으로 사용합니다."
            )
            self.comparison_profile.setText(
                "이전 버전에서 저장된 이력은 비교 문서가 없을 수 있습니다."
            )
            return
        counts = comparison.get("counts")
        counts = counts if isinstance(counts, dict) else {}
        baseline = comparison.get("baseline")
        baseline = baseline if isinstance(baseline, dict) else {}
        self.comparison_summary.setText(
            f"{comparison.get('summary', '')}\n"
            f"상태 {comparison.get('status', 'unknown')} · 신뢰도 {comparison.get('confidence', 'none')} · "
            f"기준선 {baseline.get('created_at', '없음')} · SHA-256 {comparison.get('target_sha256', '')}"
        )
        compatibility = comparison.get("collection_compatibility")
        compatibility = compatibility if isinstance(compatibility, dict) else {}
        differences = compatibility.get("differences")
        differences = differences if isinstance(differences, list) else []
        self.comparison_profile.setText(
            "수집 범위 동일"
            if not differences and comparison.get("status") == "compared"
            else "수집 범위 차이: "
            + "; ".join(
                str(row.get("label", row.get("field", "unknown")))
                for row in differences
                if isinstance(row, dict)
            )
            if differences
            else "기준선이 생긴 뒤 다음 재실행에서 수집 범위를 비교합니다."
        )
        categories = comparison.get("categories")
        categories = categories if isinstance(categories, dict) else {}
        rows = [row for row in categories.values() if isinstance(row, dict)]
        self.comparison_category_table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            added = row.get("added") if isinstance(row.get("added"), list) else []
            removed = (
                row.get("not_reobserved")
                if isinstance(row.get("not_reobserved"), list)
                else []
            )
            values = (
                row.get("label", ""),
                row.get("added_count", 0),
                row.get("not_reobserved_count", 0),
                row.get("persistent_count", 0),
                "; ".join(
                    str(item.get("label", ""))
                    for item in added[:5]
                    if isinstance(item, dict)
                ),
                "; ".join(
                    str(item.get("label", ""))
                    for item in removed[:5]
                    if isinstance(item, dict)
                ),
            )
            self._set_table_row(self.comparison_category_table, row_index, values)
        self.comparison_category_table.resizeColumnsToContents()
        priority = comparison.get("priority")
        priority = priority if isinstance(priority, list) else []
        priority = [row for row in priority if isinstance(row, dict)]
        self.comparison_priority_table.setRowCount(len(priority))
        for row_index, row in enumerate(priority):
            self._set_table_row(
                self.comparison_priority_table,
                row_index,
                (
                    row.get("severity", ""),
                    row.get("category_label", ""),
                    row.get("label", ""),
                    row.get("source", ""),
                    row.get("reason", ""),
                ),
            )
        self.comparison_priority_table.resizeColumnsToContents()

    def _record_terminal_history(
        self, status: str, summary: str, *, failure: dict | None = None
    ) -> None:
        if self._active_request is None:
            return
        try:
            HistoryStore(self._active_request.workspace).record_terminal(
                self._active_request,
                status=status,
                summary=summary,
                failure=failure,
            )
        except OSError:
            return
        self._rebuild_workspace_index(silent=True)
        self._refresh_history()

    def _populate_surface(self, result) -> None:
        self.surface_tree.clear()
        items: dict[str, QTreeWidgetItem] = {}
        for row in sorted(surface_rows(result), key=lambda item: (item["depth"] or 0, item["url"])):
            item = QTreeWidgetItem(
                [row["label"], row["method"], row["status"], row["state"], row["severity"]]
            )
            item.setToolTip(0, row["url"])
            parent = items.get(row["parent_id"])
            if parent is None:
                self.surface_tree.addTopLevelItem(item)
            else:
                parent.addChild(item)
            items[row["id"]] = item
        self.surface_tree.expandToDepth(1)
        for column in range(5):
            self.surface_tree.resizeColumnToContents(column)

    def _populate_findings(self, result) -> None:
        rows = finding_rows(result)
        self.findings_table.setRowCount(len(rows))
        colors = {
            "critical": QColor("#c0392b"),
            "high": QColor("#d35400"),
            "medium": QColor("#b7950b"),
            "low": QColor("#2874a6"),
        }
        for row_index, row in enumerate(rows):
            values = [
                row["severity"],
                row["score"],
                row["endpoint"],
                row["title"],
                row["confidence"],
                row["source"],
            ]
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if column == 0 and row["severity"] in colors:
                    item.setForeground(colors[row["severity"]])
                self.findings_table.setItem(row_index, column, item)
        self.findings_table.resizeColumnsToContents()

    def _populate_disassembly(self, result) -> None:
        primary = getattr(result, "primary", result)
        document = getattr(primary, "disassembly", None)
        instructions = document.get("instructions", []) if isinstance(document, dict) else []
        displayed = instructions[:15_000]
        self.disassembly_table.setRowCount(len(displayed))
        for row_index, instruction in enumerate(displayed):
            address = instruction.get("address", 0)
            values = (
                f"0x{address:016x}",
                instruction.get("bytes_hex", ""),
                instruction.get("mnemonic", ""),
                instruction.get("operands", ""),
                instruction.get("flow", ""),
                (
                    f"0x{instruction.get('target_address'):x} "
                    f"({instruction.get('target_kind', '')})"
                    if instruction.get("target_address") is not None
                    else ""
                ),
            )
            for column, value in enumerate(values):
                self.disassembly_table.setItem(row_index, column, QTableWidgetItem(str(value)))
        self.disassembly_table.resizeColumnsToContents()
        if isinstance(document, dict):
            suffix = " · 상한 도달" if document.get("truncated") else ""
            self.disassembly_label.setText(
                f"{document.get('architecture', '-')} · Entry 0x{document.get('entry_point', 0):x}"
                f" · {len(instructions)} instructions{suffix} · 평면 표 {len(displayed)}개 표시"
            )
        else:
            self.disassembly_label.setText("이 대상에는 내장 디스어셈블 결과가 없습니다.")

    def _populate_anti_debug(self, result) -> None:
        primary = getattr(result, "primary", result)
        document = getattr(primary, "anti_debugging", None)
        indicators = document.get("indicators", []) if isinstance(document, dict) else []
        dynamic = getattr(primary, "dynamic_analysis", None)
        dynamic = dynamic if isinstance(dynamic, dict) else {}
        runtime = dynamic.get("dynamic_anti_debugging", {})
        runtime = runtime if isinstance(runtime, dict) else {}
        runtime_findings = runtime.get("findings", [])
        runtime_findings = (
            runtime_findings if isinstance(runtime_findings, list) else []
        )
        rows = [
            (
                indicator.get("confidence", ""),
                indicator.get("category", ""),
                indicator.get("technique", ""),
                " · ".join(indicator.get("evidence", [])),
                indicator.get("interpretation", ""),
            )
            for indicator in indicators
            if isinstance(indicator, dict)
        ]
        rows.extend(
            (
                finding.get("confidence", ""),
                "dynamic-observation",
                (
                    f"{finding.get('technique_id', '')} "
                    f"{finding.get('family', '')}"
                ).strip(),
                " · ".join(
                    str(value)
                    for value in finding.get("evidence", [])[:16]
                ),
                finding.get("interpretation", ""),
            )
            for finding in runtime_findings
            if isinstance(finding, dict)
        )
        self.anti_debug_table.setRowCount(len(rows))
        for row_index, values in enumerate(rows):
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))
                self.anti_debug_table.setItem(row_index, column, item)
        self.anti_debug_table.resizeColumnsToContents()
        correlation = runtime.get("correlation", {})
        correlation = correlation if isinstance(correlation, dict) else {}
        if isinstance(document, dict) or runtime_findings:
            self.anti_debug_label.setText(
                f"정적 평가: {document.get('assessment', '-') if isinstance(document, dict) else '-'} · "
                f"정적 지표 {document.get('indicator_count', 0) if isinstance(document, dict) else 0}개 · "
                f"동적 관찰 평가 {runtime.get('assessment', 'not_observed')} · "
                f"같은 기법군 {correlation.get('matched_family_count', 0)}개"
            )
        else:
            self.anti_debug_label.setText("이 대상에는 정적 안티 디버깅 결과가 없습니다.")

        imports = getattr(primary, "imports", None) or []
        self.import_table.setRowCount(len(imports))
        self.ctf_import_table.setRowCount(len(imports))
        for row_index, imported in enumerate(imports):
            values = (
                imported.get("dll", ""),
                imported.get("name") or "",
                imported.get("ordinal") if imported.get("ordinal") is not None else "",
                f"0x{imported.get('iat_rva', 0):x}",
            )
            for column, value in enumerate(values):
                self.import_table.setItem(row_index, column, QTableWidgetItem(str(value)))
            ctf_values = (values[0], values[1] or f"ordinal-{values[2]}", values[3])
            symbol = f"{values[0]}!{ctf_values[1]}".casefold()
            for column, value in enumerate(ctf_values):
                item = QTableWidgetItem(str(value))
                item.setData(Qt.ItemDataRole.UserRole, symbol)
                item.setToolTip(str(value))
                self.ctf_import_table.setItem(row_index, column, item)
        self.import_table.resizeColumnsToContents()
        self.ctf_import_table.resizeColumnsToContents()
        self._filter_ctf_explorer()

    def _populate_control_flow(self, result) -> None:
        primary = getattr(result, "primary", result)
        document = getattr(primary, "control_flow", None) or {}
        self._control_flow_document = document
        xrefs = getattr(primary, "cross_references", None) or {}
        self._cross_reference_document = (
            xrefs if isinstance(xrefs, dict) else {}
        )
        self._flow_selected_address = None
        candidate_values = document.get("function_candidates", [])
        candidate_values = (
            candidate_values
            if isinstance(candidate_values, (list, tuple))
            else []
        )
        function_rows = [
            row
            for row in candidate_values
            if isinstance(row, dict)
        ]
        self._flow_function_total = len(function_rows)
        function_rows = function_rows[:20_000]
        self._flow_function_rendered = len(function_rows)
        self.function_table.setRowCount(len(function_rows))
        for row_index, row in enumerate(function_rows):
            values = (
                row.get("name", f"sub_{row.get('address', 0):x}"),
                row.get("recommended_name", ""),
                row.get("role", ""),
                f"0x{row.get('address', 0):x}",
                f"0x{row['end']:x}" if row.get("end") is not None else "",
                row.get("role_confidence", ""),
                row.get("confidence", ""),
                " · ".join(row.get("sources", [])),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setData(
                    Qt.ItemDataRole.UserRole,
                    int(row.get("address", 0)),
                )
                self.function_table.setItem(row_index, column, item)
        self.function_table.resizeColumnsToContents()

        default_function = document.get("default_function")
        default_function = (
            int(default_function)
            if isinstance(default_function, int)
            else None
        )
        graph_values = document.get("function_graphs", [])
        graph_values = (
            graph_values
            if isinstance(graph_values, (list, tuple))
            else []
        )
        graph_rows = [
            row
            for row in graph_values
            if isinstance(row, dict)
            and row.get("decoded")
            and int(row.get("block_count", 0)) > 0
        ]
        self._flow_graph_total = len(graph_rows)
        graph_rows.sort(
            key=lambda row: (
                int(row.get("address", 0)) != default_function,
                int(row.get("address", 0)),
            )
        )
        self.flow_function_selector.blockSignals(True)
        self.flow_function_selector.clear()
        for row in graph_rows[:10_000]:
            address = int(row.get("address", 0))
            label = (
                f"{row.get('name') or f'sub_{address:x}'} · "
                f"0x{address:x}–0x{int(row.get('end', address)):x} · "
                f"{int(row.get('block_count', 0))} blocks · "
                f"{row.get('boundary', 'candidate')}"
            )
            self.flow_function_selector.addItem(label, address)
        if not graph_rows:
            self.flow_function_selector.addItem(
                "전체 디코딩 범위 · 이전 Evidence 또는 함수 범위 없음",
                None,
            )
        selected_index = self.flow_function_selector.findData(
            default_function
        )
        self.flow_function_selector.setCurrentIndex(
            selected_index if selected_index >= 0 else 0
        )
        self.flow_function_selector.blockSignals(False)
        selected = self.flow_function_selector.currentData()
        self._render_control_flow_scope(
            int(selected) if isinstance(selected, int) else None
        )
        self._populate_api_hash(primary)

        records = xrefs.get("records", [])
        self.xref_table.setRowCount(len(records))
        for row_index, row in enumerate(records):
            symbol = str(row.get("symbol", ""))
            symbol_offset = row.get("symbol_offset")
            if isinstance(symbol_offset, int) and symbol_offset > 0:
                symbol = f"{symbol} +0x{symbol_offset:x}"
            if row.get("forwarded_to"):
                symbol = f"{symbol} → {row['forwarded_to']}"
            metadata = " · ".join(
                value
                for value in (
                    f"base 0x{row['symbol_address']:x}"
                    if isinstance(row.get("symbol_address"), int)
                    else "",
                    str(row.get("encoding") or ""),
                    f"offset +0x{symbol_offset:x}"
                    if isinstance(symbol_offset, int) and symbol_offset > 0
                    else "",
                )
                if value
            )
            values = (
                f"0x{row.get('source', 0):x}",
                f"0x{row.get('target', 0):x}",
                row.get("kind", ""),
                symbol,
                "yes" if row.get("resolved") else "no",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setData(Qt.ItemDataRole.UserRole, int(row.get("source", 0)))
                item.setData(Qt.ItemDataRole.UserRole + 1, int(row.get("target", 0)))
                item.setData(Qt.ItemDataRole.UserRole + 2, str(row.get("kind", "")))
                if metadata:
                    item.setToolTip(metadata)
                self.xref_table.setItem(row_index, column, item)
        self.xref_table.resizeColumnsToContents()

        review_document = getattr(primary, "review_queue", None) or {}
        review_items = review_document.get("items", [])
        review_items = review_items if isinstance(review_items, (list, tuple)) else []
        review_items = [row for row in review_items if isinstance(row, dict)]
        try:
            total_review_items = int(
                review_document.get("total_items", len(review_items))
            )
        except (TypeError, ValueError):
            total_review_items = len(review_items)
        self._review_total_items = max(len(review_items), total_review_items)
        self._review_truncated = bool(review_document.get("truncated"))
        categories = sorted({str(row.get("category", "")) for row in review_items if row.get("category")})
        selected_category = self.review_category.currentText()
        self.review_category.blockSignals(True)
        self.review_category.clear()
        self.review_category.addItems(["all", *categories])
        self.review_category.setCurrentText(selected_category if selected_category in categories else "all")
        self.review_category.blockSignals(False)
        self.review_table.setRowCount(len(review_items))
        for row_index, row in enumerate(review_items):
            function = row.get("function")
            target = int(row.get("target", 0))
            symbol_address = (
                int(row["symbol_address"])
                if isinstance(row.get("symbol_address"), int)
                else target
            )
            symbol_offset = (
                int(row["symbol_offset"])
                if isinstance(row.get("symbol_offset"), int)
                else max(0, target - symbol_address)
            )
            reference = f"0x{target:x}"
            if symbol_address != target or symbol_offset:
                reference += f" → 0x{symbol_address:x} +0x{symbol_offset:x}"
            if row.get("encoding"):
                reference += f" · {row['encoding']}"
            values = (
                row.get("score", 0),
                row.get("risk", ""),
                f"0x{row.get('source', 0):x}",
                reference,
                f"0x{function:x}" if function is not None else "",
                row.get("block_id") or "",
                row.get("category", ""),
                row.get("value", ""),
                row.get("reason", ""),
                row.get("uncertainty", ""),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setData(Qt.ItemDataRole.UserRole, int(row.get("source", 0)))
                item.setData(Qt.ItemDataRole.UserRole + 1, row.get("block_id") or "")
                item.setData(Qt.ItemDataRole.UserRole + 2, target)
                item.setData(Qt.ItemDataRole.UserRole + 3, symbol_address)
                item.setToolTip(str(value))
                self.review_table.setItem(row_index, column, item)
        self.review_table.resizeColumnsToContents()
        self._filter_review_rows()

        symbol_xrefs: dict[int, int] = {}
        for record in records:
            if (
                isinstance(record, dict)
                and record.get("kind") in {"export", "string"}
            ):
                symbol_address = (
                    int(record["symbol_address"])
                    if isinstance(record.get("symbol_address"), int)
                    else int(record.get("target", 0))
                )
                symbol_xrefs[symbol_address] = symbol_xrefs.get(symbol_address, 0) + 1
        symbols = []
        for row in getattr(primary, "exports", None) or []:
            address = int(row.get("address", 0))
            symbols.append(
                (
                    address,
                    "export",
                    row.get("name")
                    or f"ordinal-{row.get('ordinal', '?')}",
                    "",
                    "",
                    "",
                    symbol_xrefs.get(address, 0),
                    row.get("forwarded_to") or "",
                    "",
                    "",
                    None,
                )
            )
        insights = {
            int(row.get("address", 0)): row
            for row in (getattr(primary, "string_analysis", None) or {}).get("insights", [])
        }
        for row in getattr(primary, "strings", None) or []:
            address = int(row.get("address", 0))
            insight = insights.get(address, {})
            symbols.append(
                (
                    address,
                    "string",
                    row.get("value", ""),
                    row.get("encoding", ""),
                    insight.get("category", ""),
                    insight.get("risk", ""),
                    symbol_xrefs.get(address, 0),
                    "",
                    insight.get("interpretation", ""),
                    insight.get("uncertainty", ""),
                    row.get("offset"),
                )
            )
        categories = sorted(
            {
                str(row[4])
                for row in symbols
                if row[1] == "string" and row[4]
            }
        )
        selected_category = self.symbol_category.currentText()
        self.symbol_category.blockSignals(True)
        self.symbol_category.clear()
        self.symbol_category.addItems(["all", *categories])
        self.symbol_category.setCurrentText(
            selected_category
            if selected_category in categories
            else "all"
        )
        self.symbol_category.blockSignals(False)
        self.symbol_table.setRowCount(len(symbols))
        self.ctf_symbol_table.setRowCount(len(symbols))
        for row_index, row in enumerate(symbols):
            values = (f"0x{int(row[0]):x}", *row[1:-1])
            offset = row[-1]
            if type(offset) is not int or offset < 0:
                offset = None
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setData(Qt.ItemDataRole.UserRole, int(row[0]))
                item.setData(Qt.ItemDataRole.UserRole + 1, str(row[1]))
                item.setData(Qt.ItemDataRole.UserRole + 2, offset)
                item.setToolTip(str(value))
                self.symbol_table.setItem(row_index, column, item)
            ctf_values = (row[1], values[0], row[2], row[6])
            for column, value in enumerate(ctf_values):
                item = QTableWidgetItem(str(value))
                item.setData(Qt.ItemDataRole.UserRole, int(row[0]))
                item.setData(Qt.ItemDataRole.UserRole + 1, str(row[1]))
                item.setData(Qt.ItemDataRole.UserRole + 2, offset)
                item.setToolTip(str(row[2]) if column == 2 else str(value))
                self.ctf_symbol_table.setItem(row_index, column, item)
        self.symbol_table.resizeColumnsToContents()
        self.ctf_symbol_table.resizeColumnsToContents()
        self._filter_symbol_rows()
        self._filter_ctf_explorer()

    def _populate_api_hash(self, primary) -> None:
        document = getattr(primary, "api_hash_analysis", None)
        document = document if isinstance(document, dict) else {}
        matches = [
            row
            for row in document.get("matches", [])[:5_000]
            if isinstance(row, dict)
        ]
        dictionary = document.get("dictionary")
        dictionary = dictionary if isinstance(dictionary, dict) else {}
        algorithms = sorted(
            {
                str(value)
                for value in dictionary.get("algorithms", [])
                if str(value)
            }
            | {
                str(row.get("algorithm", ""))
                for row in matches
                if row.get("algorithm")
            }
        )
        selected_algorithm = self.api_hash_algorithm.currentText()
        self.api_hash_algorithm.blockSignals(True)
        self.api_hash_algorithm.clear()
        self.api_hash_algorithm.addItems(["all", *algorithms])
        self.api_hash_algorithm.setCurrentText(
            selected_algorithm
            if selected_algorithm in algorithms
            else "all"
        )
        self.api_hash_algorithm.blockSignals(False)
        digest = str(dictionary.get("sha256", ""))
        digest_text = f"{digest[:12]}…" if len(digest) == 64 else "-"
        stored_count = int(document.get("match_count", len(matches)))
        omitted = max(0, stored_count - len(matches))
        truncated = (
            f" · 저장 상한 도달"
            if document.get("truncated")
            else ""
        )
        display_limit = (
            f" · UI 상한으로 {omitted}개 생략"
            if omitted
            else ""
        )
        self.api_hash_summary.setText(
            f"Model {document.get('model_version', '-')} · "
            f"사전 API {dictionary.get('api_name_count', 0)}개 · "
            f"Algorithm {dictionary.get('algorithm_count', 0)}개 · "
            f"사전 SHA-256 {digest_text} · "
            f"관찰 상수 {document.get('observed_constant_count', 0)}개 · "
            f"일치 후보 {len(matches)}/{stored_count}개"
            f"{truncated}{display_limit}\n"
            "일치는 함수별 정적 조사 후보이며 원래 API·호출·악성을 확정하지 않습니다."
        )
        self.api_hash_table.setRowCount(len(matches))
        for row_index, row in enumerate(matches):
            address = int(row.get("address", 0))
            function = row.get("function_address")
            candidates = row.get("candidates", [])
            candidates = (
                candidates
                if isinstance(candidates, (list, tuple))
                else []
            )
            evidence = row.get("evidence", [])
            evidence = (
                evidence
                if isinstance(evidence, (list, tuple))
                else []
            )
            values = (
                f"0x{address:x}",
                (
                    f"0x{int(function):x}"
                    if isinstance(function, int)
                    else ""
                ),
                row.get(
                    "immediate_hex",
                    f"0x{int(row.get('immediate', 0)):08x}",
                ),
                row.get("algorithm", ""),
                " · ".join(str(value) for value in candidates),
                row.get("confidence", ""),
                " · ".join(str(value) for value in evidence),
                row.get("instruction", ""),
            )
            self._set_table_row(
                self.api_hash_table,
                row_index,
                values,
            )
            for column in range(self.api_hash_table.columnCount()):
                item = self.api_hash_table.item(row_index, column)
                if item is not None:
                    item.setData(Qt.ItemDataRole.UserRole, address)
        self.api_hash_table.resizeColumnsToContents()
        self._filter_api_hash_rows()

    @Slot(int)
    def _flow_scope_changed(self, _index: int) -> None:
        selected = self.flow_function_selector.currentData()
        self._render_control_flow_scope(
            int(selected) if isinstance(selected, int) else None
        )

    def _render_control_flow_scope(
        self,
        function_address: int | None,
        *,
        selected_address: int | None = None,
        highlighted_blocks: tuple[str, ...] = (),
    ) -> None:
        view = build_code_flow_view(
            self._control_flow_document,
            cross_references=self._cross_reference_document,
            selected_function=function_address,
            selected_address=selected_address,
            highlighted_blocks=highlighted_blocks,
        )
        effective_function = view.get("selected_function")
        self._flow_function_address = (
            int(effective_function)
            if isinstance(effective_function, int)
            else None
        )
        self._flow_selected_address = (
            int(selected_address)
            if isinstance(selected_address, int)
            else None
        )
        self.code_flow_graph.setHtml(
            render_code_flow_html(
                view,
                highlighted_blocks=highlighted_blocks,
            )
        )
        graph_view = view.get("graph_view")
        graph_view = graph_view if isinstance(graph_view, dict) else {}
        boundary = (
            f" · 화면 상한으로 Block {graph_view.get('omitted_blocks', 0)}개, "
            f"Edge {graph_view.get('omitted_edges', 0)}개 생략"
            if graph_view.get("truncated")
            else ""
        )
        edge_table_boundary = (
            f" · Edge 표 상한으로 "
            f"{graph_view.get('omitted_edge_rows', 0)}개 생략"
            if graph_view.get("table_truncated")
            else ""
        )
        self.flow_scope_summary.setText(
            f"{graph_view.get('scope_label', 'CFG 범위 없음')} · "
            f"함수 후보 {self._flow_function_rendered}/"
            f"{self._flow_function_total} · "
            f"선택 가능 CFG {min(self._flow_graph_total, 10_000)}/"
            f"{self._flow_graph_total} · "
            f"Block {graph_view.get('rendered_blocks', 0)}/"
            f"{graph_view.get('total_blocks', 0)} · "
            f"Edge {graph_view.get('rendered_edges', 0)}/"
            f"{graph_view.get('total_edges', 0)} · "
            f"함수 경계 Edge {graph_view.get('boundary_edges', 0)}"
            f" · 통합 XREF {graph_view.get('rendered_xrefs', 0)}/"
            f"{graph_view.get('total_xrefs', 0)}"
            f"{boundary}{edge_table_boundary}\n"
            "화면 축약은 원본 Control Flow Evidence를 변경하지 않습니다."
        )

        blocks = view.get("basic_blocks", [])
        self.block_table.setRowCount(len(blocks))
        for row_index, row in enumerate(blocks):
            values = (
                row.get("id", ""),
                f"0x{int(row.get('start', 0)):x}",
                f"0x{int(row.get('end', 0)):x}",
                row.get("instruction_count", 0),
                row.get("terminator", ""),
            )
            self._set_table_row(self.block_table, row_index, values)
            for column in range(self.block_table.columnCount()):
                item = self.block_table.item(row_index, column)
                if item is not None:
                    item.setData(
                        Qt.ItemDataRole.UserRole,
                        int(row.get("start", 0)),
                    )
        self.block_table.resizeColumnsToContents()

        edges = view.get("edge_rows", view.get("edges", []))
        block_starts = {
            str(row.get("id") or ""): int(row.get("start", 0))
            for row in self._control_flow_document.get("basic_blocks", [])
            if isinstance(row, dict) and row.get("id")
        }
        self.edge_table.setRowCount(len(edges))
        for row_index, row in enumerate(edges):
            source_function = row.get("source_function")
            target_function = row.get("target_function")
            values = (
                row.get("source", ""),
                row.get("target", ""),
                row.get("kind", ""),
                row.get("scope", ""),
                (
                    f"0x{int(source_function):x}"
                    if isinstance(source_function, int)
                    else ""
                ),
                (
                    f"0x{int(target_function):x}"
                    if isinstance(target_function, int)
                    else ""
                ),
            )
            self._set_table_row(self.edge_table, row_index, values)
            source_address = block_starts.get(str(row.get("source") or ""))
            target_address = block_starts.get(str(row.get("target") or ""))
            for column in range(self.edge_table.columnCount()):
                item = self.edge_table.item(row_index, column)
                if item is not None:
                    item.setData(Qt.ItemDataRole.UserRole, source_address)
                    item.setData(
                        Qt.ItemDataRole.UserRole + 1,
                        target_address,
                    )
        self.edge_table.resizeColumnsToContents()

        call_xrefs = view.get("call_xrefs", [])
        self.call_xref_table.setRowCount(len(call_xrefs))
        for row_index, row in enumerate(call_xrefs):
            target = row.get("target")
            source_function = row.get("source_function")
            target_function = row.get("target_function")
            values = (
                f"0x{int(row.get('source', 0)):x}",
                (
                    f"0x{int(target):x}"
                    if isinstance(target, int)
                    else "unresolved"
                ),
                row.get("target_kind", ""),
                "yes" if row.get("resolved") else "no",
                (
                    f"0x{int(source_function):x}"
                    if isinstance(source_function, int)
                    else ""
                ),
                (
                    f"0x{int(target_function):x}"
                    if isinstance(target_function, int)
                    else ""
                ),
            )
            self._set_table_row(self.call_xref_table, row_index, values)
            for column in range(self.call_xref_table.columnCount()):
                item = self.call_xref_table.item(row_index, column)
                if item is not None:
                    item.setData(
                        Qt.ItemDataRole.UserRole,
                        int(row.get("source", 0)),
                    )
                    item.setData(Qt.ItemDataRole.UserRole + 1, target)
        self.call_xref_table.resizeColumnsToContents()

    @Slot(object, bool, str)
    def _open_code_flow_address(
        self,
        address: int,
        prefer_incoming: bool,
        origin: str,
    ) -> None:
        self._open_ctf_location(
            address,
            prefer_incoming=prefer_incoming,
            origin=origin or "Interactive CFG",
        )

    @Slot(int, int)
    def _jump_from_cfg_block(self, row: int, _column: int) -> None:
        item = self.block_table.item(row, 0)
        address = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        self._open_ctf_location(address, origin="CFG Block")

    @Slot(int, int)
    def _jump_from_cfg_edge(self, row: int, column: int) -> None:
        item = self.edge_table.item(row, 0)
        if item is None:
            return
        source = item.data(Qt.ItemDataRole.UserRole)
        target = item.data(Qt.ItemDataRole.UserRole + 1)
        address = target if column in {1, 5} and isinstance(target, int) else source
        self._open_ctf_location(address, origin="CFG Edge")

    @Slot(int, int)
    def _jump_from_call_xref(self, row: int, column: int) -> None:
        item = self.call_xref_table.item(row, 0)
        if item is None:
            return
        source = item.data(Qt.ItemDataRole.UserRole)
        target = item.data(Qt.ItemDataRole.UserRole + 1)
        self._open_ctf_location(
            target if column == 1 and isinstance(target, int) else source,
            origin="Call XREF",
        )

    @Slot(int, int)
    def _select_flow_from_function(self, row: int, _column: int) -> None:
        item = self.function_table.item(row, 0)
        address = (
            item.data(Qt.ItemDataRole.UserRole)
            if item is not None
            else None
        )
        if not isinstance(address, int):
            return
        index = self.flow_function_selector.findData(address)
        if index < 0:
            self.statusBar().showMessage(
                f"0x{address:x} 함수는 현재 디코딩 범위에 CFG Block이 없습니다."
            )
            return
        self.flow_function_selector.setCurrentIndex(index)
        self.flow_tabs.setCurrentIndex(0)

    def _exe_fuzz_candidate_source(self):
        """Functions, image base and file name of the analysis on screen, if any."""
        if self._reverse_workspace is None:
            return None
        primary = getattr(self, "_ctf_copilot_primary", None)
        disassembly = getattr(primary, "disassembly", None) or {}
        image_base = int(disassembly.get("image_base", 0)) if isinstance(disassembly, dict) else 0
        module = Path(str(getattr(primary, "target_path", "") or "")).name
        return self._reverse_workspace.functions, image_base, module

    def _populate_reverse_workspace(self, result) -> None:
        self._restore_ctf_view_after_string_data()
        primary = getattr(result, "primary", result)
        self._ctf_copilot_primary = primary
        self._ctf_copilot_last_result = None
        self._ctf_copilot_last_question = ""
        self._ctf_solver_last_result = None
        self._update_ctf_attempt_export_enabled()
        self._clear_ctf_solver_draft(
            "새 분석 결과가 열려 이전 Solver Draft와 실행 승인을 폐기했습니다."
        )
        self._reverse_workspace = build_reverse_workspace(primary)
        self._reverse_functions = {
            item.address: item for item in self._reverse_workspace.functions
        }
        self._call_graph = build_call_graph(self._reverse_workspace)
        self._ctf_call_path_source = None
        self.ctf_call_path_table.setRowCount(0)
        self.ctf_call_path_target.clear()
        self.ctf_call_path_summary.setText("선택 함수에서 대상 함수까지 정적 호출 경로")
        self._runtime_overlay = build_runtime_overlay(
            primary, self._reverse_workspace
        )
        self._ctf_source_sha256 = sample_sha256(primary)
        self._ctf_function_aliases = {}
        self._ctf_markers = {}
        self._ctf_jump_address = None
        self._ctf_current_function_address = None
        self._ctf_pseudocode_links = frozenset()
        self._ctf_pseudocode_index = PseudocodeIndex()
        self._ctf_string_jump = None
        self.ctf_string_context.hide()
        self._ctf_linear_rows = {}
        if self._ctf_source_sha256 is not None:
            try:
                annotations = load_ctf_annotations(
                    self.workspace_input.text().strip() or "workspaces",
                    self._ctf_source_sha256,
                )
            except (OSError, ValueError) as exc:
                self.statusBar().showMessage(
                    f"CTF 별칭·마커 파일을 읽지 못해 빈 상태로 열었습니다: {exc}"
                )
            else:
                self._ctf_function_aliases = annotations.function_aliases
                self._ctf_markers = annotations.markers
        self._ctf_navigation = CtfNavigationIndex(self._reverse_workspace.functions)
        self._populate_ctf_linear_disassembly(primary)
        self._ctf_history.clear()
        self._ctf_history_index = -1
        self._update_ctf_history_buttons()
        suffix = " · 분석 상한 도달" if self._reverse_workspace.truncated else ""
        decompilation = getattr(primary, "decompilation", None) or {}
        run_directory = decompilation.get("run_directory")
        has_ghidra_run = (
            isinstance(run_directory, str) and Path(run_directory).is_dir()
        )
        self.ghidra_run_button.setEnabled(True)
        self.ghidra_run_button.setText(
            "Ghidra 실행 기록 열기" if has_ghidra_run else "Ghidra C 설정…"
        )
        decompiler_line = (
            f"Ghidra 상태 {self._reverse_workspace.decompilation_status} · "
            f"실제 C 의사코드 {self._reverse_workspace.decompiled_function_count}개"
            if self._reverse_workspace.decompilation_status != "not_requested"
            else "Ghidra 실제 디컴파일을 선택하지 않아 내장 정적 근사를 표시합니다."
        )
        if self._reverse_workspace.decompiled_function_count:
            self.reverse_decompiler_badge.setText(
                f"Ghidra C: {self._reverse_workspace.decompiled_function_count}개"
            )
            self.reverse_decompiler_badge.setStyleSheet(
                "padding: 4px 8px; border-radius: 4px; "
                "background: #15803d; color: white; font-weight: 600;"
            )
        else:
            self.reverse_decompiler_badge.setText("Ghidra C 없음 · 정적 근사")
            self.reverse_decompiler_badge.setStyleSheet(
                "padding: 4px 8px; border-radius: 4px; "
                "background: #b45309; color: white; font-weight: 600;"
            )
        useful_functions = sum(
            not function.low_value
            for function in self._reverse_workspace.functions
        )
        compact_summary = (
            f"함수 후보 {self._reverse_workspace.total_function_count}개 · "
            f"기본 표시 {useful_functions}개 · "
            f"디코딩 함수 {self._reverse_workspace.decoded_function_count}개 · "
            f"명령어 {self._reverse_workspace.decoded_instruction_count}개 · "
            f"P-code {self._reverse_workspace.pcode_operation_count}개{suffix}"
        )
        detail_summary = (
            f"{compact_summary}\n"
            f"{decompiler_line}\n"
            "기본 목록은 Entry Point·호출·XREF·역할 근거가 있는 함수만 보여줍니다. "
            "decoded_gap과 패딩 후보는 검색하거나 ‘패딩·빈 함수’를 켜면 확인할 수 있습니다."
        )
        self.reverse_summary.setText(compact_summary)
        self.reverse_summary.setToolTip(
            f"{detail_summary}\n{self._reverse_workspace.decompilation_message}".strip()
        )
        self.reverse_function_tree.clear()
        groups = {
            "decompiled": QTreeWidgetItem(["Ghidra 실제 디컴파일"]),
            "priority": QTreeWidgetItem(["우선 조사"]),
            "role": QTreeWidgetItem(["역할 식별 함수"]),
            "decoded": QTreeWidgetItem(["기타 디코딩 함수"]),
            "noise": QTreeWidgetItem(["패딩·빈 함수·낮은 근거"]),
        }
        for root in groups.values():
            root.setFlags(root.flags() & ~Qt.ItemFlag.ItemIsSelectable)
            self.reverse_function_tree.addTopLevelItem(root)
        first_decompiled = None
        first_fallback = None
        for function in self._reverse_workspace.functions:
            if function.decompiled_code:
                group = groups["decompiled"]
            elif function.review_score >= 20:
                group = groups["priority"]
            elif function.role:
                group = groups["role"]
            elif not function.low_value:
                group = groups["decoded"]
            else:
                group = groups["noise"]
            item = QTreeWidgetItem(
                [
                    self._ctf_function_name(function),
                    f"0x{function.address:x}",
                    function.role or "-",
                    str(function.review_score),
                    "Ghidra" if function.decompiled_code else "근사" if function.instructions else "-",
                    str(len(function.instructions)),
                    f"{function.callers}/{function.callees}",
                ]
            )
            item.setData(0, Qt.ItemDataRole.UserRole, function.address)
            item.setToolTip(
                0,
                f"원래 이름: {function.display_name}\n"
                + " · ".join(function.review_reasons),
            )
            self._apply_tree_item_marker(item, function.address)
            group.addChild(item)
            if first_decompiled is None and function.decompiled_code:
                first_decompiled = item
            if (
                first_fallback is None
                and function.instructions
                and not function.low_value
            ):
                first_fallback = item
        self.reverse_function_tree.expandItem(groups["decompiled"])
        self.reverse_function_tree.expandItem(groups["priority"])
        self.reverse_function_tree.expandItem(groups["role"])
        for column in range(7):
            self.reverse_function_tree.resizeColumnToContents(column)
        self._filter_reverse_functions()
        first_item = first_decompiled or first_fallback
        available = bool(self._reverse_workspace.functions)
        self.ctf_copilot_question.setEnabled(available)
        self.ctf_solver_request.setEnabled(available)
        self.ctf_copilot_ask_button.setEnabled(
            available
            and not (
                self._ctf_copilot_worker is not None
                and self._ctf_copilot_worker.isRunning()
            )
        )
        self.ctf_copilot_status.setText(
            "분석 Evidence 준비됨 · 묻기를 누를 때만 loopback 모델 서버에 연결합니다."
            if available
            else "CTF Copilot이 조회할 디코딩 함수 Evidence가 없습니다."
        )
        if first_item is not None:
            self.reverse_function_tree.setCurrentItem(first_item)
        else:
            self._replace_pseudocode_text(
                "기본 화면에 표시할 근거 있는 함수가 없습니다.\n\n"
                "Ghidra를 설치·연결한 뒤 ‘Ghidra 실제 C 디컴파일’을 켜고 다시 분석하거나, "
                "왼쪽의 ‘패딩·빈 함수’를 켜서 전체 정적 후보를 확인하세요."
            )
            self.reverse_assembly_table.setRowCount(0)
            self._reverse_assembly_rows = {}
            self.reverse_reference_table.setRowCount(0)
            self.ctf_call_graph_table.setRowCount(0)
            self.ctf_variable_table.setRowCount(0)
            self.ctf_data_flow_table.setRowCount(0)
            self.ctf_constraint_table.setRowCount(0)
            self.ctf_hex_table.setRowCount(0)
            self.ctf_runtime_table.setRowCount(0)

    def _populate_ctf_linear_disassembly(self, primary: object) -> None:
        document = (
            primary.get("disassembly")
            if isinstance(primary, dict)
            else getattr(primary, "disassembly", None)
        )
        instruction_index: dict[int, dict] = {}
        if isinstance(document, dict):
            for item in document.get("instructions", []):
                if isinstance(item, dict) and isinstance(item.get("address"), int):
                    instruction_index[int(item["address"])] = item
        for function in self._reverse_workspace.functions:
            for item in function.instructions:
                if isinstance(item.get("address"), int):
                    instruction_index[int(item["address"])] = item
        instructions = [
            instruction_index[address] for address in sorted(instruction_index)
        ]
        displayed = instructions[:15_000]
        owners: dict[int, str] = {}
        for function in self._reverse_workspace.functions:
            name = self._ctf_function_name(function)
            for instruction in function.instructions:
                owners[int(instruction.get("address", 0))] = name

        table = self.ctf_linear_disassembly_table
        table.setUpdatesEnabled(False)
        try:
            table.setRowCount(len(displayed))
            self._ctf_linear_rows = {}
            for row_index, instruction in enumerate(displayed):
                address = int(instruction.get("address", 0))
                target = instruction.get("target_address")
                values = (
                    f"0x{address:016x}",
                    instruction.get("bytes_hex", ""),
                    instruction.get("mnemonic", ""),
                    instruction.get("operands", ""),
                    owners.get(address, ""),
                )
                self._set_table_row(table, row_index, values)
                self._ctf_linear_rows[address] = row_index
                for column in range(table.columnCount()):
                    item = table.item(row_index, column)
                    if item is None:
                        continue
                    item.setData(Qt.ItemDataRole.UserRole, address)
                    item.setData(Qt.ItemDataRole.UserRole + 1, target)
                    item.setData(
                        Qt.ItemDataRole.UserRole + 2,
                        str(instruction.get("target_kind", "")),
                    )
                self._apply_table_row_marker(table, row_index, address)
        finally:
            table.setUpdatesEnabled(True)

        suffix = " · 분석 상한 도달" if document and document.get("truncated") else ""
        display_suffix = (
            f" · 화면 상한 15,000개 중 {len(displayed)}개"
            if len(instructions) > len(displayed)
            else ""
        )
        self.ctf_linear_summary.setText(
            f"주소 순서 {len(instructions)}개 명령어{suffix}{display_suffix} · "
            "더블클릭하면 함수·의사코드·Assembly가 같은 주소로 이동합니다."
        )

    @Slot(int)
    def _ctf_copilot_provider_changed(self, _index: int) -> None:
        current = self.ctf_copilot_base_url.text().strip()
        defaults = {
            "ollama": "http://127.0.0.1:11434",
            "llama-cpp": "http://127.0.0.1:8080",
        }
        provider = str(self.ctf_copilot_provider.currentData() or "ollama")
        if not current or current in defaults.values():
            self.ctf_copilot_base_url.setText(defaults[provider])

    @Slot()
    def _start_ctf_copilot(self) -> None:
        self._open_ctf_tool_tab(self.ctf_copilot_tab_index)
        if (
            self._ctf_copilot_worker is not None
            and self._ctf_copilot_worker.isRunning()
        ):
            return
        if self._ctf_copilot_primary is None or not self._reverse_functions:
            QMessageBox.information(
                self,
                "CTF Copilot",
                "먼저 PE 분석을 완료해 함수·문자열·XREF Evidence를 만드세요.",
            )
            return
        model_name = self.ctf_copilot_model.text().strip()
        if not model_name:
            QMessageBox.warning(
                self,
                "로컬 모델 이름 필요",
                "Ollama 태그 또는 llama.cpp가 제공하는 모델 이름을 입력하세요.",
            )
            return
        question = self.ctf_copilot_question.toPlainText().strip()
        if not question:
            QMessageBox.warning(self, "질문 필요", "CTF 분석 질문을 입력하세요.")
            return
        provider = str(self.ctf_copilot_provider.currentData() or "ollama")
        base_url = self.ctf_copilot_base_url.text().strip()
        try:
            profile = (
                LocalModelProfile.ollama(model_name, base_url=base_url)
                if provider == "ollama"
                else LocalModelProfile.llama_cpp(model_name, base_url=base_url)
            )
        except ValueError as exc:
            QMessageBox.warning(self, "로컬 모델 설정 확인", str(exc))
            return

        context_address = self._selected_ctf_evidence_address()
        effective_question = question
        if self.ctf_solver_request.isChecked():
            effective_question += (
                "\n\nThe user explicitly requests one review-only Python/Z3 Solver "
                "Draft after you gather sufficient address-backed evidence. Call "
                "propose_solver_draft, but do not execute the code."
            )
        if context_address is not None:
            effective_question += (
                "\n\nCurrent GUI evidence location: "
                f"0x{context_address:x}. Use it only as the initial investigation context."
            )
        if len(effective_question) > 4_000:
            QMessageBox.warning(
                self,
                "질문이 너무 깁니다",
                "현재 함수 위치를 포함해 질문은 4,000자 이하여야 합니다.",
            )
            return

        self._ctf_copilot_last_result = None
        self._ctf_copilot_last_question = effective_question
        self._ctf_solver_last_result = None
        self._set_ctf_copilot_running(True)
        self.ctf_copilot_tabs.setCurrentIndex(0)
        self._clear_ctf_solver_draft(
            "새 Copilot 질문을 시작해 이전 Solver Draft와 실행 승인을 폐기했습니다."
        )
        self.ctf_copilot_output.setHtml(
            "<p>로컬 모델이 읽기 전용 CTF 도구로 Evidence를 확인하고 있습니다…</p>"
        )
        self.ctf_copilot_status.setText(
            f"{profile.provider} · {profile.model} · loopback 연결 시작 · 1/8턴"
        )
        self._ctf_copilot_worker = CtfCopilotWorker(
            self._ctf_copilot_primary,
            profile,
            effective_question,
            self,
        )
        self._ctf_copilot_worker.event_ready.connect(self._ctf_copilot_event)
        self._ctf_copilot_worker.result_ready.connect(self._ctf_copilot_result)
        self._ctf_copilot_worker.failed.connect(self._ctf_copilot_failed)
        self._ctf_copilot_worker.finished.connect(
            self._ctf_copilot_worker_finished
        )
        self._ctf_copilot_worker.start()

    def _selected_ctf_evidence_address(self) -> int | None:
        assembly_item = self.reverse_assembly_table.currentItem()
        if assembly_item is not None:
            address = assembly_item.data(Qt.ItemDataRole.UserRole)
            if isinstance(address, int):
                return address
        items = self.reverse_function_tree.selectedItems()
        if items:
            address = items[0].data(0, Qt.ItemDataRole.UserRole)
            if isinstance(address, int):
                return address
        return None

    @Slot(object)
    def _ctf_copilot_event(self, event) -> None:
        if not isinstance(event, dict):
            return
        if event.get("type") == "model-turn":
            self.ctf_copilot_status.setText(
                f"로컬 모델 응답 대기 · {int(event.get('turn', 0))}/8턴"
            )
        elif event.get("type") == "tool-result":
            action = (
                "Solver Draft"
                if event.get("tool") == "propose_solver_draft"
                else f"읽기 전용 {event.get('tool', '-')}"
            )
            self.ctf_copilot_status.setText(
                f"{action} · "
                f"{event.get('status', 'unknown')} · "
                f"{int(event.get('turn', 0))}/8턴"
            )

    @Slot(object)
    def _ctf_copilot_result(self, result) -> None:
        self._ctf_copilot_last_result = result
        self._ctf_solver_last_result = None
        answer = str(getattr(result, "answer", ""))
        status = str(getattr(result, "status", "unknown"))
        tools = tuple(getattr(result, "tools_used", ()))
        unique_tools = tuple(dict.fromkeys(str(value) for value in tools))
        error = getattr(result, "error", None)
        metadata = (
            f"상태 {escape(status)} · 모델 {escape(str(getattr(result, 'model', '-')))} · "
            f"턴 {int(getattr(result, 'turns', 0))}/8 · "
            f"도구 {int(getattr(result, 'tool_call_count', 0))}/16"
        )
        if unique_tools:
            metadata += " · " + escape(", ".join(unique_tools))
        error_html = (
            f"<p><b>오류:</b> {escape(str(error))}</p>" if error else ""
        )
        self.ctf_copilot_output.setHtml(
            f"<p style='color: palette(mid);'>{metadata}</p>"
            f"<p>{_ctf_copilot_answer_html(answer)}</p>{error_html}"
            "<p><small>주소를 누르면 CTF Workspace의 함수·Assembly·XREF가 함께 이동합니다.</small></p>"
        )
        self.ctf_copilot_status.setText(metadata)
        citations = tuple(getattr(result, "cited_addresses", ()))
        draft = getattr(result, "solver_draft", None)
        if isinstance(draft, SolverDraft):
            self._show_ctf_solver_draft(draft)
        else:
            self._clear_ctf_solver_draft(
                "이번 답변에는 검증을 통과한 Solver Draft가 없습니다."
            )
        if citations:
            try:
                address = int(str(citations[0]), 16)
            except ValueError:
                address = None
            if address is not None:
                self._open_ctf_location(address, origin="CTF Copilot")
        self._update_ctf_attempt_export_enabled()

    @Slot(str)
    def _ctf_copilot_failed(self, message: str) -> None:
        self._ctf_copilot_last_result = None
        self._ctf_solver_last_result = None
        safe_message = escape(str(message)[:2_000])
        self.ctf_copilot_output.setHtml(
            "<p><b>로컬 CTF Copilot을 실행하지 못했습니다.</b></p>"
            f"<p>{safe_message}</p>"
            "<p>모델 서버가 실행 중인지, 모델 이름과 loopback 주소가 맞는지 확인하세요.</p>"
        )
        self.ctf_copilot_status.setText("로컬 모델 연결 또는 응답 처리 실패")

    @Slot()
    def _ctf_copilot_worker_finished(self) -> None:
        worker = self._ctf_copilot_worker
        self._ctf_copilot_worker = None
        if worker is not None:
            worker.deleteLater()
        self._set_ctf_copilot_running(False)
        self._update_ctf_attempt_export_enabled()

    def _set_ctf_copilot_running(self, running: bool) -> None:
        has_evidence = bool(self._reverse_functions)
        self.ctf_copilot_provider.setEnabled(not running)
        self.ctf_copilot_model.setEnabled(not running)
        self.ctf_copilot_base_url.setEnabled(not running)
        self.ctf_copilot_question.setEnabled(not running and has_evidence)
        self.ctf_solver_request.setEnabled(not running and has_evidence)
        self.ctf_copilot_ask_button.setEnabled(not running and has_evidence)
        if running:
            self.ctf_attempt_save_button.setEnabled(False)
        else:
            self._update_ctf_attempt_export_enabled()

    def _show_ctf_solver_draft(self, draft: SolverDraft) -> None:
        self._ctf_solver_draft = draft
        self._ctf_solver_last_result = None
        self._open_ctf_tool_tab(self.ctf_copilot_tab_index)
        self.ctf_copilot_tabs.setCurrentIndex(1)
        self.ctf_solver_code.setPlainText(draft.code)
        dependency = "Python + Z3" if draft.requires_z3 else "Python 표준 라이브러리"
        addresses = ", ".join(draft.evidence_addresses) or "근거 주소 없음"
        self.ctf_solver_status.setText(
            f"Draft 준비 · {dependency} · SHA-256 {draft.digest} · 근거 {addresses}"
        )
        self.ctf_solver_status.setToolTip(draft.explanation)
        self.ctf_solver_approval.setChecked(False)
        self.ctf_solver_approval.setEnabled(True)
        self.ctf_solver_run_button.setEnabled(False)
        self.ctf_solver_output.setHtml(
            "<p><b>아직 실행되지 않았습니다.</b> 전체 코드·설명·SHA-256을 "
            "검토한 뒤 이번 1회 승인 체크를 해야 실행할 수 있습니다.</p>"
        )

    def _clear_ctf_solver_draft(self, message: str) -> None:
        self._ctf_solver_draft = None
        self._ctf_solver_last_result = None
        if hasattr(self, "ctf_solver_code"):
            self.ctf_solver_code.clear()
            self.ctf_solver_approval.setChecked(False)
            self.ctf_solver_approval.setEnabled(False)
            self.ctf_solver_run_button.setEnabled(False)
            self.ctf_solver_status.setText(message)

    @Slot(bool)
    def _ctf_solver_approval_changed(self, approved: bool) -> None:
        running = (
            self._ctf_solver_worker is not None
            and self._ctf_solver_worker.isRunning()
        )
        self.ctf_solver_run_button.setEnabled(
            bool(approved) and self._ctf_solver_draft is not None and not running
        )

    @Slot()
    def _start_ctf_solver(self) -> None:
        self._open_ctf_tool_tab(self.ctf_copilot_tab_index)
        if (
            self._ctf_solver_worker is not None
            and self._ctf_solver_worker.isRunning()
        ):
            return
        draft = self._ctf_solver_draft
        if draft is None or not self.ctf_solver_approval.isChecked():
            QMessageBox.warning(
                self,
                "Solver 실행 승인 필요",
                "표시된 코드와 SHA-256을 검토하고 이번 1회 실행을 승인하세요.",
            )
            return
        self.ctf_solver_approval.setChecked(False)
        self._set_ctf_solver_running(True)
        self.ctf_copilot_tabs.setCurrentIndex(1)
        self.ctf_solver_status.setText(
            f"별도 제한 프로세스에서 실행 중 · SHA-256 {draft.digest} · 최대 10초"
        )
        self.ctf_solver_output.setHtml(
            "<p>임시 작업 폴더에서 제한된 Python/Z3 Solver를 실행하고 있습니다…</p>"
        )
        self._ctf_solver_worker = CtfSolverWorker(draft, parent=self)
        self._ctf_solver_worker.result_ready.connect(self._ctf_solver_result)
        self._ctf_solver_worker.failed.connect(self._ctf_solver_failed)
        self._ctf_solver_worker.finished.connect(self._ctf_solver_worker_finished)
        self._ctf_solver_worker.start()

    @Slot(object)
    def _ctf_solver_result(self, result) -> None:
        if not isinstance(result, dict):
            self._ctf_solver_failed("Solver runner가 구조화된 결과를 반환하지 않았습니다.")
            return
        active_digest = (
            self._ctf_solver_draft.digest
            if self._ctf_solver_draft is not None
            else None
        )
        if result.get("draft_digest") != active_digest:
            self.ctf_solver_output.setHtml(
                "<p><b>이전 분석의 Solver 결과를 폐기했습니다.</b></p>"
            )
            self.ctf_solver_status.setText(
                "현재 분석의 Draft SHA-256과 실행 결과가 일치하지 않습니다."
            )
            return
        self._ctf_solver_last_result = dict(result)
        status = str(result.get("status", "unknown"))
        stdout = str(result.get("stdout", ""))
        stderr = str(result.get("stderr", ""))
        error = result.get("error")
        limits = result.get("limits") if isinstance(result.get("limits"), dict) else {}
        body = f"<p><b>상태:</b> {escape(status)}</p>"
        if stdout:
            body += f"<p><b>출력</b><br>{_ctf_solver_output_html(stdout)}</p>"
        if stderr:
            body += f"<p><b>표준 오류</b><br>{_ctf_solver_output_html(stderr)}</p>"
        if error:
            body += f"<p><b>오류:</b> {escape(str(error))}</p>"
        body += (
            "<p><small>별도 프로세스 · 임시 작업 폴더 · stdin/shell 차단 · "
            "허용 Import만 제공 · 승인 재사용 없음</small></p>"
        )
        self.ctf_solver_output.setHtml(body)
        self.ctf_solver_status.setText(
            f"Solver {status} · 메모리 제한 "
            f"{'적용' if limits.get('memory_enforced') else '정적 API 제한'} · "
            "다시 실행하려면 코드를 재검토하고 새로 승인해야 합니다."
        )
        self._update_ctf_attempt_export_enabled()

    @Slot(str)
    def _ctf_solver_failed(self, message: str) -> None:
        self.ctf_solver_output.setHtml(
            "<p><b>Solver 실행기를 시작하지 못했습니다.</b></p>"
            f"<p>{escape(str(message)[:2_000])}</p>"
        )
        self.ctf_solver_status.setText("Solver runner 실패 · 코드는 GUI에서 실행되지 않았습니다.")

    @Slot()
    def _ctf_solver_worker_finished(self) -> None:
        worker = self._ctf_solver_worker
        self._ctf_solver_worker = None
        if worker is not None:
            worker.deleteLater()
        self._set_ctf_solver_running(False)
        self._update_ctf_attempt_export_enabled()

    def _set_ctf_solver_running(self, running: bool) -> None:
        self.ctf_solver_code.setEnabled(not running)
        self.ctf_solver_approval.setEnabled(
            not running and self._ctf_solver_draft is not None
        )
        self.ctf_solver_run_button.setEnabled(False)
        if running:
            self.ctf_attempt_save_button.setEnabled(False)
        else:
            self._update_ctf_attempt_export_enabled()

    def _update_ctf_attempt_export_enabled(self) -> None:
        if not hasattr(self, "ctf_attempt_save_button"):
            return
        copilot_running = (
            self._ctf_copilot_worker is not None
            and self._ctf_copilot_worker.isRunning()
        )
        solver_running = (
            self._ctf_solver_worker is not None
            and self._ctf_solver_worker.isRunning()
        )
        self.ctf_attempt_save_button.setEnabled(
            self._ctf_copilot_last_result is not None
            and bool(self._ctf_copilot_last_question)
            and not copilot_running
            and not solver_running
        )

    @Slot()
    def _save_ctf_attempt(self) -> None:
        result = self._ctf_copilot_last_result
        question = self._ctf_copilot_last_question
        if result is None or not question:
            QMessageBox.information(
                self,
                "Agent Attempt 없음",
                "먼저 현재 분석에서 Copilot 질문을 완료하세요.",
            )
            return
        generic_label = "일반 분석 · 회귀 판정 없음"
        choices = (generic_label, *regression_case_choices())
        choice, accepted = QInputDialog.getItem(
            self,
            "Agent Attempt 유형",
            "현재 분석이 b6 내장 회귀 case라면 정확한 ID를 선택하세요.\n"
            "선택은 대상 바이너리 동일성을 증명하지 않습니다.",
            choices,
            0,
            False,
        )
        if not accepted:
            return
        case_id = None if choice == generic_label else str(choice)
        try:
            document = build_agent_attempt(
                question=question,
                result=result,
                solver_execution=self._ctf_solver_last_result,
                regression_case_id=case_id,
            )
        except ValueError as exc:
            QMessageBox.warning(self, "Agent Attempt 생성 실패", str(exc))
            return
        selected, _ = QFileDialog.getSaveFileName(
            self,
            "CTF Agent Attempt 저장",
            "twilight-ctf-agent-attempt.json",
            "JSON (*.json)",
        )
        if not selected:
            return
        destination = Path(selected)
        try:
            write_agent_attempt(
                destination,
                document,
                overwrite=destination.exists(),
            )
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, "Agent Attempt 저장 실패", str(exc))
            return
        evaluation = document.get("regression")
        evaluation_status = (
            evaluation.get("status", "not_requested")
            if isinstance(evaluation, dict)
            else "not_requested"
        )
        QMessageBox.information(
            self,
            "Agent Attempt 저장 완료",
            f"SHA-256 {document['attempt_digest']}\n"
            f"회귀 판정 {evaluation_status}\n\n"
            "질문 원문과 도구 인자·결과 원문은 저장하지 않았습니다.",
        )

    @Slot(QUrl)
    def _open_ctf_copilot_address(self, url: QUrl) -> None:
        if url.scheme() != "twilight" or url.host() != "address":
            return
        try:
            address = int(url.path().lstrip("/"), 16)
        except ValueError:
            return
        self._open_ctf_location(address, origin="CTF Copilot 근거")

    @Slot(str)
    def _filter_reverse_functions(self, _value: str = "") -> None:
        if not hasattr(self, "reverse_function_tree"):
            return
        query = self.reverse_search.text().strip().casefold()
        show_noise = self.reverse_show_noise.isChecked()
        for index in range(self.reverse_function_tree.topLevelItemCount()):
            root = self.reverse_function_tree.topLevelItem(index)
            visible = 0
            for child_index in range(root.childCount()):
                child = root.child(child_index)
                function = self._reverse_functions.get(
                    int(child.data(0, Qt.ItemDataRole.UserRole) or 0)
                )
                haystack = " ".join(child.text(column) for column in range(7))
                if function is not None:
                    haystack += " " + " ".join(function.review_reasons)
                matched = not query or query in haystack.casefold()
                if (
                    not query
                    and not show_noise
                    and function is not None
                    and function.low_value
                ):
                    matched = False
                child.setHidden(not matched)
                visible += int(matched)
            root.setHidden(visible == 0)

    @Slot(str)
    def _filter_ctf_explorer(self, _value: str = "") -> None:
        self._filter_reverse_functions()
        if not hasattr(self, "ctf_symbol_table"):
            return
        query = self.reverse_search.text().strip().casefold()
        for table in (self.ctf_symbol_table, self.ctf_import_table):
            for row in range(table.rowCount()):
                haystack = " ".join(
                    table.item(row, column).text()
                    for column in range(table.columnCount())
                    if table.item(row, column) is not None
                )
                table.setRowHidden(
                    row,
                    bool(query) and query not in haystack.casefold(),
                )

    def _ctf_function_name(self, function: ReverseFunction) -> str:
        return self._ctf_function_aliases.get(function.address, function.display_name)

    def _ctf_pseudocode_aliases(self) -> PseudocodeAliases:
        """Compile the current function aliases for one pseudocode render."""
        return PseudocodeAliases.for_functions(
            self._ctf_function_aliases, self._reverse_functions
        )

    def _with_ctf_pseudocode_aliases(self, value: str) -> str:
        return self._ctf_pseudocode_aliases().apply(value)

    def _persist_ctf_annotations(self) -> bool:
        if self._ctf_source_sha256 is None:
            QMessageBox.warning(
                self,
                "CTF 주석 저장 불가",
                "현재 결과에 file.sha256 Evidence가 없어 별칭과 마커를 안전하게 연결할 수 없습니다.",
            )
            return False
        try:
            save_ctf_annotations(
                self.workspace_input.text().strip() or "workspaces",
                self._ctf_source_sha256,
                function_aliases=self._ctf_function_aliases,
                markers=self._ctf_markers,
            )
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, "CTF 주석 저장 실패", str(exc))
            return False
        return True

    def _apply_tree_item_marker(self, item: QTreeWidgetItem, address: int) -> None:
        marker = self._ctf_markers.get(address)
        for column in range(self.reverse_function_tree.columnCount()):
            if marker in MARKER_COLORS:
                item.setBackground(
                    column, QBrush(QColor(MARKER_COLORS[marker][1]))
                )
                item.setForeground(column, QBrush(QColor("#111827")))
            else:
                item.setBackground(column, QBrush())
                item.setForeground(column, QBrush())

    def _apply_table_row_marker(
        self, table: QTableWidget, row: int, address: int
    ) -> None:
        marker = self._ctf_markers.get(address)
        for column in range(table.columnCount()):
            item = table.item(row, column)
            if item is None:
                continue
            if address == self._ctf_jump_address:
                item.setBackground(QBrush(QColor(CTF_JUMP_BACKGROUND)))
                item.setForeground(QBrush(QColor(CTF_JUMP_FOREGROUND)))
            elif marker in MARKER_COLORS:
                item.setBackground(QBrush(QColor(MARKER_COLORS[marker][1])))
                item.setForeground(QBrush(QColor("#111827")))
            else:
                item.setBackground(QBrush())
                item.setForeground(QBrush())

    def _refresh_function_annotation(self, address: int) -> None:
        function = self._reverse_functions.get(address)
        if function is None:
            return
        matches = self.reverse_function_tree.findItems(
            f"0x{address:x}",
            Qt.MatchFlag.MatchExactly | Qt.MatchFlag.MatchRecursive,
            1,
        )
        for item in matches:
            item.setText(0, self._ctf_function_name(function))
            item.setToolTip(
                0,
                f"원래 이름: {function.display_name}\n"
                + " · ".join(function.review_reasons),
            )
            self._apply_tree_item_marker(item, address)

    @Slot()
    def _rename_selected_function(self) -> None:
        items = self.reverse_function_tree.selectedItems()
        address = (
            items[0].data(0, Qt.ItemDataRole.UserRole) if items else None
        )
        if not isinstance(address, int) or address not in self._reverse_functions:
            return
        function = self._reverse_functions[address]
        alias, accepted = QInputDialog.getText(
            self,
            "함수 이름 변경",
            f"원래 이름: {function.display_name}\n새 별칭 (비우면 원래 이름 복원)",
            text=self._ctf_function_aliases.get(address, ""),
        )
        if not accepted:
            return
        alias = alias.strip()
        if len(alias) > 128 or any(
            ord(character) < 32 or ord(character) == 127 for character in alias
        ):
            QMessageBox.warning(
                self,
                "함수 이름 변경",
                "별칭은 제어문자 없이 128자 이하여야 합니다.",
            )
            return
        previous = self._ctf_function_aliases.get(address)
        if alias:
            self._ctf_function_aliases[address] = alias
        else:
            self._ctf_function_aliases.pop(address, None)
        if not self._persist_ctf_annotations():
            if previous is None:
                self._ctf_function_aliases.pop(address, None)
            else:
                self._ctf_function_aliases[address] = previous
            return
        self._refresh_function_annotation(address)
        for instruction in function.instructions:
            row = self._ctf_linear_rows.get(int(instruction.get("address", 0)))
            if row is not None:
                item = self.ctf_linear_disassembly_table.item(row, 4)
                if item is not None:
                    item.setText(self._ctf_function_name(function))
        self._show_reverse_function()
        self.statusBar().showMessage(
            f"0x{address:x} 함수 이름을 {self._ctf_function_name(function)}(으)로 저장했습니다."
        )

    def _set_ctf_marker(self, address: int, marker: str | None) -> None:
        if not isinstance(address, int):
            return
        previous = self._ctf_markers.get(address)
        if marker is None:
            self._ctf_markers.pop(address, None)
        elif marker in MARKER_COLORS:
            self._ctf_markers[address] = marker
        else:
            return
        if not self._persist_ctf_annotations():
            if previous is None:
                self._ctf_markers.pop(address, None)
            else:
                self._ctf_markers[address] = previous
            return
        self._refresh_function_annotation(address)
        self._show_reverse_function()
        row = self._ctf_linear_rows.get(address)
        if row is not None:
            self._apply_table_row_marker(
                self.ctf_linear_disassembly_table, row, address
            )
        label = MARKER_COLORS[marker][0] if marker in MARKER_COLORS else "지움"
        self.statusBar().showMessage(f"0x{address:x} 형광 마커: {label}")

    def _add_marker_menu(self, menu: QMenu, address: int) -> None:
        marker_menu = menu.addMenu("형광 마커")
        for marker, (label, color) in MARKER_COLORS.items():
            action = marker_menu.addAction(f"{label}  {color}")
            action.triggered.connect(
                lambda _checked=False, value=marker: self._set_ctf_marker(
                    address, value
                )
            )
        marker_menu.addSeparator()
        clear_action = marker_menu.addAction("마커 지우기")
        clear_action.triggered.connect(
            lambda _checked=False: self._set_ctf_marker(address, None)
        )

    @Slot(object)
    def _show_function_context_menu(self, position) -> None:
        item = self.reverse_function_tree.itemAt(position)
        address = item.data(0, Qt.ItemDataRole.UserRole) if item is not None else None
        if not isinstance(address, int):
            return
        self.reverse_function_tree.setCurrentItem(item)
        menu = QMenu(self.reverse_function_tree)
        rename_action = menu.addAction("함수 이름 변경…  F2")
        rename_action.triggered.connect(self._rename_selected_function)
        self._add_marker_menu(menu, address)
        menu.exec(self.reverse_function_tree.viewport().mapToGlobal(position))

    @Slot(object)
    def _show_assembly_context_menu(self, position) -> None:
        item = self.reverse_assembly_table.itemAt(position)
        address = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        if not isinstance(address, int):
            return
        menu = QMenu(self.reverse_assembly_table)
        self._add_marker_menu(menu, address)
        menu.exec(self.reverse_assembly_table.viewport().mapToGlobal(position))

    @Slot(object)
    def _show_linear_assembly_context_menu(self, position) -> None:
        item = self.ctf_linear_disassembly_table.itemAt(position)
        address = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        if not isinstance(address, int):
            return
        menu = QMenu(self.ctf_linear_disassembly_table)
        self._add_marker_menu(menu, address)
        menu.exec(
            self.ctf_linear_disassembly_table.viewport().mapToGlobal(position)
        )

    @Slot(object)
    def _show_pseudocode_context_menu(self, position) -> None:
        cursor = self.reverse_pseudocode.cursorForPosition(position)
        address = self._ctf_pseudocode_index.address_by_block.get(
            cursor.blockNumber(), self._ctf_current_function_address
        )
        menu = self.reverse_pseudocode.createStandardContextMenu()
        if isinstance(address, int):
            menu.addSeparator()
            self._add_marker_menu(menu, address)
        menu.exec(self.reverse_pseudocode.viewport().mapToGlobal(position))

    @Slot(QUrl)
    def _jump_from_pseudocode_link(self, url: QUrl) -> None:
        if url.scheme() != "twilight" or url.authority() != "call" or url.hasQuery() or url.hasFragment():
            return
        match = re.fullmatch(r"/(0x[0-9a-f]{1,16})/(0x[0-9a-f]{1,16})", url.path())
        if match is None:
            return
        source, target = (int(value, 16) for value in match.groups())
        if (source, target) not in self._ctf_pseudocode_links:
            return
        jump = self._ctf_string_jump
        if jump is not None and jump.string is not None:
            string = replace(jump.string, query=self.reverse_search.text())
            focus = source if source != string.reference_source else None
            self._push_ctf_history(replace(jump, string=string, focus_address=focus))
        else:
            self._push_ctf_history(_CtfJump(source, False, "의사코드 호출 위치"))
        self._open_ctf_location(target, origin="의사코드 호출")
        self.reverse_pseudocode.setFocus(Qt.FocusReason.OtherFocusReason)

    def _apply_pseudocode_markers(self, function: ReverseFunction) -> None:
        selections: list[QTextEdit.ExtraSelection] = []

        def highlight(cursor: QTextCursor, background: str, foreground: str) -> None:
            selection = QTextEdit.ExtraSelection()
            selection.cursor = cursor
            selection.format.setProperty(QTextFormat.Property.FullWidthSelection, True)
            selection.format.setBackground(QBrush(QColor(background)))
            selection.format.setForeground(QBrush(QColor(foreground)))
            selections.append(selection)

        for address, marker in self._ctf_markers.items():
            if marker not in MARKER_COLORS or not function.address <= address < function.end:
                continue
            cursor = self._pseudocode_cursor_at(address)
            if cursor is None and address == function.address:
                cursor = QTextCursor(self.reverse_pseudocode.document())
            if cursor is not None:
                highlight(cursor, MARKER_COLORS[marker][1], "#111827")
        jump_address = self._ctf_jump_address
        if isinstance(jump_address, int) and function.address <= jump_address < function.end:
            cursor = self._pseudocode_cursor_at(jump_address)
            if cursor is not None:
                highlight(cursor, CTF_JUMP_BACKGROUND, CTF_JUMP_FOREGROUND)
        self.reverse_pseudocode.setExtraSelections(selections)

    def _replace_pseudocode_text(self, text: str) -> None:
        # Replacing text through the editor can carry the current link format
        # into the next function. Start with plain document text before linking.
        self.reverse_pseudocode.document().setPlainText(text)
        self.reverse_pseudocode.moveCursor(QTextCursor.MoveOperation.Start)

    @Slot()
    def _show_reverse_function(self) -> None:
        items = self.reverse_function_tree.selectedItems()
        if not items:
            return
        address = items[0].data(0, Qt.ItemDataRole.UserRole)
        if not isinstance(address, int):
            return
        function = self._reverse_functions.get(address)
        if function is None:
            return
        self._restore_ctf_view_after_string_data()
        if self._ctf_current_function_address != address:
            self._ctf_string_jump = None
            self.ctf_string_context.hide()
        self._ctf_current_function_address = function.address
        display_name = self._ctf_function_name(function)
        reasons = " · ".join(function.review_reasons)
        pseudocode_source = "Ghidra 실제 디컴파일" if function.decompiled_code else "TWILIGHT 정적 근사"
        signature = f" · {function.signature}" if function.signature else ""
        self.reverse_function_label.setText(
            f"{display_name} · 0x{function.address:x}–0x{function.end:x} · "
            f"Role {function.role or '-'} · Confidence {function.confidence} · "
            f"Caller/Callee {function.callers}/{function.callees} · Score {function.review_score}"
        )
        self.reverse_function_label.setToolTip(
            f"원래 분석 이름: {function.display_name}\n"
            f"의사코드 출처: {pseudocode_source}{signature}\n"
            f"우선 조사 근거: {reasons}"
        )
        self.reverse_pseudocode_source.setText(
            "Ghidra C 의사코드"
            if function.decompiled_code
            else "명령어 기반 근사 · 이 함수의 Ghidra C 없음"
        )
        self.reverse_pseudocode_source.setToolTip(
            function.decompiler_error or (
                "Ghidra를 연결하고 ‘Ghidra 실제 디컴파일 사용’을 켠 뒤 다시 분석하면 "
                "복원 가능한 함수에 C 의사코드가 표시됩니다."
                if not function.decompiled_code else "분할 보기에서 어셈블리를 대조할 수 있습니다."
            )
        )
        raw_code = render_pseudocode(function)
        aliases = self._ctf_pseudocode_aliases()
        self._ctf_syncing_views = True
        try:
            self._replace_pseudocode_text(aliases.apply(raw_code))
            document = self.reverse_pseudocode.document()
            self._ctf_pseudocode_index = (
                PseudocodeIndex.build(function, raw_code)
                if document.blockCount() == raw_code.count("\n") + 1
                else PseudocodeIndex()
            )
            # Links compare the displayed (aliased) lines with Ghidra's export,
            # so they need the same substitution to survive a rename.
            self._ctf_pseudocode_links = install_pseudocode_call_links(
                self.reverse_pseudocode, function, self._reverse_functions,
                self._ctf_pseudocode_index, rename=aliases.apply,
            )
        finally:
            self._ctf_syncing_views = False
        self._apply_pseudocode_markers(function)
        self.reverse_assembly_table.setRowCount(len(function.instructions))
        assembly_rows: dict[int, int] = {}
        self._reverse_assembly_rows = assembly_rows
        for row_index, instruction in enumerate(function.instructions):
            # Same value stored as UserRole below; keep the first row, as the
            # previous top-down row scan matched the first row first.
            assembly_rows.setdefault(int(instruction.get("address", 0)), row_index)
            target = instruction.get("target_address")
            target_function = (
                self._reverse_functions.get(target) if isinstance(target, int) else None
            )
            target_name = (
                self._ctf_function_name(target_function)
                if target_function is not None
                else ""
            )
            values = (
                f"0x{int(instruction.get('address', 0)):x}",
                instruction.get("bytes_hex", ""),
                instruction.get("mnemonic", ""),
                instruction.get("operands", ""),
                instruction.get("flow", ""),
                f"0x{target:x} {target_name} ({instruction.get('target_kind', '')})"
                if isinstance(target, int)
                else "",
            )
            self._set_table_row(self.reverse_assembly_table, row_index, values)
            for column in range(self.reverse_assembly_table.columnCount()):
                item = self.reverse_assembly_table.item(row_index, column)
                if item is not None:
                    item.setData(
                        Qt.ItemDataRole.UserRole,
                        int(instruction.get("address", 0)),
                    )
                    item.setData(Qt.ItemDataRole.UserRole + 1, target)
                    item.setData(
                        Qt.ItemDataRole.UserRole + 2,
                        str(instruction.get("target_kind", "")),
                    )
            self._apply_table_row_marker(
                self.reverse_assembly_table,
                row_index,
                int(instruction.get("address", 0)),
            )
        self.reverse_assembly_table.resizeColumnsToContents()

        self.reverse_reference_label.setText(
            f"{display_name}의 XREF {len(function.references)}개"
        )
        self._populate_reverse_reference_rows(function.references)
        self._refresh_reverse_detail_tabs(function, function.address)

    def _refresh_reverse_detail_tabs(
        self,
        function: ReverseFunction,
        selected_address: int,
    ) -> None:
        self._populate_call_graph_rows(function)
        self._populate_variable_rows(function)
        self._populate_data_flow_rows(function, selected_address)
        self._populate_hex_rows(selected_address)
        self._populate_runtime_overlay_rows(function)

    def _populate_call_graph_rows(self, function: ReverseFunction) -> None:
        if self._ctf_call_path_source != function.address:
            self._ctf_call_path_source = function.address
            self.ctf_call_path_table.setRowCount(0)
            self.ctf_call_path_summary.setText(
                f"0x{function.address:x}에서 대상 함수까지 · 정적 호출 경로"
            )
        all_rows = (
            call_rows(
                self._call_graph,
                function.address,
                self._reverse_workspace.functions,
            )
            if self._call_graph is not None and self._reverse_workspace is not None
            else ()
        )
        rows = all_rows[:CTF_CONTEXT_TABLE_ROW_LIMIT]
        self.ctf_call_graph_summary.setText(
            f"{self._ctf_function_name(function)} · Caller {function.callers} / "
            f"Callee {function.callees} · 표시 edge {len(rows)}/{len(all_rows)}개"
            + (
                " · 상한 도달"
                if len(all_rows) > len(rows)
                or (
                    self._call_graph is not None
                    and self._call_graph.truncated
                )
                else ""
            )
        )
        self.ctf_call_graph_summary.setToolTip(self.ctf_call_graph_summary.text())
        self.ctf_call_graph_table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            call_site = row.get("call_site")
            peer = self._reverse_functions.get(int(row.get("address", 0)))
            values = (
                row.get("direction", ""),
                f"0x{int(row.get('address', 0)):x}",
                self._ctf_function_name(peer) if peer is not None else row.get("name", ""),
                f"0x{call_site:x}" if isinstance(call_site, int) else "",
                row.get("kind", ""),
                "yes" if row.get("computed") else "no",
            )
            self._set_table_row(self.ctf_call_graph_table, row_index, values)
            for column in range(self.ctf_call_graph_table.columnCount()):
                item = self.ctf_call_graph_table.item(row_index, column)
                if item is not None:
                    item.setData(
                        Qt.ItemDataRole.UserRole,
                        call_site if column == 3 and isinstance(call_site, int)
                        else int(row.get("address", 0)),
                    )
        self.ctf_call_graph_table.resizeColumnsToContents()

    @Slot()
    def _trace_ctf_call_path(self) -> None:
        self.ctf_call_path_table.setRowCount(0)
        if (self._call_graph is None or self._ctf_call_path_source is None
                or self._ctf_navigation is None):
            self.ctf_call_path_summary.setText("먼저 분석 결과에서 함수를 선택하세요.")
            return
        text = self.ctf_call_path_target.text().strip()
        try:
            if len(text) > 18 or not re.fullmatch(r"0[xX][0-9a-fA-F]+", text):
                raise ValueError("대상 함수 주소는 0x 접두 16진수로 입력하세요.")
            target = int(text, 16)
            # The same navigation index resolves interior code addresses without
            # attributing gaps between explicit function ranges to a function.
            function = self._ctf_navigation.function_containing(target)
            if function is None:
                raise ValueError("대상 주소에 알려진 함수가 없습니다.")
            result = trace_call_path(
                self._call_graph, self._ctf_call_path_source, function.address,
                max_depth=self.ctf_call_path_depth.value(),
            )
        except ValueError as exc:
            self.ctf_call_path_summary.setText(str(exc))
            return
        labels = {
            "found": f"정적 경로 {len(result.hops)}단계",
            "not_found": "현재 근거에서 경로 없음",
            "incomplete": "탐색 불완전 · 상한 또는 잘린 근거",
            "unknown_function": "그래프에 알려지지 않은 함수",
        }
        self.ctf_call_path_summary.setText(
            f"0x{result.source:x} → 0x{result.target:x} · {labels[result.status]}"
            f" · 조회 함수 {result.visited_count}개"
            + (" · 근거 상한 도달" if result.truncated else "")
        )
        self.ctf_call_path_summary.setToolTip(
            "\n".join((*result.reasons,
                "정적 호출 관계만 표시합니다. 실제 실행·인자·반환값의 흐름을 증명하지 않습니다.",
                "여러 호출 주소 중 하나를 대표로 표시합니다."))
        )
        self.ctf_call_path_table.setRowCount(len(result.hops))
        for row_index, edge in enumerate(result.hops):
            source = self._reverse_functions.get(edge.source)
            target = self._reverse_functions.get(edge.target)
            review = []
            if edge.computed:
                review.append("간접 호출 검토")
            if edge.call_site is None:
                review.append("호출 주소 없음")
            self._set_table_row(self.ctf_call_path_table, row_index, (
                row_index + 1,
                self._ctf_function_name(source) if source is not None else f"0x{edge.source:x}",
                f"0x{edge.call_site:x}" if edge.call_site is not None else "",
                self._ctf_function_name(target) if target is not None else f"0x{edge.target:x}",
                edge.kind,
                " · ".join(review),
            ))
            for column in range(self.ctf_call_path_table.columnCount()):
                item = self.ctf_call_path_table.item(row_index, column)
                address = edge.target if column == 3 else (
                    edge.call_site if column == 2 and edge.call_site is not None else edge.source
                )
                item.setData(Qt.ItemDataRole.UserRole, address)
        self.ctf_call_path_table.resizeColumnsToContents()

    @Slot(int, int)
    def _jump_from_call_path(self, row: int, column: int) -> None:
        item = self.ctf_call_path_table.item(row, column)
        if item is not None:
            self._open_ctf_location(item.data(Qt.ItemDataRole.UserRole), origin="Call Path")

    def _populate_variable_rows(self, function: ReverseFunction) -> None:
        frame = function.stack_frame
        if frame:
            self.ctf_stack_summary.setText(
                "Ghidra Stack Frame · "
                f"frame {frame.get('frame_size', '-')} · "
                f"locals {frame.get('local_size', '-')} · "
                f"parameters {frame.get('parameter_size', '-')} · "
                f"return offset {frame.get('return_address_offset', '-')} · "
                f"grows {'negative' if frame.get('grows_negative') else 'positive'}"
                + (" · rich export 상한 도달" if function.rich_truncated else "")
            )
        else:
            self.ctf_stack_summary.setText(
                "Ghidra Stack Frame 정보 없음 · 실제 디컴파일을 켠 분석에서 제공됩니다."
            )
        all_rows = [
            ("parameter", row) for row in function.parameters
        ] + [("local", row) for row in function.locals]
        rows = all_rows[:CTF_CONTEXT_TABLE_ROW_LIMIT]
        if len(all_rows) > len(rows):
            self.ctf_stack_summary.setText(
                self.ctf_stack_summary.text()
                + f" · 표시 {len(rows)}/{len(all_rows)}"
            )
        self.ctf_variable_table.setRowCount(len(rows))
        for row_index, (kind, row) in enumerate(rows):
            offset = row.get("stack_offset")
            values = (
                kind,
                row.get("name", ""),
                row.get("type", ""),
                row.get("storage", ""),
                str(offset) if offset is not None else row.get("register", ""),
                row.get("length", ""),
                row.get("first_use", ""),
            )
            self._set_table_row(self.ctf_variable_table, row_index, values)
        self.ctf_variable_table.resizeColumnsToContents()

    def _populate_data_flow_rows(
        self,
        function: ReverseFunction,
        selected_address: int,
    ) -> None:
        result = analyze_function_data_flow(
            function,
            address=selected_address,
            max_nodes=256,
            direction=self.ctf_data_flow_direction.currentData() or "both",
        )
        counts = result.to_dict()
        anchor_label = {
            "address-match": "선택 주소 기준",
            "function-default": "함수 기준",
            "address-unmapped": "선택 주소의 근거 없음 · 함수 기준 표시",
            "unavailable": "표시할 연산 또는 명령어 없음",
        }[result.anchor_status]
        branch_label = "함수 분기" if result.backend == "ghidra-pcode" else "구간 분기"
        self.ctf_data_flow_summary.setText(
            f"0x{selected_address:x} · {anchor_label} · {result.backend} · "
            f"Node {len(result.nodes)} · Edge {len(result.edges)} · "
            f"{branch_label} {len(result.branch_constraints)}"
            + f" · {result.identity_status} · 모호한 값 {result.ambiguous_variable_count}"
            + f" · 상수 {counts['constant_count']} / 미확정 {counts['unknown_value_count']}"
            + f" · 상수 조건 {counts['evaluated_condition_count']}"
            + (" · 상한 도달" if result.truncated else "")
        )
        self.ctf_data_flow_summary.setToolTip("\n".join(result.limitations))
        self.ctf_data_flow_table.setRowCount(len(result.nodes))
        for row_index, row in enumerate(result.nodes):
            address = int(row.get("address") or 0)
            inputs = row.get("inputs", ())
            constant = row.get("constant") or {}
            known = constant.get("status") == "constant"
            values = (
                f"0x{address:x}" if address else "",
                row.get("mnemonic", ""),
                row.get("output", ""),
                ", ".join(str(value) for value in inputs),
                row.get("summary", ""),
                f"{constant['hex']} : {constant['bits']}-bit" if known else "",
                "정적 상수" if known else "미확정" if row.get("output") else "출력 없음",
            )
            self._set_table_row(self.ctf_data_flow_table, row_index, values)
            for column in range(self.ctf_data_flow_table.columnCount()):
                item = self.ctf_data_flow_table.item(row_index, column)
                if item is not None:
                    item.setData(Qt.ItemDataRole.UserRole, address or None)
                    item.setToolTip(
                        f"Storage: {row.get('storage', '')}\n"
                        f"Output bits: {row.get('output_bits') or '?'}\n"
                        f"Unsigned: {constant.get('unsigned_decimal') or '-'}\n"
                        f"Signed: {constant.get('signed_decimal') or '-'}\n"
                        f"Reason: {constant.get('reason') or '-'}\n"
                        "함수 내 상수 계산 · 실제 실행·메모리 값의 증거가 아닙니다."
                    )
        self.ctf_data_flow_table.resizeColumnsToContents()

        self.ctf_constraint_table.setRowCount(len(result.branch_constraints))
        for row_index, row in enumerate(result.branch_constraints):
            address = int(row.get("address") or 0)
            target = row.get("target")
            target_text = (
                f"0x{target:x}" if isinstance(target, int) else str(target or "")
            )
            values = (
                f"0x{address:x}" if address else "",
                target_text,
                row.get("expression", ""),
                row.get("confidence", ""),
                "; ".join(row.get("issues", ())),
                {"taken": "참(상수)", "not-taken": "거짓(상수)"}.get(row.get("static_outcome"), "미확정"),
            )
            self._set_table_row(self.ctf_constraint_table, row_index, values)
            for column in range(self.ctf_constraint_table.columnCount()):
                item = self.ctf_constraint_table.item(row_index, column)
                if item is not None:
                    item.setData(Qt.ItemDataRole.UserRole, address or None)
                    item.setToolTip(
                        f"Condition bits: {row.get('condition_bits') or '?'}\n"
                        f"Taken: {row.get('taken_when', '')}\n"
                        f"Not taken: {row.get('not_taken_when', '')}\n"
                        f"Constant: {(row.get('constant_condition') or {}).get('hex') or 'unknown'}\n"
                        f"Reason: {row.get('static_outcome_reason') or (row.get('constant_condition') or {}).get('reason') or '-'}\n"
                        "정적 조건 계산은 이 분기의 실제 실행·도달 가능성을 증명하지 않습니다.\n"
                        + "\n".join(row.get("issues", ()))
                    )
        self.ctf_constraint_table.resizeColumnsToContents()

    def _refresh_data_flow_direction(self, _index: int) -> None:
        address = self._selected_ctf_evidence_address()
        if address is None or self._reverse_workspace is None:
            return
        for function in self._reverse_workspace.functions:
            if function.address <= address < function.end:
                self._populate_data_flow_rows(function, address)
                break

    def _populate_hex_rows(self, address: int, *, address_kind: str = "auto") -> bool:
        primary = self._ctf_copilot_primary
        path = (
            primary.get("target_path")
            if isinstance(primary, dict)
            else getattr(primary, "target_path", None)
        )
        prefix = f"{address_kind}:" if address_kind != "auto" else ""
        self.ctf_hex_address.setText(f"{prefix}0x{address:x}")
        self.ctf_hex_summary.setToolTip("")
        if not isinstance(path, str) or not path:
            self.ctf_hex_table.setRowCount(0)
            self.ctf_hex_summary.setText("현재 결과에 로컬 대상 파일 경로가 없습니다.")
            return False
        try:
            view = build_hex_view(path, address=address, length=2048, address_kind=address_kind)
        except (OSError, HexDataError, ValueError) as exc:
            self.ctf_hex_table.setRowCount(0)
            self.ctf_hex_summary.setText(f"Hex/Data mapping 불가: {exc}")
            return False
        self.ctf_hex_summary.setText(
            f"선택 위치 file 0x{view.mapping.file_offset:x} · {view.mapping.section} · "
            f"읽기 전용 · 보기 시작 file 0x{view.start_offset:x}"
        )
        self.ctf_hex_summary.setToolTip("\n".join(view.limitations))
        self.ctf_hex_table.setRowCount(len(view.rows))
        for row_index, row in enumerate(view.rows):
            values = (
                f"0x{row.file_offset:x}",
                f"0x{row.rva:x}" if row.rva is not None else "",
                f"0x{row.va:x}" if row.va is not None else "",
                row.section,
                row.bytes_hex,
                row.ascii,
                row.interpretation,
            )
            self._set_table_row(self.ctf_hex_table, row_index, values)
            jump_address = row.va if row.va is not None else row.rva
            for column in range(self.ctf_hex_table.columnCount()):
                item = self.ctf_hex_table.item(row_index, column)
                if item is not None:
                    item.setData(Qt.ItemDataRole.UserRole, jump_address)
        self.ctf_hex_table.resizeColumnsToContents()
        focus_row = (view.mapping.file_offset - view.start_offset) // 16
        self.ctf_hex_table.setCurrentCell(focus_row, 4)
        self.ctf_hex_table.scrollToItem(
            self.ctf_hex_table.item(focus_row, 4), QTableWidget.ScrollHint.PositionAtCenter
        )
        return True

    def _populate_runtime_overlay_rows(self, function: ReverseFunction) -> None:
        overlay = self._runtime_overlay
        all_hits = (
            tuple(
                hit
                for hit in overlay.hits
                if hit.function_address == function.address
            )
            if overlay is not None
            else ()
        )
        hits = all_hits[:CTF_CONTEXT_TABLE_ROW_LIMIT]
        if overlay is None:
            self.ctf_runtime_summary.setText("Runtime overlay를 만들지 못했습니다.")
        else:
            self.ctf_runtime_summary.setText(
                f"격리 동적 상태 {overlay.status} · {overlay.capture_mode} · "
                f"대상 결합 {overlay.target_binding} · Event {overlay.event_count} · "
                f"Matched {overlay.matched_event_count} · Correlated function "
                f"{overlay.correlated_function_count} · 주소 매핑 function "
                f"{overlay.address_matched_function_count} · 실행 확인 function "
                f"{overlay.executed_function_count} · 거부 주소 "
                f"{overlay.rejected_address_count} · 현재 함수 hit "
                f"{len(hits)}/{len(all_hits)}"
                + (
                    " · 상한 도달"
                    if overlay.truncated or len(all_hits) > len(hits)
                    else ""
                )
            )
            self.ctf_runtime_summary.setToolTip("\n".join(overlay.limitations))
        self.ctf_runtime_table.setRowCount(len(hits))
        for row_index, hit in enumerate(hits):
            values = (
                hit.event_index,
                hit.timestamp,
                hit.action,
                hit.api,
                f"0x{hit.source_address:x}"
                if hit.source_address is not None
                else f"0x{hit.function_address:x}",
                hit.reason
                + (
                    " · live-confirmed"
                    if hit.execution_confirmed
                    else " · replay/correlation-only"
                ),
            )
            self._set_table_row(self.ctf_runtime_table, row_index, values)
            address = hit.source_address or hit.function_address
            for column in range(self.ctf_runtime_table.columnCount()):
                item = self.ctf_runtime_table.item(row_index, column)
                if item is not None:
                    item.setData(Qt.ItemDataRole.UserRole, address)
        self.ctf_runtime_table.resizeColumnsToContents()

    def _populate_reverse_reference_rows(self, references) -> None:
        rows = tuple(row for row in references if isinstance(row, dict))
        self.reverse_reference_table.setRowCount(len(rows))
        for row_index, reference in enumerate(rows):
            source_address = int(reference.get("source", 0))
            target_address = int(reference.get("target", 0))
            source_function = (
                self._ctf_navigation.function_containing(source_address)
                if self._ctf_navigation is not None else None
            )
            target_function = self._reverse_functions.get(target_address)
            alias = (
                self._ctf_function_aliases.get(target_function.address)
                if target_function is not None
                else None
            )
            values = (
                f"0x{source_address:x}",
                self._ctf_function_name(source_function) if source_function is not None else "—",
                reference.get("kind", ""),
                f"0x{target_address:x}",
                alias or reference.get("symbol", ""),
                "yes" if reference.get("resolved") else "no",
            )
            self._set_table_row(self.reverse_reference_table, row_index, values)
            for column in range(self.reverse_reference_table.columnCount()):
                item = self.reverse_reference_table.item(row_index, column)
                if item is not None:
                    item.setData(
                        Qt.ItemDataRole.UserRole,
                        source_address,
                    )
                    item.setData(
                        Qt.ItemDataRole.UserRole + 1,
                        target_address,
                    )
                    item.setData(
                        Qt.ItemDataRole.UserRole + 2,
                        str(reference.get("kind", "")),
                    )
        self.reverse_reference_table.resizeColumnsToContents()

    @Slot()
    def _refresh_ghidra_status(self) -> None:
        executable = discover_ghidra_headless()
        if executable:
            version = read_ghidra_version(executable)
            prefix = version or "Ghidra Headless"
            self.ghidra_status_label.setText(
                f"{prefix} 연결됨 · 다음 파일 분석에서 실제 C 디컴파일을 사용할 수 있습니다. "
                f"경로: {executable}"
            )
            self.ghidra_status_label.setToolTip(executable)
            self.ghidra_connect_button.setText("Ghidra 연결 변경…")
            self.decompile_with_ghidra.setToolTip(
                f"연결된 Ghidra Headless: {executable}"
            )
            return
        self.ghidra_status_label.setText(
            "Ghidra 미연결 · 실제 C 대신 정적 의사코드 근사가 표시됩니다."
        )
        self.ghidra_status_label.setToolTip("")
        self.ghidra_connect_button.setText("Ghidra 연결…")
        self.decompile_with_ghidra.setToolTip(
            "Ghidra를 연결하면 대상을 실행하지 않고 Headless로 실제 C 의사코드를 생성합니다."
        )

    @Slot()
    def _open_ghidra_tool_manager(self) -> None:
        if not hasattr(self, "tool_manager"):
            return
        self.ctf_focus_button.setChecked(False)
        self.tool_manager.refresh()
        self.tool_manager.select_plugin("nsa.ghidra-headless")
        self._select_result_page(self.tool_manager)
        self.statusBar().showMessage(
            "Ghidra 행에서 설치 폴더 또는 analyzeHeadless.bat을 수동 연결하세요."
        )

    @Slot()
    def _open_ghidra_run(self) -> None:
        primary = self._ctf_copilot_primary
        decompilation = getattr(primary, "decompilation", None) or {}
        run_directory = decompilation.get("run_directory")
        if not isinstance(run_directory, str) or not Path(run_directory).is_dir():
            if discover_ghidra_headless() is None:
                self._open_ghidra_tool_manager()
            else:
                self.ctf_focus_button.setChecked(False)
                self.analysis_control_panel.ensureWidgetVisible(self.decompile_with_ghidra)
                self.decompile_with_ghidra.setFocus(Qt.FocusReason.ShortcutFocusReason)
                self.statusBar().showMessage(
                    "‘Ghidra 실제 디컴파일 사용’을 켜고 다시 분석하면 C 의사코드를 볼 수 있어요."
                )
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(run_directory))

    @Slot(int, int)
    def _open_reverse_from_function(self, row: int, _column: int) -> None:
        item = self.function_table.item(row, 0)
        address = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        self._open_ctf_location(address, origin="Functions")

    @Slot(object, int)
    def _open_reverse_tree_location(self, item, _column: int) -> None:
        address = item.data(0, Qt.ItemDataRole.UserRole) if item is not None else None
        self._open_ctf_location(address, origin="Function Explorer")

    @Slot(int, int)
    def _jump_from_ctf_symbol(self, row: int, _column: int) -> None:
        self._open_symbol_row(self.ctf_symbol_table, row, "Strings / Exports")

    @Slot(int, int)
    def _jump_from_symbol(self, row: int, _column: int) -> None:
        self._open_symbol_row(self.symbol_table, row, "Symbols")

    def _open_symbol_row(self, table: QTableWidget, row: int, origin: str) -> None:
        item = table.item(row, 0)
        address = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        if not isinstance(address, int):
            return
        value_item = table.item(row, 2)
        string = (
            _CtfStringOrigin(
                item.data(Qt.ItemDataRole.UserRole + 2),
                value_item.text()[:512] if value_item is not None else "",
                self.reverse_search.text(),
            )
            if item.data(Qt.ItemDataRole.UserRole + 1) == "string" else None
        )
        self._open_ctf_jump(_CtfJump(address, True, origin, string))

    @Slot(int)
    def _show_symbol_copy_status(self, count: int) -> None:
        self.statusBar().showMessage(f"선택한 값 {count}개를 복사했습니다.", 2500)

    @Slot(int, int)
    def _jump_from_ctf_import(self, row: int, _column: int) -> None:
        item = self.ctf_import_table.item(row, 0)
        symbol = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        if not isinstance(symbol, str) or not symbol:
            return
        function_name = symbol.rsplit("!", 1)[-1]
        candidates: list[tuple[int, int]] = []
        for function in self._reverse_functions.values():
            for reference in function.references:
                reference_symbol = str(reference.get("symbol", "")).casefold()
                if function_name and function_name in reference_symbol:
                    candidates.append(
                        (
                            -int(function.review_score),
                            int(reference.get("source", function.address)),
                        )
                    )
        if not candidates:
            self.statusBar().showMessage(
                f"{symbol} Import를 참조하는 디코딩 명령어가 없습니다."
            )
            return
        self._open_ctf_location(
            min(candidates)[1],
            origin=f"Import {symbol}",
        )

    @Slot(int, int)
    def _select_reverse_instruction(self, row: int, _column: int) -> None:
        item = self.reverse_assembly_table.item(row, 0)
        address = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        function = self._reverse_functions.get(self._ctf_current_function_address)
        if not isinstance(address, int) or function is None:
            return
        self._ctf_jump_address = address
        self._focus_pseudocode_address(address)
        self._apply_pseudocode_markers(function)
        self._populate_data_flow_rows(function, address)
        self._populate_hex_rows(address)
        for row_index in range(self.reverse_assembly_table.rowCount()):
            row_item = self.reverse_assembly_table.item(row_index, 0)
            row_address = (
                row_item.data(Qt.ItemDataRole.UserRole)
                if row_item is not None
                else None
            )
            if isinstance(row_address, int):
                self._apply_table_row_marker(
                    self.reverse_assembly_table, row_index, row_address
                )

    @Slot()
    def _sync_pseudocode_cursor_to_assembly(self) -> None:
        if self._ctf_syncing_views or not self.reverse_pseudocode.hasFocus():
            return
        function = self._reverse_functions.get(self._ctf_current_function_address)
        if function is None:
            return
        block_number = self.reverse_pseudocode.textCursor().blockNumber()
        address = self._ctf_pseudocode_index.address_by_block.get(block_number)
        if address is None:
            return
        # Runs on every cursor move, so look the row up instead of scanning.
        row = self._reverse_assembly_rows.get(address)
        item = self.reverse_assembly_table.item(row, 0) if row is not None else None
        if item is None or item.data(Qt.ItemDataRole.UserRole) != address:
            return
        self._ctf_syncing_views = True
        try:
            self.reverse_assembly_table.setCurrentCell(row, 0)
            self.reverse_assembly_table.scrollToItem(item)
        finally:
            self._ctf_syncing_views = False
        self._ctf_jump_address = address
        self._populate_data_flow_rows(function, address)
        if self._ctf_string_jump is None:
            self._populate_hex_rows(address)
        self._apply_pseudocode_markers(function)

    def _pseudocode_cursor_at(self, address: int) -> QTextCursor | None:
        number = self._ctf_pseudocode_index.block_by_address.get(address)
        if number is None:
            return None
        block = self.reverse_pseudocode.document().findBlockByNumber(number)
        return QTextCursor(block) if block.isValid() else None

    def _focus_pseudocode_address(self, address: int) -> bool:
        cursor = self._pseudocode_cursor_at(address)
        if cursor is None:
            return False
        self._ctf_syncing_views = True
        try:
            self.reverse_pseudocode.setTextCursor(cursor)
            self.reverse_pseudocode.ensureCursorVisible()
        finally:
            self._ctf_syncing_views = False
        return True

    def _jump_from_context_table(
        self,
        table: QTableWidget,
        row: int,
        origin: str,
    ) -> None:
        item = table.item(row, 0)
        address = item.data(Qt.ItemDataRole.UserRole) if item is not None else None
        self._open_ctf_location(address, origin=origin)

    @Slot(int, int)
    def _jump_from_call_graph(self, row: int, column: int) -> None:
        item = self.ctf_call_graph_table.item(row, column)
        if item is not None:
            self._open_ctf_location(item.data(Qt.ItemDataRole.UserRole), origin="Call Graph")

    @Slot(int, int)
    def _jump_from_data_flow(self, row: int, _column: int) -> None:
        self._jump_from_context_table(self.ctf_data_flow_table, row, "Data Flow")

    @Slot(int, int)
    def _jump_from_constraint(self, row: int, _column: int) -> None:
        self._jump_from_context_table(
            self.ctf_constraint_table, row, "Branch Constraint"
        )

    @Slot(int, int)
    def _jump_from_hex_data(self, row: int, _column: int) -> None:
        self._jump_from_context_table(self.ctf_hex_table, row, "Hex / Data")

    @Slot(int, int)
    def _jump_from_runtime_overlay(self, row: int, _column: int) -> None:
        self._jump_from_context_table(
            self.ctf_runtime_table, row, "Runtime Overlay"
        )

    @Slot()
    def _go_to_hex_address(self) -> None:
        value = self.ctf_hex_address.text().strip()
        kind, separator, number = value.partition(":")
        kind = kind.strip().lower() if separator else "auto"
        try:
            if kind not in ("auto", "file", "rva", "va"):
                raise ValueError("invalid address kind")
            address = int((number if separator else value).strip(), 0)
        except ValueError:
            self.statusBar().showMessage(
                "Hex/Data 주소를 입력하세요. 예: 0x140001000, file:0x200, rva:0x1000"
            )
            return
        if address < 0:
            self.statusBar().showMessage("Hex/Data 주소는 음수일 수 없습니다.")
            return
        self._populate_hex_rows(address, address_kind=kind)

    @Slot()
    def _open_binary_diff(self) -> None:
        if self._ctf_copilot_primary is None:
            return
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "이전 TWILIGHT 분석 JSON 선택",
            "",
            "JSON (*.json);;모든 파일 (*)",
        )
        if not selected:
            return
        candidate = Path(selected).expanduser()
        try:
            if candidate.is_symlink():
                raise ValueError("symbolic link 분석 JSON은 비교하지 않습니다")
            path = candidate.resolve()
            if not path.is_file():
                raise ValueError("regular JSON file만 비교할 수 있습니다")
            if path.stat().st_size > 256 * 1024 * 1024:
                raise ValueError("분석 JSON이 256 MiB 상한을 초과합니다")
            document = json.loads(path.read_text(encoding="utf-8-sig"))
            if not isinstance(document, dict):
                raise ValueError("분석 JSON root는 object여야 합니다")
            result = compare_reverse_analyses(
                document, self._ctf_copilot_primary
            )
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
            QMessageBox.warning(self, "Binary Diff 실패", str(exc))
            return
        self.ctf_diff_summary.setText(
            f"{path.name} → 현재 분석 · Matched {result.matched_count} · "
            f"Changed {result.changed_count} · Added {result.added_count} · "
            f"Removed {result.removed_count}"
            + (" · 상한 도달" if result.truncated else "")
        )
        self.ctf_diff_summary.setToolTip("\n".join(result.limitations))
        visible_functions = result.functions[:CTF_CONTEXT_TABLE_ROW_LIMIT]
        if len(result.functions) > len(visible_functions):
            self.ctf_diff_summary.setText(
                self.ctf_diff_summary.text()
                + f" · 표시 {len(visible_functions)}/{len(result.functions)}"
            )
        self.ctf_diff_table.setRowCount(len(visible_functions))
        for row_index, row in enumerate(visible_functions):
            values = (
                row.status,
                f"0x{row.before_address:x}"
                if row.before_address is not None
                else "",
                f"0x{row.after_address:x}"
                if row.after_address is not None
                else "",
                row.before_name,
                row.after_name,
                f"{row.similarity:.1%}",
                f"{row.instruction_delta:+d}",
            )
            self._set_table_row(self.ctf_diff_table, row_index, values)
            for column in range(self.ctf_diff_table.columnCount()):
                item = self.ctf_diff_table.item(row_index, column)
                if item is not None:
                    item.setData(
                        Qt.ItemDataRole.UserRole, row.after_address
                    )
        self.ctf_diff_table.resizeColumnsToContents()

    @Slot(int, int)
    def _jump_from_binary_diff(self, row: int, _column: int) -> None:
        self._jump_from_context_table(self.ctf_diff_table, row, "Binary Diff")

    @Slot(int, int)
    def _jump_from_reverse_assembly(self, row: int, _column: int) -> None:
        item = self.reverse_assembly_table.item(row, 0)
        if item is None:
            return
        source = item.data(Qt.ItemDataRole.UserRole)
        target = item.data(Qt.ItemDataRole.UserRole + 1)
        if isinstance(target, int) and self._ctf_navigation is not None:
            target_location = self._ctf_navigation.resolve(target)
            if target_location.function_address is not None:
                self._open_ctf_location(target, origin=f"Assembly 0x{int(source):x}")
                return
        self._open_ctf_location(source, origin="Assembly")

    @Slot(int, int)
    def _jump_from_ctf_linear_assembly(self, row: int, _column: int) -> None:
        item = self.ctf_linear_disassembly_table.item(row, 0)
        if item is None:
            return
        source = item.data(Qt.ItemDataRole.UserRole)
        target = item.data(Qt.ItemDataRole.UserRole + 1)
        if isinstance(target, int) and self._ctf_navigation is not None:
            target_location = self._ctf_navigation.resolve(target)
            if target_location.function_address is not None:
                self._open_ctf_location(
                    target, origin=f"전체 코드 0x{int(source):x}"
                )
                return
        self._open_ctf_location(source, origin="전체 코드 / Bytes")

    @Slot(int, int)
    def _jump_from_reverse_reference(self, row: int, _column: int) -> None:
        item = self.reverse_reference_table.item(row, 0)
        if item is None:
            return
        source = item.data(Qt.ItemDataRole.UserRole)
        jump = self._ctf_string_jump
        if jump is not None and jump.string is not None and type(source) is int:
            self._open_ctf_jump(replace(
                jump, focus_address=None,
                string=replace(jump.string, reference_source=source, query=self.reverse_search.text()),
            ))
            return
        target = item.data(Qt.ItemDataRole.UserRole + 1)
        kind = item.data(Qt.ItemDataRole.UserRole + 2)
        address = target if kind == "function" and isinstance(target, int) else source
        self._open_ctf_location(address, origin=f"XREF {kind or '-'}")

    @Slot(int, int)
    def _jump_from_flat_disassembly(self, row: int, _column: int) -> None:
        item = self.disassembly_table.item(row, 0)
        address = None
        if item is not None:
            try:
                address = int(item.text(), 16)
            except ValueError:
                address = None
        self._open_ctf_location(address, origin="Disassembly")

    def _open_ctf_location(
        self,
        address,
        *,
        prefer_incoming: bool = False,
        origin: str = "",
    ) -> None:
        if isinstance(address, int):
            self._open_ctf_jump(_CtfJump(address, prefer_incoming, origin))

    def _open_ctf_jump(self, jump: _CtfJump, *, record_history: bool = True) -> None:
        if self._ctf_navigation is None:
            return
        address, origin, string = jump.address, jump.origin, jump.string
        location = (
            self._ctf_navigation.resolve_string(address, reference_source=string.reference_source)
            if string is not None
            else self._ctf_navigation.resolve(address, prefer_incoming=jump.prefer_incoming)
        )
        if location.function_address is None:
            if string is not None:
                if string.reference_source is not None:
                    self.statusBar().showMessage(
                        f"0x{string.reference_source:x}에 이 문자열을 참조하는 함수가 없습니다."
                    )
                    return
                self._ctf_string_jump = None
                self.ctf_string_context.hide()
                self._select_result_page(self.reverse_panel)
                self._restore_ctf_string_selection(jump.address, string)
                if self._ctf_view_before_string_data is None:
                    self._ctf_view_before_string_data = (
                        self.ctf_code_view.currentData(), self.ctf_context_tabs.currentIndex()
                    )
                self._set_ctf_code_view("tools")
                self.ctf_code_view.setEnabled(False)
                self.ctf_context_tabs.setCurrentIndex(self.ctf_hex_tab_index)
                found = self._show_string_file_bytes(jump)
                message = (
                    f"{origin} → 문자열 0x{address:x} · 연결할 함수 XREF 없음"
                    + (" · Hex / Data" if found else " · 파일 위치를 열 수 없음")
                )
                self.ctf_location_label.setText(message)
                self.statusBar().showMessage(message)
                if found:
                    self.ctf_hex_table.setFocus()
                if record_history:
                    self._push_ctf_history(jump)
                return
            self.statusBar().showMessage(
                f"0x{address:x}의 XREF 또는 디코딩된 함수 범위를 찾지 못했습니다."
            )
            return

        self._restore_ctf_view_after_string_data()
        selected_address = location.instruction_address
        if jump.focus_address is not None:
            function = self._reverse_functions[location.function_address]
            if function.address <= jump.focus_address < function.end:
                selected_address = jump.focus_address
        self._ctf_string_jump = None
        self.ctf_string_context.hide()
        previous_jump = self._ctf_jump_address
        self._ctf_jump_address = (
            selected_address if selected_address is not None else location.function_address
        )
        if isinstance(previous_jump, int) and previous_jump != self._ctf_jump_address:
            previous_row = self._ctf_linear_rows.get(previous_jump)
            if previous_row is not None:
                self._apply_table_row_marker(
                    self.ctf_linear_disassembly_table,
                    previous_row,
                    previous_jump,
                )

        flow_index = self.flow_function_selector.findData(
            location.function_address
        )
        if flow_index >= 0:
            self.flow_function_selector.blockSignals(True)
            self.flow_function_selector.setCurrentIndex(flow_index)
            self.flow_function_selector.blockSignals(False)
            self._render_control_flow_scope(
                location.function_address,
                selected_address=selected_address,
            )

        show_functions = (
            origin in ("Strings / Exports", "Symbols")
            or origin.startswith(("Import ", "XREF "))
        )
        if string is None and (
            show_functions or self.ctf_explorer_tabs.currentWidget() is not self.ctf_symbol_table
        ):
            self.reverse_search.blockSignals(True)
            self.reverse_search.clear()
            self.reverse_search.blockSignals(False)
            self._filter_ctf_explorer()
        self._select_result_page(self.reverse_panel)
        if string is not None:
            self._restore_ctf_string_selection(address, string)
            if self.ctf_code_view.currentData() != "split":
                self._set_ctf_code_view("pseudocode")
        elif show_functions:
            self.ctf_explorer_tabs.setCurrentWidget(self.reverse_function_tree)
        elif origin.startswith("전체 코드"):
            self._open_ctf_tool_tab(self.ctf_linear_tab_index)
        matches = self.reverse_function_tree.findItems(
            f"0x{location.function_address:x}",
            Qt.MatchFlag.MatchExactly | Qt.MatchFlag.MatchRecursive,
            1,
        )
        if matches:
            signals_blocked = self.reverse_function_tree.blockSignals(True)
            try:
                item = matches[0]
                item.setHidden(False)
                if item.parent() is not None:
                    item.parent().setHidden(False)
                    self.reverse_function_tree.expandItem(item.parent())
                self.reverse_function_tree.setCurrentItem(item)
                self.reverse_function_tree.scrollToItem(item)
            finally:
                self.reverse_function_tree.blockSignals(signals_blocked)
        self._show_reverse_function()

        if string is not None:
            string = replace(string, reference_source=location.instruction_address)
            jump = replace(jump, string=string)
            self._populate_string_reference_rows(location)
        elif location.reference_target is not None:
            self.reverse_reference_label.setText(
                f"0x{location.reference_target:x}를 참조하는 XREF "
                f"{len(location.incoming_references)}개 · 우선순위가 가장 높은 참조로 이동"
            )
            self._populate_reverse_reference_rows(location.incoming_references)

        mapped_line = False
        if selected_address is not None:
            mapped_line = self._highlight_reverse_instruction(selected_address)
        if string is not None:
            self._ctf_string_jump = jump
            value = " ".join(string.value.split())
            preview = f"“{value[:90]}{'…' if len(value) > 90 else ''}”" if value else f"0x{address:x}"
            if not mapped_line:
                state = "주소에 대응하는 의사코드 줄 없음"
            elif selected_address == string.reference_source:
                state = "참조 줄 강조"
            else:
                state = "돌아온 호출 줄 강조"
            self.ctf_string_context_label.setText(f"선택 문자열 {preview} · {state}")
            self.ctf_string_context_label.setToolTip(f"{value or preview}\n문자열 주소 0x{address:x} · {state}")
            self.ctf_string_context.show()
            self._show_string_file_bytes(jump)
            self.reverse_pseudocode.setFocus(Qt.FocusReason.OtherFocusReason)
            self.reverse_pseudocode.ensureCursorVisible()

        location_function = self._reverse_functions.get(location.function_address)
        location_name = (
            self._ctf_function_name(location_function)
            if location_function is not None
            else location.function_name
        )
        location_text = (
            f"{origin or 'Code'} → {location_name} 0x{location.function_address:x}"
        )
        if selected_address is not None:
            location_text += f" · Instruction 0x{selected_address:x}"
        if location.reference_target is not None:
            location_text += f" · Target 0x{location.reference_target:x}"
        self.ctf_location_label.setText(location_text)
        self.statusBar().showMessage(location_text)
        if record_history:
            self._push_ctf_history(jump)

    def _restore_ctf_string_selection(self, address: int, string: _CtfStringOrigin) -> None:
        table = self.ctf_symbol_table
        self.ctf_explorer_tabs.setCurrentWidget(table)
        if self.reverse_search.text() != string.query:
            self.reverse_search.setText(string.query)
        for row in range(table.rowCount()):
            item = table.item(row, 0)
            if (item is not None and not table.isRowHidden(row)
                    and item.data(Qt.ItemDataRole.UserRole) == address
                    and item.data(Qt.ItemDataRole.UserRole + 1) == "string"
                    and item.data(Qt.ItemDataRole.UserRole + 2) == string.file_offset):
                if table.currentRow() != row:
                    table.selectRow(row)
                table.scrollToItem(item)
                break

    def _populate_string_reference_rows(self, location: CtfCodeLocation) -> None:
        rows = location.incoming_references
        count = len(rows)
        self.ctf_string_xref_button.setText(f"XREF {count}")
        self.reverse_reference_label.setText(
            f"문자열 0x{location.requested_address:x}의 XREF {count}개 · 행을 더블클릭해 참조 줄 열기"
        )
        self._populate_reverse_reference_rows(rows)
        for index, row in enumerate(rows):
            if row.get("source") == location.instruction_address:
                self.reverse_reference_table.selectRow(index)
                self.reverse_reference_table.scrollToItem(self.reverse_reference_table.item(index, 0))
                break

    @Slot()
    def _show_string_xrefs(self) -> None:
        jump = self._ctf_string_jump
        if jump is None or jump.string is None or self._ctf_navigation is None:
            return
        self._open_ctf_tool_tab(self.ctf_xref_tab_index)
        location = self._ctf_navigation.resolve_string(
            jump.address, reference_source=jump.string.reference_source,
        )
        self._populate_string_reference_rows(location)
        self.reverse_reference_table.setFocus(Qt.FocusReason.OtherFocusReason)

    @Slot()
    def _show_active_string_bytes(self) -> None:
        jump = self._ctf_string_jump
        if jump is not None:
            self._open_ctf_tool_tab(self.ctf_hex_tab_index)
            self._show_string_file_bytes(jump)

    def _show_string_file_bytes(self, jump: _CtfJump) -> bool:
        offset = jump.string.file_offset if jump.string is not None else None
        if type(offset) is int and offset >= 0:
            return self._populate_hex_rows(offset, address_kind="file")
        return self._populate_hex_rows(jump.address, address_kind="va")

    def _highlight_reverse_instruction(self, address: int) -> bool:
        self._ctf_jump_address = address
        row = self._reverse_assembly_rows.get(address)
        item = self.reverse_assembly_table.item(row, 0) if row is not None else None
        if item is not None and item.data(Qt.ItemDataRole.UserRole) == address:
            self._apply_table_row_marker(self.reverse_assembly_table, row, address)
            self.reverse_assembly_table.clearSelection()
            self.reverse_assembly_table.setCurrentCell(
                row,
                0,
                QItemSelectionModel.SelectionFlag.NoUpdate,
            )
            self.reverse_assembly_table.scrollToItem(item)
        linear_row = self._ctf_linear_rows.get(address)
        if linear_row is not None:
            linear_item = self.ctf_linear_disassembly_table.item(linear_row, 0)
            self._apply_table_row_marker(
                self.ctf_linear_disassembly_table, linear_row, address
            )
            self.ctf_linear_disassembly_table.clearSelection()
            self.ctf_linear_disassembly_table.setCurrentCell(
                linear_row,
                0,
                QItemSelectionModel.SelectionFlag.NoUpdate,
            )
            if linear_item is not None:
                self.ctf_linear_disassembly_table.scrollToItem(linear_item)
        function = self._reverse_functions.get(self._ctf_current_function_address)
        if function is not None:
            mapped_line = self._focus_pseudocode_address(address)
            self._populate_data_flow_rows(function, address)
            self._populate_hex_rows(address)
            self._apply_pseudocode_markers(function)
            return mapped_line
        return False

    def _push_ctf_history(self, entry: _CtfJump) -> None:
        if (
            self._ctf_history_index >= 0
            and self._ctf_history[self._ctf_history_index] == entry
        ):
            return
        del self._ctf_history[self._ctf_history_index + 1 :]
        self._ctf_history.append(entry)
        if len(self._ctf_history) > 100:
            self._ctf_history.pop(0)
        self._ctf_history_index = len(self._ctf_history) - 1
        self._update_ctf_history_buttons()

    def _update_ctf_history_buttons(self) -> None:
        if not hasattr(self, "ctf_back_button"):
            return
        self.ctf_back_button.setEnabled(self._ctf_history_index > 0)
        self.ctf_forward_button.setEnabled(
            0 <= self._ctf_history_index < len(self._ctf_history) - 1
        )

    @Slot()
    def _ctf_go_back(self) -> None:
        if self._ctf_history_index <= 0:
            return
        self._ctf_history_index -= 1
        self._replay_ctf_jump()

    def _replay_ctf_jump(self) -> None:
        jump = self._ctf_history[self._ctf_history_index]
        self._open_ctf_jump(jump, record_history=False)
        if self.reverse_pseudocode.isVisible():
            self.reverse_pseudocode.setFocus(Qt.FocusReason.OtherFocusReason)
        self._update_ctf_history_buttons()

    @Slot()
    def _ctf_go_forward(self) -> None:
        if self._ctf_history_index >= len(self._ctf_history) - 1:
            return
        self._ctf_history_index += 1
        self._replay_ctf_jump()

    def _populate_activity(self, result) -> None:
        primary = getattr(result, "primary", result)
        dynamic = getattr(primary, "dynamic_analysis", None)
        if not isinstance(result, IntegratedAnalysisResult):
            if dynamic is not None:
                backend = str(dynamic.get("backend", "windows-sandbox"))
                summary = (
                    f"플러그인 Pipeline은 실행하지 않았습니다. {backend} 동적 세션 상태: "
                    f"{dynamic.get('status', 'unknown')} · {dynamic.get('message', '')}"
                )
            else:
                summary = "플러그인 Pipeline을 실행하지 않은 1차 읽기 전용 분석입니다. 능동 검사 실행 없음."
            self.activity_summary.setText(summary)
            self.active_status_label.setText(summary)
            self.activity_table.setRowCount(0)
            return
        activity = result.execution_activity
        summary = (
            f"{activity.summary} {activity.isolated_summary}".strip()
            if activity is not None
            else "이전 결과에는 실행 상태 요약이 없습니다."
        )
        if dynamic is not None:
            backend = str(dynamic.get("backend", "windows-sandbox"))
            summary += (
                f" {backend} 동적 세션: {dynamic.get('status', 'unknown')} · "
                f"{dynamic.get('message', '')}"
            )
        self.activity_summary.setText(summary)
        self.active_status_label.setText(summary)
        self.activity_table.setRowCount(len(result.plugin_results))
        for row_index, plugin in enumerate(result.plugin_results):
            isolated_runtime = plugin.runtime in {"wsl", "docker", "vm"}
            executor = plugin.executor if isinstance(plugin.executor, dict) else {}
            values = (
                plugin.plugin_id,
                plugin.runtime,
                plugin.risk,
                plugin.approval_state,
                (
                    "approved"
                    if plugin.isolated_execution_approved
                    else "blocked"
                    if isolated_runtime
                    else "not_required"
                ),
                "yes" if plugin.executed else "no",
                plugin.status,
                plugin.message,
                " ".join(plugin.command),
                str(executor.get("isolation_boundary") or ""),
                plugin.run_directory or "",
            )
            self._set_table_row(self.activity_table, row_index, values)
        self.activity_table.resizeColumnsToContents()

    def _populate_dynamic_analysis(self, result) -> None:
        primary = getattr(result, "primary", result)
        document = getattr(primary, "dynamic_analysis", None)
        if not isinstance(document, dict):
            self.dynamic_summary.setText(
                "이 분석에서는 Windows Sandbox 또는 VM Agent 동적 실행을 요청하지 않았습니다."
            )
            self.dynamic_run_button.setEnabled(False)
            self.dynamic_facts_table.setRowCount(0)
            self.dynamic_behavior_summary.setText(
                "동적 관찰 결과가 없어 행위 분석을 만들지 않았습니다."
            )
            self.dynamic_chain_table.setRowCount(0)
            self.dynamic_process_tree.clear()
            self.dynamic_finding_table.setRowCount(0)
            self.dynamic_event_filter_label.setText("전체 프로세스 이벤트")
            self.dynamic_event_table.setRowCount(0)
            self._dynamic_document = {}
            return
        self._dynamic_document = document
        events = document.get("events", []) if isinstance(document.get("events"), list) else []
        sysmon = document.get("sysmon", {})
        if not isinstance(sysmon, dict):
            sysmon = {}
        etw = document.get("etw", {})
        if not isinstance(etw, dict):
            etw = {}
        anti_debug = document.get("dynamic_anti_debugging", {})
        if not isinstance(anti_debug, dict):
            anti_debug = {}
        etw_summary = ""
        if etw.get("requested"):
            etw_summary = (
                f"\nVM Agent ETW {etw.get('status', 'unknown')} · "
                f"원시 {etw.get('raw_event_count', 0)}개 · "
                f"정규화 {etw.get('normalized_event_count', 0)}개 · "
                f"제외 {etw.get('rejected_event_count', 0)}개 · "
                f"File I/O {len(document.get('file_io', []))}개 · "
                f"Thread {len(document.get('thread_events', []))}개 · "
                f"Handle {len(document.get('handle_events', []))}개"
            )
        anti_debug_summary = ""
        if anti_debug.get("status") != "not_requested":
            correlation = anti_debug.get("correlation", {})
            correlation = (
                correlation if isinstance(correlation, dict) else {}
            )
            anti_debug_summary = (
                f"\n동적 Anti-Debug {anti_debug.get('status', 'unknown')} · "
                f"평가 {anti_debug.get('assessment', 'unknown')} · "
                f"관찰 {anti_debug.get('observation_count', 0)}개 · "
                f"제외 {anti_debug.get('rejected_observation_count', 0)}개 · "
                f"같은 정적·동적 기법군 "
                f"{correlation.get('matched_family_count', 0)}개"
            )
        self.dynamic_summary.setText(
            f"상태: {document.get('status', 'unknown')} · {document.get('message', '')}\n"
            f"관찰 이벤트 {len(events)}개 · 프로세스 {len(document.get('processes', []))}개 · "
            f"연결 {len(document.get('connections', []))}개 · "
            f"파일 변화 {len(document.get('file_changes', []))}개 · "
            f"레지스트리 변화 {len(document.get('registry_changes', []))}개\n"
            f"Sysmon {sysmon.get('status', 'not_requested')} · "
            f"DLL/Image {len(document.get('image_loads', []))}개 · "
            f"DNS {len(document.get('dns_queries', []))}개 · "
            f"Named Pipe {len(document.get('named_pipes', []))}개 · "
            f"Process Access {len(document.get('process_accesses', []))}개"
            f"{etw_summary}"
            f"{anti_debug_summary}"
        )
        run_directory = document.get("run_directory")
        self.dynamic_run_button.setEnabled(
            isinstance(run_directory, str) and Path(run_directory).is_dir()
        )
        facts = (
            ("Backend", document.get("backend", "")),
            ("Session ID", document.get("session_id", "")),
            ("Execution mode", document.get("execution_mode", "")),
            ("Network", "enabled" if document.get("network_enabled") else "disabled"),
            ("Sysmon", sysmon.get("status", "not_requested")),
            ("Sysmon events", sysmon.get("normalized_event_count", 0)),
            ("VM Agent ETW", etw.get("status", "not_requested")),
            ("ETW raw events", etw.get("raw_event_count", 0)),
            ("ETW normalized", etw.get("normalized_event_count", 0)),
            ("ETW raw SHA-256", etw.get("raw_sha256", "")),
            (
                "Dynamic Anti-Debug",
                anti_debug.get("status", "not_requested"),
            ),
            (
                "Anti-Debug assessment",
                anti_debug.get("assessment", "not_observed"),
            ),
            (
                "Anti-Debug observations",
                anti_debug.get("observation_count", 0),
            ),
            (
                "Anti-Debug raw SHA-256",
                anti_debug.get("raw_sha256", ""),
            ),
            ("Started", document.get("started_at", "")),
            ("Finished", document.get("finished_at", "")),
            ("Telemetry trust", "untrusted observation" if not document.get("trusted") else "trusted"),
        )
        self.dynamic_facts_table.setRowCount(len(facts))
        for row, values in enumerate(facts):
            self._set_table_row(self.dynamic_facts_table, row, values)
        self.dynamic_facts_table.resizeColumnsToContents()
        self._populate_dynamic_behavior(document)
        self._show_dynamic_rows(events, self._dynamic_findings(document))

    def _populate_dynamic_behavior(self, document: dict) -> None:
        behavior = document.get("behavior_analysis")
        if not isinstance(behavior, dict):
            self.dynamic_behavior_summary.setText(
                "저장된 이전 결과에는 프로세스 계보·행위 규칙 분석이 없습니다."
            )
            self.dynamic_process_tree.clear()
            self.dynamic_finding_table.setRowCount(0)
            self.dynamic_chain_table.setRowCount(0)
            return
        findings = self._dynamic_findings(document)
        self.dynamic_behavior_summary.setText(
            f"행위 위험도 {behavior.get('risk_level', 'unknown')} "
            f"{behavior.get('risk_score', 0)}/100 · "
            f"신뢰도 {behavior.get('confidence', 'unknown')} · "
            f"프로세스 {behavior.get('process_count', 0)}개 · "
            f"우선 조사 근거 {len(findings)}개\n"
            f"{behavior.get('summary', '')}\n"
            f"{self._dynamic_chain_summary(behavior)}\n"
            "ATT&CK와 시간순 연결은 관찰 후보이며 악성·인과관계 판정이 아닙니다."
        )
        self._show_dynamic_chain(behavior)
        self.dynamic_process_tree.clear()
        all_item = QTreeWidgetItem(
            ["모든 프로세스", "", behavior.get("risk_level", "info"),
             str(behavior.get("risk_score", 0)), str(len(document.get("events", []))), "all", ""]
        )
        all_item.setData(0, Qt.ItemDataRole.UserRole, "")
        self.dynamic_process_tree.addTopLevelItem(all_item)
        rows = behavior.get("process_tree", [])
        rows = rows if isinstance(rows, list) else []
        items: dict[str, QTreeWidgetItem] = {}
        parent_keys: dict[str, str] = {}
        for process in rows:
            if not isinstance(process, dict):
                continue
            key = str(process.get("key", ""))
            if not key:
                continue
            item = QTreeWidgetItem(
                [
                    str(process.get("name") or process.get("image") or key),
                    str(process.get("pid", "")),
                    str(process.get("risk_level", "info")),
                    str(process.get("risk_score", 0)),
                    str(process.get("event_count", 0)),
                    str(process.get("source", "")),
                    str(process.get("command_line", "")),
                ]
            )
            item.setData(0, Qt.ItemDataRole.UserRole, key)
            item.setToolTip(0, str(process.get("image", "")))
            item.setToolTip(6, str(process.get("command_line", "")))
            if process.get("risk_level") in {"high", "critical"}:
                item.setForeground(2, QColor("#d64545"))
            items[key] = item
            parent_keys[key] = str(process.get("parent_key", ""))
        for key, item in items.items():
            parent = items.get(parent_keys.get(key, ""))
            if parent is None or parent is item:
                all_item.addChild(item)
            else:
                parent.addChild(item)
        all_item.setExpanded(True)
        self.dynamic_process_tree.resizeColumnToContents(0)
        self.dynamic_process_tree.resizeColumnToContents(1)
        self.dynamic_process_tree.resizeColumnToContents(2)
        self.dynamic_process_tree.setCurrentItem(all_item)

    @Slot(object, object)
    def _filter_dynamic_process(self, current, _previous) -> None:
        if current is None or not self._dynamic_document:
            return
        process_key = current.data(0, Qt.ItemDataRole.UserRole)
        process_key = str(process_key) if process_key else None
        events = filter_events_for_process(self._dynamic_document, process_key)
        findings = self._dynamic_findings(self._dynamic_document, process_key)
        behavior = self._dynamic_document.get("behavior_analysis", {})
        if isinstance(behavior, dict):
            self._show_dynamic_chain(behavior, process_key)
        label = current.text(0) if process_key else "모든 프로세스"
        self.dynamic_event_filter_label.setText(
            f"{label} · 관련 이벤트 {len(events)}개 · 우선 조사 근거 {len(findings)}개"
        )
        self._show_dynamic_rows(events, findings)

    @staticmethod
    def _dynamic_chain_summary(behavior: dict) -> str:
        chain = behavior.get("attack_chain")
        if not isinstance(chain, dict):
            return "저장된 이전 결과에는 관찰 근거 흐름이 없습니다."
        return str(chain.get("summary", "관찰 근거 흐름이 비어 있습니다."))

    def _show_dynamic_chain(
        self, behavior: dict, process_key: str | None = None
    ) -> None:
        chain = behavior.get("attack_chain")
        rows = chain.get("steps", []) if isinstance(chain, dict) else []
        rows = [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []
        if process_key:
            rows = [row for row in rows if row.get("process_key") == process_key]
        self.dynamic_chain_table.setRowCount(len(rows))
        for row_index, step in enumerate(rows):
            technique = ""
            if step.get("technique_id"):
                technique = f"{step.get('technique_id')} {step.get('technique_name', '')}".strip()
            phases = step.get("phase_labels", [])
            phase_text = " / ".join(str(value) for value in phases) if isinstance(phases, list) else ""
            values = (
                step.get("sequence", ""), step.get("timestamp", ""), phase_text,
                step.get("severity", ""), step.get("process", ""),
                step.get("pid", ""), technique, step.get("title", ""),
                step.get("target", ""), step.get("reason", ""),
            )
            self._set_table_row(self.dynamic_chain_table, row_index, values)
        self.dynamic_chain_table.resizeColumnsToContents()

    @staticmethod
    def _dynamic_findings(document: dict, process_key: str | None = None) -> list[dict]:
        behavior = document.get("behavior_analysis")
        if not isinstance(behavior, dict) or not isinstance(behavior.get("findings"), list):
            return []
        rows = [row for row in behavior["findings"] if isinstance(row, dict)]
        if process_key:
            rows = [row for row in rows if row.get("process_key") == process_key]
        return rows

    def _show_dynamic_rows(self, events: list[dict], findings: list[dict]) -> None:
        self.dynamic_finding_table.setRowCount(len(findings))
        for row, finding in enumerate(findings):
            technique = ""
            if finding.get("technique_id"):
                technique = f"{finding.get('technique_id')} {finding.get('technique_name', '')}".strip()
            values = (
                finding.get("severity", ""), finding.get("confidence", ""), technique,
                finding.get("process", ""), finding.get("pid", ""),
                finding.get("title", ""), finding.get("target", ""),
                finding.get("reason", ""),
            )
            self._set_table_row(self.dynamic_finding_table, row, values)
        self.dynamic_finding_table.resizeColumnsToContents()
        self.dynamic_event_table.setRowCount(len(events))
        for row, event in enumerate(events):
            values = (
                event.get("timestamp", ""), event.get("source", "snapshot"),
                event.get("category", ""),
                event.get("action", ""), event.get("process", ""),
                event.get("pid", ""), event.get("target", ""),
                event.get("detail", ""),
            )
            self._set_table_row(self.dynamic_event_table, row, values)
        self.dynamic_event_table.resizeColumnsToContents()

    @Slot()
    def _open_dynamic_run(self) -> None:
        primary = getattr(self._current_result, "primary", self._current_result)
        document = getattr(primary, "dynamic_analysis", None) or {}
        run_directory = document.get("run_directory")
        if not isinstance(run_directory, str) or not Path(run_directory).is_dir():
            QMessageBox.information(
                self, "동적 세션", "현재 결과에는 열 수 있는 동적 세션 폴더가 없습니다."
            )
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(run_directory))

    @Slot(int, int)
    def _jump_from_xref(self, row: int, column: int) -> None:
        item = self.xref_table.item(row, 0)
        if item is None:
            return
        source = item.data(Qt.ItemDataRole.UserRole)
        target = item.data(Qt.ItemDataRole.UserRole + 1)
        kind = item.data(Qt.ItemDataRole.UserRole + 2)
        target_selected = column == 1 and isinstance(target, int)
        address = target if target_selected else source
        self._open_ctf_location(
            address,
            prefer_incoming=target_selected and kind != "function",
            origin="XREF Index",
        )

    def _populate_pe_metadata_analysis(self, result) -> None:
        primary = getattr(result, "primary", result)
        document = getattr(primary, "pe_metadata", None)
        document = document if isinstance(document, dict) else {}

        def rows(name: str, limit: int) -> list[dict]:
            value = document.get(name, [])
            if not isinstance(value, (list, tuple)):
                return []
            return [
                row for row in value if isinstance(row, dict)
            ][:limit]

        def integer(value) -> int:
            try:
                return int(value)
            except (TypeError, ValueError):
                return 0

        def joined(value) -> str:
            return (
                ", ".join(str(item) for item in value)
                if isinstance(value, (list, tuple))
                else ""
            )

        resources = rows("resources", 5_000)
        debug_entries = rows("debug_entries", 500)
        certificates = rows("certificates", 500)
        candidates = rows("review_candidates", 500)
        rich_header = document.get("rich_header")
        rich_header = rich_header if isinstance(rich_header, dict) else {}
        rich_entries = rich_header.get("entries", [])
        rich_entries = (
            [row for row in rich_entries if isinstance(row, dict)][:1_000]
            if isinstance(rich_entries, (list, tuple))
            else []
        )
        counts = document.get("counts")
        counts = counts if isinstance(counts, dict) else {}
        authenticode = document.get("authenticode")
        authenticode = authenticode if isinstance(authenticode, dict) else {}
        verification = getattr(
            primary,
            "authenticode_verification",
            None,
        )
        verification = verification if isinstance(verification, dict) else {}
        trust_verdict = verification.get("verdict")
        trust_verdict = (
            trust_verdict if isinstance(trust_verdict, dict) else {}
        )
        trust_status = (
            str(trust_verdict.get("status", "not-requested"))
            if verification
            else "not-requested"
        )
        if document:
            self.pe_metadata_summary.setText(
                f"{document.get('pe_kind', 'PE')} · "
                f"Machine {document.get('machine', '-')} · "
                f"COFF {document.get('coff_timestamp_utc', '-')} · "
                f"Resource {counts.get('resources', len(resources))}개 · "
                f"Debug {counts.get('debug_entries', len(debug_entries))}개 · "
                f"Rich {counts.get('rich_entries', len(rich_entries))}개 · "
                f"Certificate {counts.get('certificates', len(certificates))}개 · "
                f"Authenticode 구조 {authenticode.get('status', 'unknown')} · "
                f"Authenticode Trust {trust_status} · "
                f"검토 후보 {counts.get('review_candidates', len(candidates))}개 · "
                "Payload 원문·PDB Directory 미보존 · Revocation 미확인"
            )
        else:
            self.pe_metadata_summary.setText(
                "현재 결과에는 PE 출처 메타데이터가 없습니다. PE 파일을 선택하면 "
                "Resource·Rich·Debug·Certificate 구조를 실행 없이 분석합니다."
            )

        self.pe_resource_table.setRowCount(len(resources))
        for row_index, row in enumerate(resources):
            values = (
                row.get("index", ""),
                row.get("path", ""),
                row.get("type_name", ""),
                row.get("name", ""),
                row.get("language_id", ""),
                f"0x{integer(row.get('data_rva', 0)):x}",
                row.get("size", 0),
                row.get("code_page", 0),
                row.get("content_kind", ""),
                row.get("sha256", ""),
            )
            self._set_table_row(self.pe_resource_table, row_index, values)
        self.pe_resource_table.resizeColumnsToContents()

        self.pe_debug_table.setRowCount(len(debug_entries))
        for row_index, row in enumerate(debug_entries):
            version = (
                f"{row.get('major_version', 0)}."
                f"{row.get('minor_version', 0)}"
            )
            values = (
                row.get("index", ""),
                row.get("type_name", ""),
                row.get("timestamp_utc", ""),
                version,
                row.get("data_size", 0),
                row.get("codeview_signature", ""),
                row.get("pdb_file_name", ""),
                "yes" if row.get("pdb_path_redacted") else "no",
                row.get("pdb_guid", ""),
                row.get("pdb_age", ""),
                row.get("data_sha256", ""),
            )
            self._set_table_row(self.pe_debug_table, row_index, values)
        self.pe_debug_table.resizeColumnsToContents()

        self.pe_rich_table.setRowCount(len(rich_entries))
        for row_index, row in enumerate(rich_entries):
            values = (
                row.get("index", ""),
                row.get("product_id", ""),
                row.get("build_number", ""),
                row.get("use_count", ""),
            )
            self._set_table_row(self.pe_rich_table, row_index, values)
        self.pe_rich_table.resizeColumnsToContents()

        self.pe_certificate_table.setRowCount(len(certificates))
        for row_index, row in enumerate(certificates):
            values = (
                row.get("index", ""),
                f"0x{integer(row.get('file_offset', 0)):x}",
                row.get("length", 0),
                row.get("revision", ""),
                row.get("certificate_type", ""),
                row.get("payload_size", 0),
                row.get("payload_sha256", ""),
            )
            self._set_table_row(self.pe_certificate_table, row_index, values)
        self.pe_certificate_table.resizeColumnsToContents()

        def tri_state(value) -> str:
            if value is True:
                return "yes"
            if value is False:
                return "no"
            return "unknown"

        self.pe_authenticode_table.setRowCount(1 if verification else 0)
        if verification:
            adapter = verification.get("adapter")
            adapter = adapter if isinstance(adapter, dict) else {}
            policy = verification.get("policy")
            policy = policy if isinstance(policy, dict) else {}
            signature = verification.get("signature")
            signature = signature if isinstance(signature, dict) else {}
            catalog_inventory = verification.get("catalog_inventory")
            catalog_inventory = (
                catalog_inventory
                if isinstance(catalog_inventory, dict)
                else {}
            )
            signer = verification.get("signer")
            signer = signer if isinstance(signer, dict) else {}
            inventory = verification.get("signature_inventory")
            inventory = inventory if isinstance(inventory, dict) else {}
            values = (
                trust_verdict.get("status", ""),
                tri_state(trust_verdict.get("trusted")),
                tri_state(trust_verdict.get("signature_valid")),
                tri_state(trust_verdict.get("chain_trusted")),
                (
                    "checked"
                    if trust_verdict.get("revocation_checked") is True
                    else "not checked"
                ),
                signature.get("source", ""),
                tri_state(signature.get("catalog_lookup_performed")),
                signature.get("catalog_hash_algorithm") or "",
                signature.get("catalog_member_tag") or "",
                (
                    ""
                    if catalog_inventory.get("candidate_count") is None
                    else str(catalog_inventory.get("candidate_count"))
                ),
                (
                    ""
                    if catalog_inventory.get("selected_index") is None
                    else str(catalog_inventory.get("selected_index"))
                ),
                tri_state(catalog_inventory.get("all_candidates_verified")),
                adapter.get("name", ""),
                adapter.get("status_code", ""),
                policy.get("policy_digest", ""),
                signer.get("leaf_certificate_sha256") or "",
                (
                    ""
                    if signer.get("leaf_certificate_bytes") is None
                    else str(signer.get("leaf_certificate_bytes"))
                ),
                signer.get("subject") or "",
                tri_state(signer.get("timestamp_present")),
                (
                    ""
                    if signer.get("timestamp_signer_count") is None
                    else str(signer.get("timestamp_signer_count"))
                ),
                signer.get("timestamp_leaf_certificate_sha256") or "",
                signer.get("timestamp_subject") or "",
                (
                    ""
                    if inventory.get("total_count") is None
                    else str(inventory.get("total_count"))
                ),
                (
                    ""
                    if inventory.get("secondary_count") is None
                    else str(inventory.get("secondary_count"))
                ),
                tri_state(inventory.get("all_indices_verified")),
            )
            self._set_table_row(
                self.pe_authenticode_table,
                0,
                values,
            )
        self.pe_authenticode_table.resizeColumnsToContents()

        self.pe_metadata_review_table.setRowCount(len(candidates))
        for row_index, row in enumerate(candidates):
            values = (
                row.get("severity", ""),
                row.get("confidence", ""),
                row.get("title", ""),
                joined(row.get("resource_indexes")),
                joined(row.get("debug_indexes")),
                joined(row.get("certificate_indexes")),
                row.get("fact", ""),
                row.get("interpretation", ""),
                row.get("uncertainty", ""),
                row.get("id", ""),
            )
            self._set_table_row(
                self.pe_metadata_review_table,
                row_index,
                values,
            )
        self.pe_metadata_review_table.resizeColumnsToContents()

    def _populate_packet_analysis(self, result) -> None:
        primary = getattr(result, "primary", result)
        document = getattr(primary, "packet_analysis", None) or {}
        definitions = (
            (
                self.packet_flow_table,
                document.get("flows", []),
                lambda row: (
                    row.get("protocol", ""), row.get("source", ""),
                    row.get("source_port") if row.get("source_port") is not None else "",
                    row.get("destination", ""),
                    row.get("destination_port") if row.get("destination_port") is not None else "",
                    row.get("packets", 0), row.get("bytes", 0),
                ),
            ),
            (
                self.packet_dns_table,
                document.get("dns_queries", []),
                lambda row: (row.get("source", ""), row.get("destination", ""), row.get("name", ""), row.get("query_type", "")),
            ),
            (
                self.packet_http_table,
                document.get("http_observations", []),
                lambda row: (row.get("source", ""), row.get("destination", ""), row.get("method", ""), row.get("host", ""), row.get("path", "")),
            ),
            (
                self.packet_tls_table,
                document.get("tls_observations", []),
                lambda row: (
                    row.get("source", ""), row.get("destination", ""),
                    row.get("server_name", ""), row.get("legacy_version", ""),
                    ", ".join(row.get("supported_versions", [])),
                    ", ".join(row.get("cipher_suites", [])),
                    ", ".join(str(value) for value in row.get("extension_types", [])),
                    row.get("ja3", ""), row.get("ja3_hash", ""),
                    row.get("ja4", ""), row.get("ja4_raw", ""),
                ),
            ),
            (
                self.packet_tls_server_table,
                document.get("tls_server_observations", []),
                lambda row: (
                    row.get("source", ""), row.get("destination", ""),
                    row.get("legacy_version", ""), row.get("selected_version", ""),
                    row.get("selected_cipher", ""),
                    ", ".join(str(value) for value in row.get("extension_types", [])),
                ),
            ),
            (
                self.packet_certificate_table,
                document.get("tls_certificates", []),
                lambda row: (
                    row.get("source", ""), row.get("destination", ""),
                    row.get("certificate_index", ""), row.get("der_length", ""),
                    row.get("sha256", ""),
                ),
            ),
            (
                self.packet_review_table,
                document.get("review_queue", []),
                lambda row: (
                    row.get("risk", ""), row.get("category", ""),
                    row.get("source", ""), row.get("destination", ""),
                    row.get("value", ""), row.get("reason", ""),
                    row.get("uncertainty", ""),
                ),
            ),
            (
                self.packet_timeline_table,
                document.get("network_timeline", []),
                lambda row: (
                    row.get("relative_ms", 0), row.get("timestamp_ns", 0), row.get("packet_index", ""),
                    row.get("category", ""), row.get("source", ""), row.get("destination", ""),
                    row.get("summary", ""), row.get("details", ""),
                ),
            ),
        )
        for table, rows, values_for in definitions:
            table.setRowCount(len(rows))
            for row_index, row in enumerate(rows):
                for column, value in enumerate(values_for(row)):
                    item = QTableWidgetItem(str(value))
                    item.setToolTip(str(value))
                    table.setItem(row_index, column, item)
            table.resizeColumnsToContents()

        correlated = getattr(result, "network_evidence", ()) or ()
        self._network_evidence = correlated
        self.packet_correlation_table.setRowCount(len(correlated))
        for row_index, row in enumerate(correlated):
            values = (
                row.risk_level, row.risk_score, "; ".join(row.risk_reasons),
                row.confidence, row.protocol, row.source, row.source_port or "",
                row.destination, row.destination_port or "", ", ".join(row.domains),
                ", ".join(row.event_types), ", ".join(row.sources),
                ", ".join(row.alerts), ", ".join(row.conflicts),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))
                self.packet_correlation_table.setItem(row_index, column, item)
        self.packet_correlation_table.resizeColumnsToContents()
        if correlated:
            self.packet_correlation_table.selectRow(0)
            self._show_network_drilldown(0, 0, -1, -1)
        else:
            self.packet_drilldown_table.setRowCount(0)

    def _populate_har_analysis(self, result) -> None:
        primary = getattr(result, "primary", result)
        document = getattr(primary, "har_analysis", None) or {}

        def joined(value, separator: str = ", ") -> str:
            return (
                separator.join(str(item) for item in value)
                if isinstance(value, (list, tuple))
                else ""
            )

        entries = document.get("entries", [])
        entries = (
            [row for row in entries if isinstance(row, dict)]
            if isinstance(entries, (list, tuple))
            else []
        )
        redirects = document.get("redirects", [])
        redirects = (
            [row for row in redirects if isinstance(row, dict)]
            if isinstance(redirects, (list, tuple))
            else []
        )
        candidates = document.get("review_candidates", [])
        candidates = (
            [row for row in candidates if isinstance(row, dict)]
            if isinstance(candidates, (list, tuple))
            else []
        )
        visible_entries = entries[:2_000]
        visible_redirects = redirects[:2_000]
        visible_candidates = candidates[:500]
        counts = document.get("counts")
        counts = counts if isinstance(counts, dict) else {}
        if document:
            self.har_summary.setText(
                "오프라인 HAR · "
                f"Entry {document.get('entry_count', len(entries))}개 · "
                f"Redirect {len(redirects)}개 · "
                f"검토 후보 {len(candidates)}개 · "
                f"평문 HTTP {counts.get('http', 0)}개 · "
                "Body·Header·Cookie·Query 값 미보존"
                + (
                    f" · 표에는 앞 {len(visible_entries)}개 Entry 표시"
                    if len(entries) > len(visible_entries)
                    else ""
                )
                + (
                    " · 입력 한도 도달"
                    if document.get("truncated")
                    else ""
                )
            )
        else:
            self.har_summary.setText(
                "현재 결과에는 HAR 분석이 없습니다. HAR 파일을 선택하면 어떤 요청도 재전송하지 않고 분석합니다."
            )

        self.har_request_table.setRowCount(len(visible_entries))
        for row_index, row in enumerate(visible_entries):
            values = (
                row.get("index", ""),
                row.get("started_at", ""),
                row.get("method", ""),
                row.get("url", ""),
                row.get("status", ""),
                row.get("mime_type", ""),
                row.get("duration_ms", ""),
                row.get("request_body_bytes", ""),
                row.get("response_body_bytes", ""),
                joined(row.get("sensitive_request_markers")),
                joined(row.get("missing_security_headers")),
                joined(row.get("response_cookie_issues"), "; "),
            )
            self._set_table_row(self.har_request_table, row_index, values)
        self.har_request_table.resizeColumnsToContents()

        self.har_redirect_table.setRowCount(len(visible_redirects))
        for row_index, row in enumerate(visible_redirects):
            values = (
                row.get("source_index", ""),
                row.get("target_index")
                if row.get("target_index") is not None
                else "",
                row.get("status", ""),
                row.get("source_url", ""),
                row.get("target_url", ""),
                "yes" if row.get("cross_origin") else "no",
            )
            self._set_table_row(self.har_redirect_table, row_index, values)
        self.har_redirect_table.resizeColumnsToContents()

        self.har_review_table.setRowCount(len(visible_candidates))
        for row_index, row in enumerate(visible_candidates):
            values = (
                row.get("severity", ""),
                row.get("confidence", ""),
                row.get("title", ""),
                ", ".join(str(value) for value in row.get("entry_indexes", [])),
                row.get("fact", ""),
                row.get("interpretation", ""),
                row.get("uncertainty", ""),
                row.get("id", ""),
            )
            self._set_table_row(self.har_review_table, row_index, values)
        self.har_review_table.resizeColumnsToContents()

    def _populate_openapi_analysis(self, result) -> None:
        primary = getattr(result, "primary", result)
        document = getattr(primary, "openapi_analysis", None) or {}

        def joined(value) -> str:
            return (
                ", ".join(str(item) for item in value)
                if isinstance(value, (list, tuple))
                else ""
            )

        def rows(name: str) -> list[dict]:
            value = document.get(name, [])
            return (
                [row for row in value if isinstance(row, dict)]
                if isinstance(value, (list, tuple))
                else []
            )

        operations = rows("operations")
        schemes = rows("security_schemes")
        candidates = rows("review_candidates")
        visible_operations = operations[:2_000]
        visible_schemes = schemes[:500]
        visible_candidates = candidates[:500]
        references = document.get("references")
        references = references if isinstance(references, dict) else {}
        if document:
            self.openapi_summary.setText(
                f"{document.get('specification', 'openapi')} "
                f"{document.get('specification_version', '')} · "
                f"Operation {document.get('operation_count', len(operations))}개 · "
                f"Security Scheme {len(schemes)}개 · "
                f"검토 후보 {len(candidates)}개 · "
                f"열지 않은 외부 $ref {references.get('external', 0)}개 · "
                "Example·Default·Enum 값 미보존"
                + (
                    f" · 표에는 앞 {len(visible_operations)}개 Operation 표시"
                    if len(operations) > len(visible_operations)
                    else ""
                )
                + (" · 입력 한도 도달" if document.get("truncated") else "")
            )
        else:
            self.openapi_summary.setText(
                "현재 결과에는 OpenAPI 분석이 없습니다. 계약 파일을 선택하면 외부 $ref나 Endpoint를 열지 않고 분석합니다."
            )

        self.openapi_operation_table.setRowCount(len(visible_operations))
        for row_index, row in enumerate(visible_operations):
            parameters = row.get("parameters")
            parameters = parameters if isinstance(parameters, (list, tuple)) else []
            parameter_text = ", ".join(
                f"{item.get('location', '')}:{item.get('name', '')}"
                + ("*" if item.get("required") else "")
                for item in parameters
                if isinstance(item, dict)
            )
            path_issues = []
            missing = row.get("missing_path_parameters")
            if isinstance(missing, (list, tuple)) and missing:
                path_issues.append("missing: " + ", ".join(str(value) for value in missing))
            optional = row.get("non_required_path_parameters")
            if isinstance(optional, (list, tuple)) and optional:
                path_issues.append("not required: " + ", ".join(str(value) for value in optional))
            values = (
                row.get("index", ""),
                row.get("method", ""),
                row.get("path", ""),
                row.get("operation_id", ""),
                row.get("security_state", ""),
                joined(row.get("security_schemes")),
                joined(row.get("servers")),
                parameter_text,
                joined(row.get("request_content_types")),
                joined(row.get("response_codes")),
                joined(row.get("response_content_types")),
                "; ".join(path_issues),
                joined(row.get("tags")),
            )
            self._set_table_row(self.openapi_operation_table, row_index, values)
        self.openapi_operation_table.resizeColumnsToContents()

        self.openapi_security_table.setRowCount(len(visible_schemes))
        for row_index, row in enumerate(visible_schemes):
            values = (
                row.get("name", ""),
                row.get("type", ""),
                row.get("scheme", ""),
                row.get("location", ""),
                row.get("parameter_name", ""),
                joined(row.get("oauth_flows")),
            )
            self._set_table_row(self.openapi_security_table, row_index, values)
        self.openapi_security_table.resizeColumnsToContents()

        self.openapi_review_table.setRowCount(len(visible_candidates))
        for row_index, row in enumerate(visible_candidates):
            indexes = row.get("operation_indexes")
            indexes = indexes if isinstance(indexes, (list, tuple)) else []
            values = (
                row.get("severity", ""),
                row.get("confidence", ""),
                row.get("title", ""),
                ", ".join(str(value) for value in indexes),
                row.get("fact", ""),
                row.get("interpretation", ""),
                row.get("uncertainty", ""),
                row.get("id", ""),
            )
            self._set_table_row(self.openapi_review_table, row_index, values)
        self.openapi_review_table.resizeColumnsToContents()

    def _populate_graphql_analysis(self, result) -> None:
        primary = getattr(result, "primary", result)
        document = getattr(primary, "graphql_analysis", None) or {}

        def joined(value, prefix: str = "") -> str:
            return (
                ", ".join(prefix + str(item) for item in value)
                if isinstance(value, (list, tuple))
                else ""
            )

        def rows(name: str) -> list[dict]:
            value = document.get(name, [])
            return (
                [row for row in value if isinstance(row, dict)]
                if isinstance(value, (list, tuple))
                else []
            )

        operations = rows("operations")
        fields = rows("fields")
        types = rows("types")
        candidates = rows("review_candidates")
        visible_operations = operations[:2_000]
        visible_fields = fields[:5_000]
        visible_types = types[:2_000]
        visible_candidates = candidates[:500]
        references = document.get("references")
        references = references if isinstance(references, dict) else {}
        if document:
            self.graphql_summary.setText(
                f"GraphQL {document.get('source_kind', 'contract')} · "
                f"Type {document.get('type_count', len(types))}개 · "
                f"Field {document.get('field_count', len(fields))}개 · "
                f"Operation {document.get('operation_count', len(operations))}개 · "
                f"Fragment {document.get('fragment_count', 0)}개 · "
                f"검토 후보 {len(candidates)}개 · "
                "열지 않은 외부 #import "
                f"{references.get('external_import_comments', 0)}개 · "
                "Argument·Default·Directive 값 미보존"
                + (
                    f" · Operation 표에는 앞 {len(visible_operations)}개 표시"
                    if len(operations) > len(visible_operations)
                    else ""
                )
                + (" · 입력 한도 도달" if document.get("truncated") else "")
            )
        else:
            self.graphql_summary.setText(
                "현재 결과에는 GraphQL 분석이 없습니다. SDL·Operation 파일을 선택하면 외부 #import나 Endpoint를 열지 않고 분석합니다."
            )

        self.graphql_operation_table.setRowCount(len(visible_operations))
        for row_index, row in enumerate(visible_operations):
            variables = row.get("variables")
            variables = (
                variables if isinstance(variables, (list, tuple)) else []
            )
            variable_text = ", ".join(
                f"${item.get('name', '')}:{item.get('type_ref', '')}"
                + ("=…" if item.get("has_default") else "")
                for item in variables
                if isinstance(item, dict)
            )
            values = (
                row.get("index", ""),
                row.get("kind", ""),
                row.get("name", "") or "(anonymous)",
                "yes" if row.get("anonymous") else "no",
                variable_text,
                joined(row.get("directives"), "@"),
                joined(row.get("top_level_fields")),
                joined(row.get("introspection_fields")),
                row.get("literal_argument_count", 0),
                row.get("sensitive_literal_argument_count", 0),
                sum(
                    bool(item.get("has_default"))
                    for item in variables
                    if isinstance(item, dict)
                ),
            )
            self._set_table_row(
                self.graphql_operation_table,
                row_index,
                values,
            )
        self.graphql_operation_table.resizeColumnsToContents()

        type_kinds = {
            row.get("name", ""): row.get("kind", "")
            for row in types
            if row.get("name")
        }
        self.graphql_field_table.setRowCount(len(visible_fields))
        for row_index, row in enumerate(visible_fields):
            arguments = row.get("arguments")
            arguments = (
                arguments if isinstance(arguments, (list, tuple)) else []
            )
            argument_text = ", ".join(
                f"{item.get('name', '')}:{item.get('type_ref', '')}"
                + ("=…" if item.get("has_default") else "")
                for item in arguments
                if isinstance(item, dict)
            )
            values = (
                row.get("coordinate", ""),
                row.get("root_operation", ""),
                row.get("type_ref", ""),
                argument_text,
                joined(row.get("directives"), "@"),
                joined(row.get("authentication_directives"), "@"),
                "yes" if row.get("sensitive_name") else "no",
                "yes" if row.get("deprecated") else "no",
                "yes" if row.get("has_default") else "no",
                type_kinds.get(row.get("parent_type", ""), ""),
            )
            self._set_table_row(self.graphql_field_table, row_index, values)
        self.graphql_field_table.resizeColumnsToContents()

        self.graphql_type_table.setRowCount(len(visible_types))
        for row_index, row in enumerate(visible_types):
            values = (
                row.get("name", ""),
                row.get("kind", ""),
                row.get("field_count", 0),
                joined(row.get("implements")),
                joined(row.get("directives"), "@"),
                row.get("sensitive_field_count", 0),
            )
            self._set_table_row(self.graphql_type_table, row_index, values)
        self.graphql_type_table.resizeColumnsToContents()

        self.graphql_review_table.setRowCount(len(visible_candidates))
        for row_index, row in enumerate(visible_candidates):
            values = (
                row.get("severity", ""),
                row.get("confidence", ""),
                row.get("title", ""),
                joined(row.get("operation_indexes")),
                joined(row.get("field_coordinates")),
                row.get("fact", ""),
                row.get("interpretation", ""),
                row.get("uncertainty", ""),
                row.get("id", ""),
            )
            self._set_table_row(self.graphql_review_table, row_index, values)
        self.graphql_review_table.resizeColumnsToContents()

    @Slot(int, int, int, int)
    def _show_network_drilldown(self, row: int, _column: int, _previous_row: int, _previous_column: int) -> None:
        evidence = getattr(self, "_network_evidence", ())
        if row < 0 or row >= len(evidence):
            self.packet_drilldown_table.setRowCount(0)
            return
        selected = evidence[row]
        reason_rows = [("Risk reason", reason) for reason in selected.risk_reasons]
        event_rows = [("Event", event) for event in selected.related_events]
        self.packet_drilldown_table.setRowCount(len(reason_rows) + len(event_rows))
        output_row = 0
        for _kind, reason in reason_rows:
            values = ("", "scoring", "risk_reason", "", "", "", "", "", reason, "")
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))
                self.packet_drilldown_table.setItem(output_row, column, item)
            output_row += 1
        for _kind, event in event_rows:
            values = (
                event.timestamp if event.timestamp is not None else "", event.source_tool,
                event.event_type, event.source, event.source_port or "", event.destination,
                event.destination_port or "", event.domain, event.alert,
                event.alert_severity if event.alert_severity is not None else "",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))
                self.packet_drilldown_table.setItem(output_row, column, item)
            output_row += 1
        self.packet_drilldown_table.resizeColumnsToContents()
        self.statusBar().showMessage(
            f"Flow {selected.flow_key}: 관련 이벤트 {len(selected.related_events)}개"
        )

    @Slot(int, int)
    def _jump_from_review(self, row: int, column: int) -> None:
        item = self.review_table.item(row, 0)
        if item is None:
            return
        target_selected = column == 3
        address = item.data(
            Qt.ItemDataRole.UserRole + 2
            if target_selected
            else Qt.ItemDataRole.UserRole
        )
        self._open_ctf_location(
            address,
            prefer_incoming=target_selected,
            origin="Review Queue Reference" if target_selected else "Review Queue",
        )

    @Slot(int, int)
    def _highlight_review_block(self, row: int, _column: int) -> None:
        item = self.review_table.item(row, 0)
        block_id = item.data(Qt.ItemDataRole.UserRole + 1) if item is not None else ""
        if not block_id:
            return
        block = next(
            (
                value
                for value in self._control_flow_document.get(
                    "basic_blocks",
                    [],
                )
                if isinstance(value, dict)
                and value.get("id") == block_id
            ),
            {},
        )
        function_address = block.get("function_address")
        function_address = (
            int(function_address)
            if isinstance(function_address, int)
            else self._flow_function_address
        )
        index = self.flow_function_selector.findData(function_address)
        if index >= 0:
            self.flow_function_selector.blockSignals(True)
            self.flow_function_selector.setCurrentIndex(index)
            self.flow_function_selector.blockSignals(False)
        self._render_control_flow_scope(
            function_address,
            selected_address=(
                item.data(Qt.ItemDataRole.UserRole)
                if item is not None
                else None
            ),
            highlighted_blocks=(str(block_id),),
        )
        self._select_result_page(self.flow_tabs)
        self.flow_tabs.setCurrentIndex(0)
        self.statusBar().showMessage(f"Review Block {block_id}를 CFG에서 강조했습니다.")

    @Slot(str)
    def _filter_review_rows(self, _value: str = "") -> None:
        visible_count = 0
        risk_counts = {"high": 0, "medium": 0, "low": 0}
        for row in range(self.review_table.rowCount()):
            values = [
                self.review_table.item(row, column).text()
                for column in range(self.review_table.columnCount())
                if self.review_table.item(row, column) is not None
            ]
            visible = matches_filter(
                values,
                query=self.review_search.text(),
                risk=self.review_risk.currentText(),
                category=self.review_category.currentText(),
                row_risk=self.review_table.item(row, 1).text(),
                row_category=self.review_table.item(row, 6).text(),
            )
            self.review_table.setRowHidden(row, not visible)
            if visible:
                visible_count += 1
                row_risk = self.review_table.item(row, 1).text().casefold()
                if row_risk in risk_counts:
                    risk_counts[row_risk] += 1
        boundary = (
            f" · 전체 {self._review_total_items}건 중 상한 표시"
            if self._review_truncated
            else ""
        )
        self.review_summary.setText(
            f"표시 {visible_count}/{self.review_table.rowCount()} · "
            f"high {risk_counts['high']} · medium {risk_counts['medium']} · "
            f"low {risk_counts['low']}{boundary}\n"
            "Score는 정적 근거 기반 조사 순서이며 악성도·CVSS 판정이 아닙니다."
        )

    @Slot(str)
    def _filter_api_hash_rows(self, _value: str = "") -> None:
        for row in range(self.api_hash_table.rowCount()):
            values = [
                self.api_hash_table.item(row, column).text()
                for column in range(self.api_hash_table.columnCount())
                if self.api_hash_table.item(row, column) is not None
            ]
            confidence_item = self.api_hash_table.item(row, 5)
            algorithm_item = self.api_hash_table.item(row, 3)
            visible = matches_filter(
                values,
                query=self.api_hash_search.text(),
                risk=self.api_hash_confidence.currentText(),
                category=self.api_hash_algorithm.currentText(),
                row_risk=(
                    confidence_item.text()
                    if confidence_item is not None
                    else ""
                ),
                row_category=(
                    algorithm_item.text()
                    if algorithm_item is not None
                    else ""
                ),
            )
            self.api_hash_table.setRowHidden(row, not visible)

    @Slot(int, int)
    def _jump_from_api_hash(self, row: int, _column: int) -> None:
        item = self.api_hash_table.item(row, 0)
        address = (
            item.data(Qt.ItemDataRole.UserRole)
            if item is not None
            else None
        )
        self._open_ctf_location(address, origin="API Hash")

    @Slot(str)
    def _filter_symbol_rows(self, _value: str = "") -> None:
        for row in range(self.symbol_table.rowCount()):
            values = [
                self.symbol_table.item(row, column).text()
                for column in range(self.symbol_table.columnCount())
                if self.symbol_table.item(row, column) is not None
            ]
            kind_item = self.symbol_table.item(row, 1)
            encoding_item = self.symbol_table.item(row, 3)
            category_item = self.symbol_table.item(row, 4)
            risk_item = self.symbol_table.item(row, 5)
            xref_item = self.symbol_table.item(row, 6)
            visible = matches_filter(
                values,
                query=self.symbol_search.text(),
                risk=self.symbol_risk.currentText(),
                category=self.symbol_category.currentText(),
                kind=self.symbol_kind.currentText(),
                encoding=self.symbol_encoding.currentText(),
                reference=self.symbol_reference.currentText(),
                row_risk=risk_item.text() if risk_item is not None else "",
                row_category=(
                    category_item.text()
                    if category_item is not None
                    else ""
                ),
                row_kind=kind_item.text() if kind_item is not None else "",
                row_encoding=(
                    encoding_item.text()
                    if encoding_item is not None
                    else ""
                ),
                row_referenced=(
                    int(xref_item.text()) > 0
                    if xref_item is not None
                    and xref_item.text().isdigit()
                    else False
                ),
            )
            self.symbol_table.setRowHidden(row, not visible)

    def _jump_to_disassembly(self, address) -> None:
        self._open_ctf_location(address, origin="Code Location")

    def closeEvent(self, event: QCloseEvent) -> None:
        if (
            self._ctf_solver_worker is not None
            and self._ctf_solver_worker.isRunning()
        ):
            QMessageBox.information(
                self,
                "CTF Solver 진행 중",
                "현재 제한 실행 프로세스가 끝난 뒤 TWILIGHT를 종료할 수 있습니다.",
            )
            event.ignore()
            return
        if (
            self._ctf_copilot_worker is not None
            and self._ctf_copilot_worker.isRunning()
        ):
            QMessageBox.information(
                self,
                "CTF Copilot 진행 중",
                "현재 로컬 모델 응답이 끝난 뒤 TWILIGHT를 종료할 수 있습니다.",
            )
            event.ignore()
            return
        if (
            self._update_worker is not None
            and self._update_worker.isRunning()
        ):
            QMessageBox.information(
                self,
                "Trusted Update 진행 중",
                "현재 Update 확인 또는 Stage가 끝난 뒤 TWILIGHT를 종료할 수 있습니다.",
            )
            event.ignore()
            return
        if self._worker is not None and self._worker.isRunning():
            QMessageBox.information(
                self,
                "분석 진행 중",
                "현재 분석이 끝난 뒤 TWILIGHT를 종료할 수 있습니다.",
            )
            event.ignore()
            return
        if self.tool_manager.is_busy():
            QMessageBox.information(
                self,
                "도구 설치 진행 중",
                "도구 설치와 검증이 끝난 뒤 TWILIGHT를 종료할 수 있습니다.",
            )
            event.ignore()
            return
        if self.yara_page.is_busy():
            QMessageBox.information(self, "YARA-X 검사 중", "현재 파일 검사가 끝난 뒤 종료할 수 있습니다.")
            event.ignore()
            return
        if self.pe_check_page.is_busy():
            QMessageBox.information(self, "PE 구조 검사 중", "현재 파일 검사가 끝난 뒤 종료할 수 있습니다.")
            event.ignore()
            return
        if self.crash_report_page.is_busy():
            QMessageBox.information(self, "리포트 분류 중", "리포트 분류가 끝난 뒤 종료할 수 있습니다.")
        if self.binary_layout_page.is_busy():
            QMessageBox.information(self, "파일 구조 검사 중", "파일 구조 검사가 끝난 뒤 종료할 수 있습니다.")
            event.ignore()
            return
        super().closeEvent(event)
