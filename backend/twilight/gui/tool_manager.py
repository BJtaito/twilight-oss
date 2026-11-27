from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import QThread, QUrl, Signal, Slot
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QAbstractScrollArea,
    QAbstractItemView,
    QCheckBox,
    QFileDialog,
    QGridLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from twilight.plugins import PluginRegistry, default_plugin_roots
from twilight.plugins.runner import PluginRunner
from twilight.plugins.manifest import PluginManifest
from twilight.tooling import ToolInstaller, ToolStore
from twilight.tool_connections import ToolConnectionError, ToolConnectionStore


@dataclass(frozen=True, slots=True)
class ToolRow:
    plugin: PluginManifest
    status: str
    detail: str | None


def discover_tool_rows(
    *,
    registry: PluginRegistry | None = None,
    store: ToolStore | None = None,
    connections: ToolConnectionStore | None = None,
) -> list[ToolRow]:
    registry = registry or PluginRegistry.discover(default_plugin_roots())
    store = store or ToolStore()
    connections = connections or ToolConnectionStore()
    rows: list[ToolRow] = []
    runner = PluginRunner(tool_root=store.root, connection_store=connections)
    for plugin in registry.list():
        available, resolved = runner.availability(plugin)
        configured = connections.configured_path(plugin.executable)
        manual = connections.resolve(plugin.executable)
        if plugin.runtime.value != "host":
            status = "executor_available" if available else "runtime_unavailable"
            detail = resolved
        else:
            status, detail = store.status(plugin)
            if (
                status == "unsupported"
                and str(plugin.installation.get("kind", "manual")) != "github-release"
            ):
                status = "not_installed"
                detail = resolved
        if plugin.runtime.value == "host" and available and status != "installed":
            status = "host_available"
            detail = resolved
        if plugin.runtime.value == "host" and manual and resolved == manual:
            status = "manual_connected"
            detail = manual
        elif plugin.runtime.value == "host" and configured and manual is None and not available:
            status = "manual_invalid"
            detail = f"저장된 수동 연결을 열 수 없습니다: {configured}"
        rows.append(ToolRow(plugin, status, detail))
    return rows


def installation_mode(row: ToolRow) -> str:
    kind = str(row.plugin.installation.get("kind", "manual"))
    if row.plugin.installation.get("role") == "decompiler-backend":
        return "분석 엔진"
    if row.plugin.runtime.value != "host":
        return "격리 Runtime 내부"
    if kind == "github-release":
        return "관리 설치 가능"
    return "수동 설치 안내"


class ToolInstallWorker(QThread):
    installed = Signal(object)
    failed = Signal(str)

    def __init__(self, plugin: PluginManifest, parent=None) -> None:
        super().__init__(parent)
        self.plugin = plugin

    def run(self) -> None:
        try:
            result = ToolInstaller().install(self.plugin, approve_download=True)
        except Exception as exc:  # GUI boundary
            self.failed.emit(str(exc))
            return
        self.installed.emit(result)


class ToolManagerWidget(QWidget):
    selection_changed = Signal()
    tools_changed = Signal()

    def __init__(
        self,
        parent=None,
        *,
        connections: ToolConnectionStore | None = None,
    ) -> None:
        super().__init__(parent)
        self._rows: list[ToolRow] = []
        self._worker: ToolInstallWorker | None = None
        self._connections = connections or ToolConnectionStore()
        self._build_ui()
        self.refresh()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        title = QLabel("플러그인 · 외부 분석 도구 설치")
        title.setStyleSheet("font-size: 18px; font-weight: 600;")
        layout.addWidget(title)
        explanation = QLabel(
            "TWILIGHT 플러그인에 필요한 실행 엔진을 여기서 설치하거나 연결합니다. "
            "'관리 설치 가능' 항목만 사용자의 확인 뒤 고정된 공식 GitHub Release에서 "
            "다운로드·SHA-256 검증하며, 설치 후 자동 실행하지 않습니다."
        )
        explanation.setWordWrap(True)
        layout.addWidget(explanation)
        self.status_summary = QLabel("플러그인 상태를 확인하는 중입니다…")
        self.status_summary.setWordWrap(True)
        self.status_summary.setStyleSheet("color: palette(mid);")
        layout.addWidget(self.status_summary)

        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels(
            [
                "분석에 사용",
                "플러그인 / 도구",
                "분야",
                "위험",
                "실행 환경",
                "버전",
                "설치 방식",
                "현재 상태",
            ]
        )
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setMinimumWidth(0)
        self.table.setSizeAdjustPolicy(
            QAbstractScrollArea.SizeAdjustPolicy.AdjustIgnored
        )
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(7, QHeaderView.ResizeMode.Stretch)
        for column, width in {0: 72, 2: 82, 3: 70, 4: 92, 5: 92, 6: 118}.items():
            self.table.setColumnWidth(column, width)
        self.table.itemSelectionChanged.connect(self._update_action_state)
        layout.addWidget(self.table, 1)

        self.selected_tool_label = QLabel(
            "도구 행을 선택하면 설치·수동 연결·연결 해제 작업을 사용할 수 있습니다."
        )
        self.selected_tool_label.setWordWrap(True)
        self.selected_tool_label.setStyleSheet("color: palette(mid);")
        layout.addWidget(self.selected_tool_label)

        actions = QGridLayout()
        self.refresh_button = QPushButton("상태 새로고침")
        self.refresh_button.clicked.connect(self.refresh)
        self.install_button = QPushButton("설치할 항목 선택")
        self.install_button.setEnabled(False)
        self.install_button.clicked.connect(self.install_selected)
        self.verify_button = QPushButton("설치 파일 무결성 확인")
        self.verify_button.setEnabled(False)
        self.verify_button.clicked.connect(self.verify_selected)
        self.connect_file_button = QPushButton("실행 파일 수동 연결…")
        self.connect_file_button.setEnabled(False)
        self.connect_file_button.clicked.connect(self.connect_selected_file)
        self.connect_folder_button = QPushButton("설치 폴더 수동 연결…")
        self.connect_folder_button.setEnabled(False)
        self.connect_folder_button.clicked.connect(self.connect_selected_folder)
        self.disconnect_button = QPushButton("수동 연결 해제")
        self.disconnect_button.setEnabled(False)
        self.disconnect_button.clicked.connect(self.disconnect_selected)
        actions.addWidget(self.refresh_button, 0, 0)
        actions.addWidget(self.install_button, 0, 1)
        actions.addWidget(self.verify_button, 0, 2)
        actions.addWidget(self.connect_file_button, 1, 0)
        actions.addWidget(self.connect_folder_button, 1, 1)
        actions.addWidget(self.disconnect_button, 1, 2)
        actions.setColumnStretch(3, 1)
        layout.addLayout(actions)
        connection_hint = QLabel(
            "수동 연결은 선택한 로컬 경로만 기록하며 파일을 복사·실행하지 않습니다. "
            "Wireshark.exe를 선택하면 같은 설치 폴더의 tshark.exe를 연결합니다."
        )
        connection_hint.setWordWrap(True)
        connection_hint.setStyleSheet("color: palette(mid);")
        layout.addWidget(connection_hint)

    def selected_plugin_ids(self) -> tuple[str, ...]:
        selected: list[str] = []
        for row_index, row in enumerate(self._rows):
            checkbox = self.table.cellWidget(row_index, 0)
            if isinstance(checkbox, QCheckBox) and checkbox.isChecked():
                selected.append(row.plugin.id)
        return tuple(selected)

    @Slot()
    def refresh(self) -> None:
        checked = set(self.selected_plugin_ids())
        try:
            self._rows = discover_tool_rows(connections=self._connections)
        except Exception as exc:
            QMessageBox.critical(self, "도구 목록 오류", str(exc))
            return
        self.table.setRowCount(len(self._rows))
        status_labels = {
            "installed": "설치됨 · 검증됨",
            "not_installed": "설치 필요",
            "invalid": "무결성 오류",
            "unsupported": "현재 OS 미지원",
            "host_available": "시스템 경로 발견 · 실행 시 검증",
            "manual_connected": "수동 경로 연결됨 · 실행 시 검증",
            "manual_invalid": "수동 연결 경로 오류",
            "executor_available": "격리 Executor 준비됨",
            "runtime_unavailable": "격리 Executor 준비 필요",
        }
        managed = 0
        manual = 0
        engines = 0
        ready = 0
        connected = 0
        for row_index, row in enumerate(self._rows):
            mode = installation_mode(row)
            managed += int(mode == "관리 설치 가능")
            manual += int(mode == "수동 설치 안내")
            engines += int(mode == "분석 엔진")
            ready += int(
                row.status
                in {
                    "installed",
                    "host_available",
                    "manual_connected",
                    "executor_available",
                }
            )
            connected += int(row.status == "manual_connected")
            checkbox = QCheckBox()
            checkbox.setChecked(row.plugin.id in checked)
            is_dependency = (
                row.plugin.installation.get("role") == "decompiler-backend"
            )
            checkbox.setEnabled(
                not is_dependency
                and row.status in {
                    "installed",
                    "host_available",
                    "manual_connected",
                    "executor_available",
                }
            )
            checkbox.stateChanged.connect(self.selection_changed)
            checkbox.setToolTip("이 플러그인을 다음 분석 실행 정책에 포함")
            self.table.setCellWidget(row_index, 0, checkbox)
            values = (
                row.plugin.name,
                row.plugin.category.value,
                row.plugin.risk.value,
                row.plugin.runtime.value,
                str(row.plugin.installation.get("tested_tool_version", row.plugin.version)),
                mode,
                status_labels.get(row.status, row.status),
            )
            for column, value in enumerate(values, start=1):
                item = QTableWidgetItem(value)
                if column == 7 and row.detail:
                    item.setToolTip(row.detail)
                self.table.setItem(row_index, column, item)
        self.status_summary.setText(
            f"전체 {len(self._rows)}개 · 실행 준비 {ready}개 · "
            f"TWILIGHT 관리 설치 {managed}개 · 공식 수동 안내 {manual}개"
            f" · 수동 연결 {connected}개 · 디컴파일 엔진 {engines}개"
        )
        self._update_action_state()
        self.tools_changed.emit()

    def select_plugin(self, plugin_id: str) -> bool:
        for row_index, row in enumerate(self._rows):
            if row.plugin.id != plugin_id:
                continue
            self.table.selectRow(row_index)
            self.table.scrollToItem(self.table.item(row_index, 1))
            self._update_action_state()
            return True
        return False

    def _current_row(self, *, quiet: bool = False) -> ToolRow | None:
        row_index = self.table.currentRow()
        if row_index < 0 or row_index >= len(self._rows):
            if not quiet:
                QMessageBox.information(self, "도구 선택", "먼저 플러그인 행을 선택하세요.")
            return None
        return self._rows[row_index]

    @Slot()
    def _update_action_state(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            return
        row = self._current_row(quiet=True)
        if row is None:
            self.selected_tool_label.setText(
                "도구 행을 선택하면 설치·수동 연결·연결 해제 작업을 사용할 수 있습니다."
            )
            self.install_button.setText("설치할 항목 선택")
            self.install_button.setEnabled(False)
            self.verify_button.setEnabled(False)
            self.connect_file_button.setEnabled(False)
            self.connect_folder_button.setEnabled(False)
            self.disconnect_button.setEnabled(False)
            return
        status_labels = {
            "installed": "설치됨 · 검증됨",
            "not_installed": "설치 필요",
            "invalid": "무결성 오류",
            "unsupported": "현재 OS 미지원",
            "host_available": "시스템 경로 발견 · 실행 시 검증",
            "manual_connected": "수동 경로 연결됨 · 실행 시 검증",
            "manual_invalid": "수동 연결 경로 오류",
            "executor_available": "격리 Executor 준비됨",
            "runtime_unavailable": "격리 Executor 준비 필요",
        }
        detail = f" · {row.detail}" if row.detail else ""
        self.selected_tool_label.setText(
            f"선택: {row.plugin.name} · {status_labels.get(row.status, row.status)}{detail}"
        )
        connectable = (
            row.plugin.runtime.value == "host"
            and "{" not in row.plugin.executable
            and "}" not in row.plugin.executable
        )
        self.connect_file_button.setEnabled(connectable)
        self.connect_folder_button.setEnabled(connectable)
        self.disconnect_button.setEnabled(
            connectable
            and self._connections.configured_path(row.plugin.executable) is not None
        )
        kind = str(row.plugin.installation.get("kind", "manual"))
        if row.plugin.runtime.value != "host":
            self.install_button.setText("격리 Runtime 준비 방법")
            self.install_button.setEnabled(True)
        elif kind == "github-release":
            if row.status == "installed":
                self.install_button.setText(f"{row.plugin.name} 설치됨")
                self.install_button.setEnabled(False)
            else:
                self.install_button.setText(f"{row.plugin.name} 관리 설치…")
                self.install_button.setEnabled(row.status != "unsupported")
        else:
            self.install_button.setText(f"{row.plugin.name} 공식 설치 안내 열기")
            self.install_button.setEnabled(
                isinstance(row.plugin.installation.get("url"), str)
            )
        self.verify_button.setEnabled(row.status == "installed")

    @Slot()
    def connect_selected_file(self) -> None:
        row = self._current_row()
        if row is None:
            return
        configured = self._connections.configured_path(row.plugin.executable)
        start = str(Path(configured).parent) if configured else str(Path.home())
        path, _filter = QFileDialog.getOpenFileName(
            self,
            f"{row.plugin.name} 실행 파일 선택",
            start,
            "실행 파일 (*.exe *.bat *.cmd);;모든 파일 (*)",
        )
        if path:
            self._connect_selected(row, path)

    @Slot()
    def connect_selected_folder(self) -> None:
        row = self._current_row()
        if row is None:
            return
        configured = self._connections.configured_path(row.plugin.executable)
        start = str(Path(configured).parent) if configured else str(Path.home())
        path = QFileDialog.getExistingDirectory(
            self,
            f"{row.plugin.name} 설치 폴더 선택",
            start,
        )
        if path:
            self._connect_selected(row, path)

    def _connect_selected(self, row: ToolRow, selection: str) -> None:
        try:
            resolved = self._connections.connect(row.plugin.executable, selection)
        except (OSError, ToolConnectionError) as exc:
            QMessageBox.warning(self, "수동 연결 실패", str(exc))
            return
        note = ""
        if row.plugin.id == "wireshark.tshark":
            note = (
                "\n\nTWILIGHT 자동 분석은 Wireshark GUI가 아니라 같은 Protocol "
                "엔진의 명령행 도구 TShark를 사용합니다."
            )
        QMessageBox.information(
            self,
            "수동 연결 완료",
            f"{row.plugin.name} 실행 경로를 연결했습니다.\n\n{resolved}{note}\n\n"
            "대상 파일이나 외부 도구는 실행하지 않았습니다.",
        )
        self.refresh()
        self.select_plugin(row.plugin.id)

    @Slot()
    def disconnect_selected(self) -> None:
        row = self._current_row()
        if row is None:
            return
        try:
            removed = self._connections.disconnect(row.plugin.executable)
        except (OSError, ToolConnectionError) as exc:
            QMessageBox.warning(self, "수동 연결 해제 실패", str(exc))
            return
        if removed:
            self.refresh()
            self.select_plugin(row.plugin.id)

    @Slot()
    def install_selected(self) -> None:
        row = self._current_row()
        if row is None:
            return
        if row.plugin.runtime.value != "host":
            QMessageBox.information(
                self,
                "Runtime 내부 준비 필요",
                "비호스트 플러그인의 도구는 선택한 WSL2 배포판, 고정 Docker 이미지 또는 "
                "VM Snapshot 안에 준비해야 합니다. Host Tool Manager는 이를 설치하지 않습니다.",
            )
            return
        kind = str(row.plugin.installation.get("kind", "manual"))
        if kind != "github-release":
            url = row.plugin.installation.get("url")
            if not isinstance(url, str) or not url.startswith("https://"):
                QMessageBox.warning(self, "설치 안내 없음", "검증된 공식 설치 안내 URL이 없습니다.")
                return
            QDesktopServices.openUrl(QUrl(url))
            return
        if row.status == "unsupported":
            QMessageBox.warning(self, "설치 불가", row.detail or "현재 OS를 지원하지 않습니다.")
            return
        source = row.plugin.installation.get("source_repository", "GitHub")
        version = row.plugin.installation.get("tested_tool_version", row.plugin.version)
        license_name = row.plugin.installation.get("license", "확인 필요")
        answer = QMessageBox.question(
            self,
            "외부 도구 다운로드 승인",
            f"{row.plugin.name} {version}을(를) 다음 고정 소스에서 다운로드합니다.\n\n"
            f"{source}\n라이선스: {license_name}\n\n"
            "다운로드 Asset과 추출 파일의 SHA-256을 기록·검증합니다. "
            "설치 후 자동 실행하지 않습니다. 계속할까요?",
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._set_busy(True)
        self._worker = ToolInstallWorker(row.plugin, self)
        self._worker.installed.connect(self._install_finished)
        self._worker.failed.connect(self._install_failed)
        self._worker.finished.connect(self._worker_finished)
        self._worker.start()

    @Slot(object)
    def _install_finished(self, result) -> None:
        QMessageBox.information(
            self,
            "설치 완료",
            f"{result.message}\n\n도구는 설치만 되었으며 자동 실행되지 않았습니다.",
        )
        self.refresh()

    @Slot(str)
    def _install_failed(self, message: str) -> None:
        QMessageBox.critical(self, "설치 실패", message)

    @Slot()
    def _worker_finished(self) -> None:
        self._set_busy(False)
        if self._worker is not None:
            self._worker.deleteLater()
            self._worker = None
        self._update_action_state()

    @Slot()
    def verify_selected(self) -> None:
        row = self._current_row()
        if row is None:
            return
        try:
            result = ToolStore().verify(row.plugin)
        except Exception as exc:
            QMessageBox.critical(self, "무결성 확인 실패", str(exc))
            return
        title = "무결성 확인 완료" if result.valid else "무결성 오류"
        dialog = QMessageBox.information if result.valid else QMessageBox.warning
        dialog(self, title, result.message)
        self.refresh()

    def _set_busy(self, busy: bool) -> None:
        self.refresh_button.setEnabled(not busy)
        self.install_button.setEnabled(not busy)
        self.verify_button.setEnabled(not busy)
        self.connect_file_button.setEnabled(not busy)
        self.connect_folder_button.setEnabled(not busy)
        self.disconnect_button.setEnabled(not busy)
        self.table.setEnabled(not busy)

    def is_busy(self) -> bool:
        return self._worker is not None and self._worker.isRunning()
