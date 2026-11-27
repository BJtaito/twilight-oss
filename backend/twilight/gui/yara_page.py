from __future__ import annotations

from collections.abc import Callable
from html import escape
import json
from pathlib import Path

from PySide6.QtCore import QIODevice, QSaveFile, Qt, QThread, Signal, Slot
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from twilight.yara_scan import (
    YaraFileResult, YaraFolderResult, scan_yara_file, scan_yara_folder, yara_result_document,
)


_ENTRY_LABELS = {
    "matched": "일치", "no-match": "불일치", "excluded": "범위 제외",
    "skipped": "미검사", "error": "오류",
}
_LIMIT_LABELS = {
    "files": "파일 수", "entries": "탐색 항목 수", "depth": "폴더 깊이",
    "bytes": "전체 용량", "time": "검사 시간",
}


class _YaraScanWorker(QThread):
    result_ready = Signal(object)
    failed = Signal(str)

    def __init__(self, target: Path, rules: Path, parent: QWidget, *, folder: bool, recursive: bool) -> None:
        super().__init__(parent)
        self._target = target
        self._rules = rules
        self._folder = folder
        self._recursive = recursive

    def run(self) -> None:
        try:
            result = (
                scan_yara_folder(
                    self._target, self._rules, recursive=self._recursive, cancelled=self.isInterruptionRequested,
                )
                if self._folder else scan_yara_file(self._target, self._rules)
            )
        except Exception as exc:  # Report scan and I/O errors on the GUI thread.
            self.failed.emit(str(exc)[:1200])
            return
        self.result_ready.emit(result)


class YaraScanPage(QWidget):
    def __init__(self, current_target: Callable[[], str]) -> None:
        super().__init__()
        self._current_target = current_target
        self._worker: _YaraScanWorker | None = None
        self._result: YaraFileResult | YaraFolderResult | None = None
        layout = QVBoxLayout(self)
        title = QLabel("YARA-X 파일 규칙 검사")
        title.setStyleSheet("font-size: 18px; font-weight: 600;")
        layout.addWidget(title)
        description = QLabel(
            "로컬 파일이나 폴더를 선택한 YARA 규칙과 대조합니다. 폴더 검사는 파일당 32 MiB, "
            "최대 256개 파일과 총 256 MiB 범위에서 진행합니다."
        )
        description.setWordWrap(True)
        layout.addWidget(description)

        self.options = QWidget()
        form = QFormLayout(self.options)
        self.scan_mode = QComboBox()
        self.scan_mode.addItem("파일", "file")
        self.scan_mode.addItem("폴더", "folder")
        mode_row = QHBoxLayout()
        mode_row.addWidget(self.scan_mode)
        self.recursive = QCheckBox("하위 폴더 포함")
        mode_row.addWidget(self.recursive)
        mode_row.addStretch(1)
        form.addRow("검사 유형", mode_row)
        self.target_path = QLineEdit()
        self.rule_path = QLineEdit()
        target_row = QHBoxLayout()
        target_row.addWidget(self.target_path, 1)
        self.get_current = QPushButton("현재 분석 파일 사용")
        self.get_current.clicked.connect(lambda: self.target_path.setText(self._current_target().strip()))
        target_row.addWidget(self.get_current)
        self.pick_target = QPushButton()
        self.pick_target.clicked.connect(self._browse_target)
        target_row.addWidget(self.pick_target)
        form.addRow("검사 대상", target_row)
        rule_row = QHBoxLayout()
        rule_row.addWidget(self.rule_path, 1)
        pick_rules = QPushButton("규칙 선택…")
        pick_rules.clicked.connect(lambda: self._browse(self.rule_path, "로컬 규칙 파일", "YARA (*.yar *.yara)"))
        rule_row.addWidget(pick_rules)
        form.addRow("규칙 파일", rule_row)
        layout.addWidget(self.options)

        self.scan_button = QPushButton("규칙 검사 실행")
        self.scan_button.clicked.connect(self._start_scan)
        actions = QHBoxLayout()
        actions.addWidget(self.scan_button)
        self.stop_button = QPushButton("검사 중단")
        self.stop_button.clicked.connect(self._stop_scan)
        actions.addWidget(self.stop_button)
        self.save_button = QPushButton("결과 JSON 저장…")
        self.save_button.clicked.connect(self._save_result)
        actions.addWidget(self.save_button)
        self.result_filter = QComboBox()
        self.result_filter.addItem("전체 결과", "all")
        self.result_filter.addItem("일치 파일", "matched")
        self.result_filter.addItem("오류·제외", "unscanned")
        self.result_filter.currentIndexChanged.connect(self._render_table)
        actions.addWidget(self.result_filter)
        actions.addStretch(1)
        layout.addLayout(actions)
        self.summary = QLabel()
        self.summary.setTextFormat(Qt.TextFormat.PlainText)
        self.summary.setWordWrap(True)
        layout.addWidget(self.summary)
        self.table = QTableWidget()
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        layout.addWidget(self.table, 1)
        self.scan_mode.currentIndexChanged.connect(self._inputs_changed)
        self.recursive.toggled.connect(self._inputs_changed)
        self.target_path.textChanged.connect(self._inputs_changed)
        self.rule_path.textChanged.connect(self._inputs_changed)
        self._inputs_changed()

    def is_busy(self) -> bool:
        return self._worker is not None

    def _browse(self, field: QLineEdit, title: str, file_filter: str) -> None:
        path, _ = QFileDialog.getOpenFileName(self, title, "", file_filter)
        if path:
            field.setText(path)

    @Slot()
    def _browse_target(self) -> None:
        if self.scan_mode.currentData() == "folder":
            folder = QFileDialog.getExistingDirectory(self, "검사할 폴더")
            if folder:
                self.target_path.setText(folder)
        else:
            self._browse(self.target_path, "검사할 파일", "모든 파일 (*)")

    @Slot()
    def _inputs_changed(self) -> None:
        folder = self.scan_mode.currentData() == "folder"
        self.recursive.setVisible(folder)
        self.get_current.setVisible(not folder)
        self.pick_target.setText("폴더 선택…" if folder else "파일 선택…")
        self._result = None
        self.save_button.setEnabled(False)
        self.stop_button.setVisible(folder)
        self.stop_button.setEnabled(False)
        self.result_filter.setVisible(folder)
        self.result_filter.setEnabled(False)
        self._render_table()
        self.summary.setText("검사 대상과 UTF-8 규칙 파일(.yar 또는 .yara, 최대 64 KiB)을 선택하세요.")
        self.summary.setToolTip("")
        self.scan_button.setEnabled(bool(self.target_path.text().strip() and self.rule_path.text().strip()))

    @Slot()
    def _start_scan(self) -> None:
        target, rules = self.target_path.text().strip(), self.rule_path.text().strip()
        if self.is_busy() or not target or not rules:
            return
        self.options.setEnabled(False)
        self.scan_button.setEnabled(False)
        self.save_button.setEnabled(False)
        self.result_filter.setEnabled(False)
        self.result_filter.setCurrentIndex(0)
        self._result = None
        self._render_table()
        self.summary.setText("YARA-X 규칙을 검사하는 중입니다…")
        self.summary.setToolTip("")
        folder = self.scan_mode.currentData() == "folder"
        self.stop_button.setEnabled(folder)
        worker = _YaraScanWorker(
            Path(target), Path(rules), self, folder=folder, recursive=folder and self.recursive.isChecked(),
        )
        self._worker = worker
        worker.result_ready.connect(self._show_result)
        worker.failed.connect(self._show_error)
        worker.finished.connect(self._scan_finished)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    @Slot()
    def _stop_scan(self) -> None:
        if self._worker is not None:
            self.stop_button.setEnabled(False)
            self._worker.requestInterruption()
            self.summary.setText("현재 작업이 끝나면 폴더 검사를 중단합니다…")

    @Slot(object)
    def _show_result(self, result: YaraFileResult | YaraFolderResult) -> None:
        self._result = result
        if isinstance(result, YaraFolderResult):
            if "cancelled" in result.limit_reasons:
                state = "검사 중단 · 부분 결과"
            else:
                state = "검사 완료" if result.complete else "일부만 검사됨"
            scope = "하위 폴더 포함" if result.recursive else "선택 폴더만"
            message = (
                f"{result.folder_name} ({scope}) · {state} · 검사 {result.files_scanned}개 · "
                f"일치 {result.files_matched}개 · 미검사·오류 기록 {result.not_scanned}건"
            )
            limits = [_LIMIT_LABELS[reason] for reason in result.limit_reasons if reason in _LIMIT_LABELS]
            if limits:
                message += "\n도달한 한도: " + ", ".join(limits)
            self.summary.setToolTip(f"규칙 SHA-256: {result.rule_sha256}")
        else:
            shown = len(result.matches)
            message = f"{result.file_name} · {result.bytes_read:,} bytes · 일치 규칙 {result.match_count}개"
            if shown < result.match_count:
                message += f" (처음 {shown}개 표시)"
            self.summary.setToolTip(f"파일 SHA-256: {result.file_sha256}\n규칙 SHA-256: {result.rule_sha256}")
        self.summary.setText(message + "\n선택한 규칙의 일치 여부입니다. 파일의 악성 여부를 확정하지 않습니다.")
        self._render_table()

    @Slot()
    def _render_table(self) -> None:
        header = self.table.horizontalHeader()
        result = self._result
        self.table.clearContents()
        if self.scan_mode.currentData() == "folder":
            self.table.setColumnCount(4)
            self.table.setHorizontalHeaderLabels(["상대 경로", "상태", "일치 수", "일치 규칙 또는 사유"])
            header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
            header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
            choice = self.result_filter.currentData()
            rows = () if not isinstance(result, YaraFolderResult) else tuple(
                row for row in result.entries
                if choice == "all" or (choice == "matched" and row.status == "matched")
                or (choice == "unscanned" and row.status in ("skipped", "error", "excluded"))
            )
            self.table.setRowCount(len(rows))
            for index, row in enumerate(rows):
                names = ", ".join(rule.name for rule in row.matches)
                file_item = QTableWidgetItem(row.relative_path)
                file_info = row.relative_path + (f"\nSHA-256: {row.file_sha256}" if row.file_sha256 else "")
                file_item.setToolTip(f"<pre>{escape(file_info)}</pre>")
                self.table.setItem(index, 0, file_item)
                self.table.setItem(index, 1, QTableWidgetItem(_ENTRY_LABELS[row.status]))
                count = str(row.match_count) if row.status in ("matched", "no-match") else ""
                self.table.setItem(index, 2, QTableWidgetItem(count))
                detail = names or row.detail
                if len(row.matches) < row.match_count:
                    detail += f" (처음 {len(row.matches)}개)"
                detail_item = QTableWidgetItem(detail)
                detail_item.setToolTip(f"<pre>{escape(detail)}</pre>")
                self.table.setItem(index, 3, detail_item)
        else:
            self.table.setColumnCount(2)
            self.table.setHorizontalHeaderLabels(["규칙 이름", "Namespace"])
            header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            matches = result.matches if isinstance(result, YaraFileResult) else ()
            self.table.setRowCount(len(matches))
            for index, match in enumerate(matches):
                self.table.setItem(index, 0, QTableWidgetItem(match.name))
                self.table.setItem(index, 1, QTableWidgetItem(match.namespace))

    @Slot()
    def _save_result(self) -> None:
        if self._result is None or self.is_busy():
            return
        filename, _ = QFileDialog.getSaveFileName(self, "YARA-X 결과 저장", "yara-report.json", "JSON (*.json)")
        if not filename:
            return
        if not filename.lower().endswith(".json"):
            filename += ".json"
        try:
            destination = Path(filename).resolve()
            inputs = (self.target_path.text().strip(), self.rule_path.text().strip())
            target, rules = (Path(path).expanduser().resolve() for path in inputs)
            scanned_input = isinstance(self._result, YaraFolderResult) and any(
                destination == target / row.relative_path for row in self._result.entries
            )
            if destination in (target, rules) or scanned_input:
                QMessageBox.warning(self, "저장 실패", "검사 대상이나 규칙 파일에 결과를 덮어쓸 수 없습니다.")
                return
        except (OSError, RuntimeError):
            QMessageBox.warning(self, "저장 실패", "저장 경로를 확인할 수 없습니다.")
            return
        output = QSaveFile(filename)
        content = (json.dumps(yara_result_document(self._result), ensure_ascii=True, indent=2) + "\n").encode("utf-8")
        saved = False
        if output.open(QIODevice.OpenModeFlag.WriteOnly):
            if output.write(content) == len(content):
                saved = output.commit()
            else:
                output.cancelWriting()
        if not saved:
            QMessageBox.warning(self, "저장 실패", "선택한 위치에 JSON을 저장할 수 없습니다.")
        else:
            self.summary.setText(self.summary.text() + f"\n결과 저장: {Path(filename).name}")

    @Slot(str)
    def _show_error(self, message: str) -> None:
        self.summary.setText(f"검사하지 못했습니다: {message}")

    @Slot()
    def _scan_finished(self) -> None:
        self._worker = None
        self.options.setEnabled(True)
        self.scan_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.save_button.setEnabled(self._result is not None)
        self.result_filter.setEnabled(isinstance(self._result, YaraFolderResult))
