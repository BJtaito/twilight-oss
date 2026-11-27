from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import QThread, Qt, Signal, Slot
from PySide6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from twilight.local_file import LocalFileError
from twilight.pe_check import MAX_PE_CHECK_BYTES, PeCheckResult, check_pe_file, format_pe_value


_RESULT_LABELS = {
    "agree": "구조 값 일치",
    "different": "구조 값 차이",
    "rejected": "두 파서가 파일을 거부함",
    "incomplete": "대조를 완료하지 못함",
}
_PARSER_LABELS = {
    "parsed": "읽음", "partial": "일부만 읽음", "rejected": "거부",
    "skipped": "건너뜀", "error": "오류",
}


class _PeCheckWorker(QThread):
    result_ready = Signal(object)
    failed = Signal(str)

    def __init__(self, target: Path, parent: QWidget) -> None:
        super().__init__(parent)
        self._target = target

    def run(self) -> None:
        try:
            result = check_pe_file(self._target)
        except LocalFileError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:
            self.failed.emit(f"검사 중 오류가 발생했습니다: {type(exc).__name__}")
        else:
            self.result_ready.emit(result)


class PeCheckPage(QWidget):
    def __init__(self, current_target: Callable[[], str]) -> None:
        super().__init__()
        self._current_target = current_target
        self._worker: _PeCheckWorker | None = None
        self._result: PeCheckResult | None = None

        layout = QVBoxLayout(self)
        title = QLabel("PE 구조 검사")
        title.setStyleSheet("font-size: 18px; font-weight: 600;")
        layout.addWidget(title)
        description = QLabel(
            "Twilight와 pefile이 같은 EXE·DLL에서 읽은 헤더와 섹션 값을 비교합니다. "
            f"대상을 실행하지 않으며 로컬 파일은 {MAX_PE_CHECK_BYTES // (1024 * 1024)} MiB까지 검사합니다. "
            "일치 여부로 파일의 안전성이나 Windows 실행 가능성을 판단할 수 없습니다."
        )
        description.setWordWrap(True)
        layout.addWidget(description)

        self.options = QWidget()
        options = QHBoxLayout(self.options)
        options.setContentsMargins(0, 0, 0, 0)
        options.addWidget(QLabel("검사 대상"))
        self.target_path = QLineEdit()
        self.target_path.setAccessibleName("PE 검사 대상 파일")
        self.target_path.setPlaceholderText("로컬 EXE·DLL 선택 또는 경로 입력")
        self.target_path.returnPressed.connect(self._start)
        options.addWidget(self.target_path, 1)
        current = QPushButton("현재 분석 파일 사용")
        current.clicked.connect(lambda: self.target_path.setText(self._current_target().strip()))
        options.addWidget(current)
        browse = QPushButton("파일 선택…")
        browse.clicked.connect(self._browse)
        options.addWidget(browse)
        self.check_button = QPushButton("구조 검사 실행")
        self.check_button.clicked.connect(self._start)
        options.addWidget(self.check_button)
        layout.addWidget(self.options)

        self.summary = QLabel()
        self.summary.setTextFormat(Qt.TextFormat.PlainText)
        self.summary.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.summary.setWordWrap(True)
        layout.addWidget(self.summary)
        self.only_differences = QCheckBox("차이와 미확인 값만 보기")
        self.only_differences.toggled.connect(self._render_fields)
        layout.addWidget(self.only_differences)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["필드", "Twilight", "pefile", "비교"])
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self.table, 1)
        self.target_path.textChanged.connect(self._target_changed)
        self._target_changed()

    def is_busy(self) -> bool:
        return self._worker is not None

    @Slot()
    def _browse(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "검사할 PE 파일", "", "PE (*.exe *.dll);;모든 파일 (*)")
        if path:
            self.target_path.setText(path)

    @Slot()
    def _target_changed(self) -> None:
        self._clear_result()
        self.check_button.setEnabled(bool(self.target_path.text().strip()) and not self.is_busy())
        self.summary.setText("검사할 파일을 선택한 뒤 구조 검사를 실행하세요.")

    def _clear_result(self) -> None:
        self._result = None
        self.only_differences.setChecked(False)
        self.only_differences.setEnabled(False)
        self.summary.setToolTip("")
        self._render_fields()

    @Slot()
    def _start(self) -> None:
        value = self.target_path.text().strip()
        if not value or self.is_busy():
            return
        self._clear_result()
        self.options.setEnabled(False)
        self.summary.setText("헤더와 섹션 값을 비교하는 중입니다…")
        worker = _PeCheckWorker(Path(value), self)
        self._worker = worker
        worker.result_ready.connect(self._show_result)
        worker.failed.connect(self._show_error)
        worker.finished.connect(self._finish)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    @Slot(object)
    def _show_result(self, result: PeCheckResult) -> None:
        self._result = result
        changed = sum(row.different for row in result.fields)
        suffix = f" · 차이 또는 미확인 {changed}개" if changed else ""
        lines = [f"{result.file_name} · {result.bytes_read:,} bytes · {_RESULT_LABELS[result.status]}{suffix}"]
        for name, state in (("Twilight", result.twilight), ("pefile", result.pefile)):
            detail = f" ({state.detail})" if state.detail else ""
            lines.append(f"{name}: {_PARSER_LABELS[state.status]}{detail}")
        self.summary.setText("\n".join(lines))
        self.summary.setToolTip(f"SHA-256: {result.file_sha256}")
        self.only_differences.setEnabled(bool(changed))
        self.only_differences.setChecked(bool(changed))
        self._render_fields()

    @Slot(str)
    def _show_error(self, message: str) -> None:
        self.summary.setText(message)

    @Slot()
    def _finish(self) -> None:
        self._worker = None
        self.options.setEnabled(True)

    @Slot()
    def _render_fields(self) -> None:
        rows = () if self._result is None else self._result.fields
        if self.only_differences.isChecked():
            rows = tuple(row for row in rows if row.different)
        self.table.setRowCount(len(rows))
        for index, row in enumerate(rows):
            verdict = "한쪽만 읽음" if row.twilight is None or row.pefile is None else (
                "차이" if row.different else "일치"
            )
            for column, value in enumerate((
                row.field, format_pe_value(row.field, row.twilight), format_pe_value(row.field, row.pefile), verdict,
            )):
                self.table.setItem(index, column, QTableWidgetItem(value))
        self.table.scrollToTop()
