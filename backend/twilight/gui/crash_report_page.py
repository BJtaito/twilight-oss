from __future__ import annotations

from html import escape
from pathlib import Path

from PySide6.QtCore import QThread, Qt, Signal, Slot
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from twilight.crash_triage import (
    MAX_TRIAGE_REPORT_BYTES,
    MAX_TRIAGE_REPORT_FILES,
    CrashReportRow,
    CrashTriageError,
    CrashTriageResult,
    triage_report_files,
)


_STATUS_LABELS = {"classified": "분류됨", "unrecognized": "미인식", "error": "오류"}


class _ReportWorker(QThread):
    ready = Signal(object)
    failed = Signal(str)

    def __init__(self, paths: tuple[Path, ...], parent: QWidget) -> None:
        super().__init__(parent)
        self._paths = paths

    def run(self) -> None:
        try:
            result = triage_report_files(self._paths)
        except CrashTriageError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:
            self.failed.emit(f"리포트 분류 오류: {type(exc).__name__}")
        else:
            self.ready.emit(result)


class CrashReportPage(QWidget):
    record_requested = Signal(object)

    def __init__(self) -> None:
        super().__init__()
        self._worker: _ReportWorker | None = None
        self._rows: tuple[CrashReportRow, ...] = ()
        layout = QVBoxLayout(self)
        intro = QLabel(
            "이미 생성된 Sanitizer·libFuzzer 리포트를 읽어 묶습니다. "
            f"최대 {MAX_TRIAGE_REPORT_FILES}개, 파일당 {MAX_TRIAGE_REPORT_BYTES // (1024 * 1024)} MiB. "
            "파일 하나를 리포트 한 건으로 읽습니다."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)
        actions = QHBoxLayout()
        self.choose_button = QPushButton("리포트 파일 선택…")
        self.choose_button.clicked.connect(self._choose_files)
        actions.addWidget(self.choose_button)
        self.record_button = QPushButton("선택 리포트를 Job에 기록…")
        self.record_button.clicked.connect(self._request_record)
        self.record_button.setEnabled(False)
        actions.addWidget(self.record_button)
        actions.addStretch(1)
        layout.addLayout(actions)

        self.summary = QLabel("분류할 로컬 리포트를 선택하세요.")
        self.summary.setTextFormat(Qt.TextFormat.PlainText)
        self.summary.setWordWrap(True)
        layout.addWidget(self.summary)
        self.group_table = self._table(
            ("유형", "추정 CWE", "파일 수", "대표 파일", "상위 사용자 프레임", "Signature"),
            stretch=4,
        )
        for column, width in ((3, 145), (5, 160)):
            self.group_table.horizontalHeader().setSectionResizeMode(column, QHeaderView.ResizeMode.Interactive)
            self.group_table.setColumnWidth(column, width)
        self.report_table = self._table(("파일", "결과", "리포트 분류"), stretch=2)
        self.report_table.currentCellChanged.connect(self._update_record_button)
        self.views = QTabWidget()
        self.views.addTab(self.group_table, "분류 그룹")
        self.views.addTab(self.report_table, "파일별 결과")
        self.views.currentChanged.connect(self._update_record_button)
        layout.addWidget(self.views, 1)

    @staticmethod
    def _table(headers: tuple[str, ...], *, stretch: int = 3) -> QTableWidget:
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        table.setAlternatingRowColors(True)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(stretch, QHeaderView.ResizeMode.Stretch)
        return table

    def is_busy(self) -> bool:
        return self._worker is not None

    @Slot()
    def _choose_files(self) -> None:
        if self.is_busy():
            return
        files, _ = QFileDialog.getOpenFileNames(
            self, "분류할 로컬 리포트 선택", "", "리포트 (*.log *.txt);;모든 파일 (*)",
        )
        if not files:
            return
        self._rows = ()
        self.record_button.setEnabled(False)
        self.group_table.setRowCount(0)
        self.report_table.setRowCount(0)
        self.views.setCurrentWidget(self.group_table)
        self.summary.setText("리포트를 읽는 중입니다…")
        self.choose_button.setEnabled(False)
        worker = _ReportWorker(tuple(Path(file) for file in files), self)
        self._worker = worker
        worker.ready.connect(self._show_result)
        worker.failed.connect(self.summary.setText)
        worker.finished.connect(self._finish)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    @Slot(object)
    def _show_result(self, result: CrashTriageResult) -> None:
        self._rows = result.reports
        total = len(self._rows)
        self.summary.setText(
            f"{result.classified_count}/{total}개 분류 · {len(result.buckets)}개 그룹. "
            "같은 그룹은 동일한 원인을 확정하지 않습니다."
        )
        self.group_table.setRowCount(len(result.buckets))
        for index, bucket in enumerate(result.buckets):
            self._show_row(self.group_table, index, (
                bucket.crash_type, bucket.suspected_cwe or "—", str(bucket.count),
                bucket.representative_file or "—", " → ".join(bucket.user_frames) or "—", bucket.signature,
            ))
        self.report_table.setRowCount(total)
        for index, row in enumerate(self._rows):
            self._show_row(self.report_table, index, (row.file_name, _STATUS_LABELS[row.status], row.detail))
        if not result.complete:
            self.views.setCurrentWidget(self.report_table)

    @staticmethod
    def _show_row(table: QTableWidget, index: int, values: tuple[str, ...]) -> None:
        for column, value in enumerate(values):
            item = QTableWidgetItem(value)
            item.setToolTip(f"<qt>{escape(value)}</qt>")
            table.setItem(index, column, item)

    def _selected_report(self) -> CrashReportRow | None:
        if self.is_busy() or self.views.currentWidget() is not self.report_table:
            return None
        index = self.report_table.currentRow()
        if not 0 <= index < len(self._rows):
            return None
        row = self._rows[index]
        return row if row.classification is not None and row.snapshot is not None else None

    @Slot()
    def _update_record_button(self) -> None:
        self.record_button.setEnabled(self._selected_report() is not None)

    @Slot()
    def _finish(self) -> None:
        self._worker = None
        self.choose_button.setEnabled(True)
        self._update_record_button()

    @Slot()
    def _request_record(self) -> None:
        selected = self._selected_report()
        if selected is not None:
            self.record_requested.emit(selected)
