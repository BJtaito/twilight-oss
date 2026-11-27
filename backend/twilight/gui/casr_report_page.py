from pathlib import Path

from PySide6.QtCore import Slot
from PySide6.QtWidgets import QFileDialog, QLabel, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget

from twilight.casr_report import CasrReportError, load_casr_report
from twilight.local_file import LocalFileError


class CasrReportPage(QWidget):
    def __init__(self) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        description = QLabel("이미 생성된 CASR 리포트(최대 2 MiB)를 읽어 프로그램, 오류 유형과 스택을 표시합니다.")
        description.setWordWrap(True)
        layout.addWidget(description)
        self.choose_button = QPushButton("CASR 리포트 열기…")
        self.choose_button.clicked.connect(self._choose_report)
        layout.addWidget(self.choose_button)
        self.preview = QPlainTextEdit()
        self.preview.setReadOnly(True)
        self.preview.setPlaceholderText("읽을 로컬 .casrep 파일을 선택하세요.")
        layout.addWidget(self.preview, 1)

    @Slot()
    def _choose_report(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "기존 CASR 리포트", "", "CASR (*.casrep *.json);;모든 파일 (*)")
        if not path:
            return
        try:
            result = load_casr_report(Path(path))
        except (CasrReportError, LocalFileError) as exc:
            self.preview.setPlainText(f"리포트를 읽지 못했습니다: {exc}")
        else:
            self.preview.setPlainText(result.display_text())
