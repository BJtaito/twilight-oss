from pathlib import Path

from PySide6.QtCore import QThread, Signal, Slot
from PySide6.QtWidgets import QFileDialog, QLabel, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget

from twilight.binary_layout import BinaryLayoutError, inspect_binary_layout_isolated
from twilight.local_file import LocalFileError


class _LayoutWorker(QThread):
    output = Signal(str)

    def __init__(self, path: Path, parent: QWidget) -> None:
        super().__init__(parent)
        self.path = path

    def run(self) -> None:
        try:
            # LIEF is native code; a child process keeps a parser crash out of the GUI.
            text = inspect_binary_layout_isolated(self.path).display_text()
        except (BinaryLayoutError, LocalFileError) as exc:
            text = f"파일 구조를 읽지 못했습니다: {exc}"
        self.output.emit(text)


class BinaryLayoutPage(QWidget):
    def __init__(self) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        description = QLabel("ELF·Mach-O 파일(최대 32 MiB)의 헤더, 섹션, 세그먼트를 읽습니다.")
        description.setWordWrap(True)
        layout.addWidget(description)
        self.choose_button = QPushButton("ELF·Mach-O 파일 열기…")
        self.choose_button.clicked.connect(self._choose_file)
        layout.addWidget(self.choose_button)
        self.preview = QPlainTextEdit()
        self.preview.setReadOnly(True)
        layout.addWidget(self.preview, 1)
        self._worker: _LayoutWorker | None = None

    @Slot()
    def _choose_file(self) -> None:
        if self.is_busy():
            return
        path, _ = QFileDialog.getOpenFileName(self, "로컬 ELF·Mach-O 파일", "", "모든 파일 (*)")
        if not path:
            return
        self.preview.setPlainText("파일 구조를 읽는 중입니다…")
        self.choose_button.setEnabled(False)
        self._worker = _LayoutWorker(Path(path), self)
        self._worker.output.connect(self.preview.setPlainText)
        self._worker.finished.connect(self._finish)
        self._worker.finished.connect(self._worker.deleteLater)
        self._worker.start()

    def is_busy(self) -> bool:
        return self._worker is not None

    @Slot()
    def _finish(self) -> None:
        self._worker = None
        self.choose_button.setEnabled(True)
