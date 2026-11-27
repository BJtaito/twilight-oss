"""Fuzzing Workspace tab that writes a harness and a dictionary as text.

Nothing here compiles or runs code: the analyst builds and fuzzes the output
in an isolated environment of their own.
"""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Slot
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from twilight.fuzz_dictionary import (
    MAX_TOKEN_SOURCE_FILES,
    FuzzDictionaryError,
    compose_dictionary,
    preset_names,
)
from twilight.harness_gen import (
    ENGINES,
    INPUT_ADAPTERS,
    HarnessArtifacts,
    HarnessError,
    HarnessSpec,
    build_instructions,
    generate_harness,
    parse_fdp_fields,
    write_harness_files,
)

_SANITIZERS = ("address", "undefined", "leak", "memory")
_ADAPTER_LABELS = {
    "bytes": "bytes — f(data, size)",
    "cstring": "cstring — NUL로 끝나는 문자열",
    "file": "file — 임시 파일 경로",
    "fdp": "fdp — FuzzedDataProvider (C++)",
}


def _code_view() -> QPlainTextEdit:
    view = QPlainTextEdit()
    view.setReadOnly(True)
    view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
    view.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
    return view


class FuzzAuthoringPage(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self._artifacts: HarnessArtifacts | None = None
        self._dictionary = ""
        self._token_files: list[Path] = []
        layout = QVBoxLayout(self)
        intro = QLabel(
            "하네스·빌드 명령과 딕셔너리를 텍스트로 만듭니다. Twilight는 컴파일하거나 실행하지 않으며, "
            "결과는 직접 준비한 격리 환경에서 사용합니다."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)
        views = QTabWidget()
        views.addTab(self._harness_panel(), "하네스")
        views.addTab(self._dictionary_panel(), "딕셔너리")
        layout.addWidget(views, 1)

    # --- Harness ---------------------------------------------------------

    def _harness_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        form = QFormLayout()
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("parse_header")
        form.addRow("대상 함수", self.target_input)
        self.headers_input = QLineEdit()
        self.headers_input.setPlaceholderText("parser.h, util.h")
        form.addRow("헤더", self.headers_input)
        self.adapter_input = QComboBox()
        for adapter in INPUT_ADAPTERS:
            self.adapter_input.addItem(_ADAPTER_LABELS.get(adapter, adapter), adapter)
        self.adapter_input.currentIndexChanged.connect(self._sync_adapter)
        form.addRow("입력 전달", self.adapter_input)
        self.fdp_input = QLineEdit()
        self.fdp_input.setPlaceholderText("int:size, bytes:payload")
        form.addRow("FDP 필드", self.fdp_input)
        self.language_input = QComboBox()
        self.language_input.addItem("C", "c")
        self.language_input.addItem("C++", "cpp")
        form.addRow("언어", self.language_input)
        self.engine_input = QComboBox()
        for engine in ENGINES:
            self.engine_input.addItem(engine, engine)
        form.addRow("엔진", self.engine_input)
        sanitizers = QHBoxLayout()
        self.sanitizer_boxes: dict[str, QCheckBox] = {}
        for name in _SANITIZERS:
            box = QCheckBox(name)
            box.setChecked(name in ("address", "undefined"))
            self.sanitizer_boxes[name] = box
            sanitizers.addWidget(box)
        sanitizers.addStretch(1)
        form.addRow("새니타이저", sanitizers)
        layout.addLayout(form)
        actions = QHBoxLayout()
        self.generate_button = QPushButton("하네스 만들기")
        self.generate_button.clicked.connect(self._generate_harness)
        actions.addWidget(self.generate_button)
        self.save_harness_button = QPushButton("폴더에 저장…")
        self.save_harness_button.setEnabled(False)
        self.save_harness_button.clicked.connect(self._save_harness)
        actions.addWidget(self.save_harness_button)
        actions.addStretch(1)
        layout.addLayout(actions)
        self.harness_status = QLabel("")
        self.harness_status.setTextFormat(Qt.TextFormat.PlainText)
        self.harness_status.setWordWrap(True)
        layout.addWidget(self.harness_status)
        self.harness_preview = _code_view()
        layout.addWidget(self.harness_preview, 1)
        self._sync_adapter()
        return panel

    @Slot()
    def _sync_adapter(self) -> None:
        fdp = self.adapter_input.currentData() == "fdp"
        self.fdp_input.setEnabled(fdp)
        if fdp:
            self.language_input.setCurrentIndex(self.language_input.findData("cpp"))
        self.language_input.setEnabled(not fdp)

    def harness_spec(self) -> HarnessSpec:
        headers = tuple(item.strip() for item in self.headers_input.text().split(",") if item.strip())
        adapter = self.adapter_input.currentData()
        fields = (
            parse_fdp_fields([item for item in self.fdp_input.text().split(",") if item.strip()])
            if adapter == "fdp" else ()
        )
        return HarnessSpec(
            target_function=self.target_input.text().strip(),
            headers=headers,
            input_adapter=adapter,
            language=self.language_input.currentData(),
            engine=self.engine_input.currentData(),
            sanitizers=tuple(name for name, box in self.sanitizer_boxes.items() if box.isChecked()),
            fdp_fields=fields,
        )

    @Slot()
    def _generate_harness(self) -> None:
        try:
            artifacts = generate_harness(self.harness_spec())
        except HarnessError as exc:
            self._artifacts = None
            self.save_harness_button.setEnabled(False)
            self.harness_preview.clear()
            self.harness_status.setText(f"하네스를 만들 수 없습니다: {exc}")
            return
        self._artifacts = artifacts
        self.save_harness_button.setEnabled(True)
        self.harness_status.setText(
            f"{artifacts.harness_filename}와 BUILD.txt를 저장할 수 있습니다. 실행 대상의 소스나 오브젝트를 "
            "빌드 명령의 your_target.c 자리에 넣으세요."
        )
        self.harness_preview.setPlainText(
            f"// {artifacts.harness_filename}\n{artifacts.harness_source}\n{build_instructions(artifacts)}"
        )

    @Slot()
    def _save_harness(self) -> None:
        if self._artifacts is None:
            return
        directory = QFileDialog.getExistingDirectory(self, "하네스를 저장할 폴더")
        if not directory:
            return
        try:
            harness, instructions = write_harness_files(self._artifacts, Path(directory))
        except (HarnessError, OSError) as exc:
            QMessageBox.warning(self, "하네스 저장 실패", str(exc))
            return
        self.harness_status.setText(f"저장했습니다: {harness} · {instructions}")

    # --- Dictionary ------------------------------------------------------

    def _dictionary_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        columns = QHBoxLayout()
        presets = QVBoxLayout()
        presets.addWidget(QLabel("AFL++ 포맷 딕셔너리"))
        self.preset_list = QListWidget()
        for name in preset_names():
            item = QListWidgetItem(name)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Unchecked)
            self.preset_list.addItem(item)
        presets.addWidget(self.preset_list, 1)
        columns.addLayout(presets, 1)
        sources = QVBoxLayout()
        sources.addWidget(QLabel(f"문자열을 뽑을 파일 (최대 {MAX_TOKEN_SOURCE_FILES}개)"))
        self.token_file_list = QListWidget()
        sources.addWidget(self.token_file_list, 1)
        file_actions = QHBoxLayout()
        add_files = QPushButton("파일 추가…")
        add_files.clicked.connect(self._add_token_files)
        file_actions.addWidget(add_files)
        clear_files = QPushButton("비우기")
        clear_files.clicked.connect(self._clear_token_files)
        file_actions.addWidget(clear_files)
        file_actions.addStretch(1)
        sources.addLayout(file_actions)
        sources.addWidget(QLabel("직접 넣을 토큰 (한 줄에 하나)"))
        self.token_input = QPlainTextEdit()
        self.token_input.setMaximumHeight(90)
        sources.addWidget(self.token_input)
        columns.addLayout(sources, 2)
        layout.addLayout(columns, 1)
        actions = QHBoxLayout()
        self.dictionary_button = QPushButton("딕셔너리 만들기")
        self.dictionary_button.clicked.connect(self._generate_dictionary)
        actions.addWidget(self.dictionary_button)
        self.save_dictionary_button = QPushButton("파일로 저장…")
        self.save_dictionary_button.setEnabled(False)
        self.save_dictionary_button.clicked.connect(self._save_dictionary)
        actions.addWidget(self.save_dictionary_button)
        actions.addStretch(1)
        layout.addLayout(actions)
        self.dictionary_status = QLabel("")
        self.dictionary_status.setTextFormat(Qt.TextFormat.PlainText)
        self.dictionary_status.setWordWrap(True)
        layout.addWidget(self.dictionary_status)
        self.dictionary_preview = _code_view()
        layout.addWidget(self.dictionary_preview, 1)
        return panel

    def selected_presets(self) -> list[str]:
        return [
            self.preset_list.item(index).text()
            for index in range(self.preset_list.count())
            if self.preset_list.item(index).checkState() == Qt.CheckState.Checked
        ]

    def set_token_files(self, paths: list[Path]) -> None:
        self._token_files = list(dict.fromkeys(paths))[:MAX_TOKEN_SOURCE_FILES]
        self.token_file_list.clear()
        self.token_file_list.addItems([str(path) for path in self._token_files])

    @Slot()
    def _add_token_files(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(self, "문자열을 뽑을 샘플·대상 파일")
        if files:
            self.set_token_files([*self._token_files, *(Path(file) for file in files)])

    @Slot()
    def _clear_token_files(self) -> None:
        self.set_token_files([])

    @Slot()
    def _generate_dictionary(self) -> None:
        tokens = [line for line in self.token_input.toPlainText().splitlines() if line.strip()]
        try:
            text = compose_dictionary(
                presets=self.selected_presets(), token_files=self._token_files, tokens=tokens,
            )
        except FuzzDictionaryError as exc:
            self._dictionary = ""
            self.save_dictionary_button.setEnabled(False)
            self.dictionary_preview.clear()
            self.dictionary_status.setText(f"딕셔너리를 만들 수 없습니다: {exc}")
            return
        self._dictionary = text
        entries = sum(1 for line in text.splitlines() if line and not line.startswith("#"))
        self.save_dictionary_button.setEnabled(True)
        self.dictionary_status.setText(f"{entries}개 항목. libFuzzer는 -dict=, AFL++는 -x로 지정합니다.")
        self.dictionary_preview.setPlainText(text)

    @Slot()
    def _save_dictionary(self) -> None:
        if not self._dictionary:
            return
        path, _ = QFileDialog.getSaveFileName(self, "딕셔너리 저장", "twilight.dict", "Dictionary (*.dict)")
        if not path:
            return
        try:
            # The dialog has already confirmed any replacement with the user.
            Path(path).write_text(self._dictionary, encoding="utf-8", newline="\n")
        except OSError as exc:
            QMessageBox.warning(self, "딕셔너리 저장 실패", str(exc))
            return
        self.dictionary_status.setText(f"저장했습니다: {path}")
