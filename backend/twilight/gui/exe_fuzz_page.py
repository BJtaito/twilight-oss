"""Fuzzing Workspace tab that prepares WinAFL/Jackalope runs for a Windows binary.

It ranks file-input functions from the loaded analysis and writes command lines
(and a DLL loader harness) as text. Nothing is started from here.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, Slot
from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from twilight.binary_fuzz import (
    ARCHITECTURES,
    CALL_CONVENTIONS,
    ENGINES,
    EXPORT_INPUTS,
    ExeFuzzError,
    ExeFuzzPlan,
    ExeFuzzSpec,
    InputCandidate,
    find_input_candidates,
    generate_exe_fuzz_plan,
    parse_rva,
    write_exe_fuzz_plan,
)

# (functions, image_base, module file name) for the analysis on screen, or None.
CandidateSource = Callable[[], "tuple[Any, int, str] | None"]


class ExeFuzzPage(QWidget):
    def __init__(self, candidate_source: CandidateSource | None = None) -> None:
        super().__init__()
        self._candidate_source = candidate_source
        self._candidates: tuple[InputCandidate, ...] = ()
        self._plan: ExeFuzzPlan | None = None
        layout = QVBoxLayout(self)
        intro = QLabel(
            "소스 없는 Windows EXE·DLL을 WinAFL 또는 Jackalope로 퍼징할 준비를 합니다. 명령과 하네스를 "
            "텍스트로만 만들며, 실행은 허가된 대상으로 직접 준비한 격리 VM에서 합니다."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)

        candidates = QHBoxLayout()
        self.find_button = QPushButton("현재 분석에서 파일 입력 함수 찾기")
        self.find_button.clicked.connect(self._find_candidates)
        candidates.addWidget(self.find_button)
        self.candidate_status = QLabel("")
        self.candidate_status.setTextFormat(Qt.TextFormat.PlainText)
        candidates.addWidget(self.candidate_status, 1)
        layout.addLayout(candidates)
        self.candidate_table = QTableWidget(0, 4)
        self.candidate_table.setHorizontalHeaderLabels(["RVA", "함수", "API", "근거"])
        self.candidate_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.candidate_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.candidate_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.candidate_table.horizontalHeader().setStretchLastSection(True)
        self.candidate_table.itemSelectionChanged.connect(self._use_selected_candidate)
        self.candidate_table.setMaximumHeight(170)
        layout.addWidget(self.candidate_table)

        form = QFormLayout()
        self.mode_input = QComboBox()
        self.mode_input.addItem("EXE·DLL 안의 함수를 직접", "direct")
        self.mode_input.addItem("DLL export를 부르는 하네스 만들기", "dll-harness")
        self.mode_input.currentIndexChanged.connect(self._sync_mode)
        form.addRow("방식", self.mode_input)
        self.module_input = QLineEdit()
        self.module_input.setPlaceholderText("viewer.exe")
        form.addRow("대상 모듈", self.module_input)
        self.offset_input = QLineEdit()
        self.offset_input.setPlaceholderText("0x1270 (RVA) 또는 비우고 아래 이름 입력")
        form.addRow("대상 함수 RVA", self.offset_input)
        self.method_input = QLineEdit()
        self.method_input.setPlaceholderText("export 또는 심볼 이름")
        form.addRow("대상 함수 이름", self.method_input)
        self.dll_input = QLineEdit()
        self.dll_input.setPlaceholderText("imgcodec.dll")
        form.addRow("DLL", self.dll_input)
        self.export_input = QLineEdit()
        self.export_input.setPlaceholderText("DecodeImage")
        form.addRow("Export", self.export_input)
        self.export_kind_input = QComboBox()
        self.export_kind_input.addItem("파일 경로를 넘김", "path")
        self.export_kind_input.addItem("파일 내용(버퍼, 크기)을 넘김", "buffer")
        form.addRow("Export 입력", self.export_kind_input)
        self.engine_input = QComboBox()
        for engine in ENGINES:
            self.engine_input.addItem(engine, engine)
        form.addRow("엔진", self.engine_input)
        self.arch_input = QComboBox()
        for architecture in ARCHITECTURES:
            self.arch_input.addItem(architecture, architecture)
        self.arch_input.currentIndexChanged.connect(self._sync_mode)
        form.addRow("아키텍처", self.arch_input)
        self.nargs_input = QSpinBox()
        self.nargs_input.setRange(1, 16)
        form.addRow("인자 개수", self.nargs_input)
        self.convention_input = QComboBox()
        self.convention_input.addItem("기본값", None)
        for convention in CALL_CONVENTIONS:
            self.convention_input.addItem(convention, convention)
        form.addRow("호출 규약 (x86)", self.convention_input)
        self.coverage_input = QLineEdit()
        self.coverage_input.setPlaceholderText("비우면 대상 모듈(하네스 모드는 DLL)")
        form.addRow("커버리지 모듈", self.coverage_input)
        self.arguments_input = QLineEdit("@@")
        form.addRow("실행 인자", self.arguments_input)
        layout.addLayout(form)

        actions = QHBoxLayout()
        self.generate_button = QPushButton("명령 만들기")
        self.generate_button.clicked.connect(self._generate)
        actions.addWidget(self.generate_button)
        self.save_button = QPushButton("폴더에 저장…")
        self.save_button.setEnabled(False)
        self.save_button.clicked.connect(self._save)
        actions.addWidget(self.save_button)
        actions.addStretch(1)
        layout.addLayout(actions)
        self.status = QLabel("")
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.preview = QPlainTextEdit()
        self.preview.setReadOnly(True)
        self.preview.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.preview.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        layout.addWidget(self.preview, 1)
        self._sync_mode()

    @Slot()
    def _sync_mode(self) -> None:
        harness = self.mode_input.currentData() == "dll-harness"
        for widget in (self.offset_input, self.method_input, self.nargs_input, self.arguments_input):
            widget.setEnabled(not harness)
        for widget in (self.dll_input, self.export_input, self.export_kind_input):
            widget.setEnabled(harness)
        self.convention_input.setEnabled(not harness and self.arch_input.currentData() == "x86")

    @Slot()
    def _find_candidates(self) -> None:
        source = self._candidate_source() if self._candidate_source else None
        if source is None:
            self.candidate_status.setText("먼저 Windows EXE·DLL을 분석해 리버싱 결과를 불러오세요.")
            return
        functions, image_base, module = source
        try:
            self._candidates = find_input_candidates(functions, image_base=image_base)
        except ExeFuzzError as exc:
            self.candidate_status.setText(str(exc))
            return
        if module:
            self.module_input.setText(module)
        self.candidate_table.setRowCount(0)
        for item in self._candidates:
            row = self.candidate_table.rowCount()
            self.candidate_table.insertRow(row)
            for column, value in enumerate((
                f"0x{item.rva:x}", item.name, ", ".join(item.apis), "; ".join(item.reasons),
            )):
                self.candidate_table.setItem(row, column, QTableWidgetItem(value))
        self.candidate_table.resizeColumnsToContents()
        self.candidate_status.setText(
            f"후보 {len(self._candidates)}개. 실제 파서는 이 함수가 부르는 함수일 수 있으니 리버싱으로 확인하세요."
            if self._candidates else "파일 열기·읽기 API를 직접 부르는 함수가 없습니다."
        )

    @Slot()
    def _use_selected_candidate(self) -> None:
        rows = self.candidate_table.selectionModel().selectedRows()
        if not rows or rows[0].row() >= len(self._candidates):
            return
        candidate = self._candidates[rows[0].row()]
        self.mode_input.setCurrentIndex(self.mode_input.findData("direct"))
        self.offset_input.setText(f"0x{candidate.rva:x}")
        self.method_input.clear()

    def spec(self) -> ExeFuzzSpec:
        harness = self.mode_input.currentData() == "dll-harness"
        coverage = tuple(item.strip() for item in self.coverage_input.text().split(",") if item.strip())
        offset_text = self.offset_input.text().strip()
        common = dict(
            target_module=self.module_input.text().strip(),
            engine=self.engine_input.currentData(),
            architecture=self.arch_input.currentData(),
            coverage_modules=coverage,
        )
        if harness:
            return ExeFuzzSpec(
                **common,
                dll=self.dll_input.text().strip(),
                dll_export=self.export_input.text().strip(),
                export_input=self.export_kind_input.currentData(),
            )
        return ExeFuzzSpec(
            **common,
            target_offset=parse_rva(offset_text) if offset_text else None,
            target_method=self.method_input.text().strip() or None,
            nargs=self.nargs_input.value(),
            call_convention=self.convention_input.currentData() if self.convention_input.isEnabled() else None,
            target_arguments=tuple(self.arguments_input.text().split()) or ("@@",),
        )

    @Slot()
    def _generate(self) -> None:
        try:
            plan = generate_exe_fuzz_plan(self.spec())
        except ExeFuzzError as exc:
            self._plan = None
            self.save_button.setEnabled(False)
            self.preview.clear()
            self.status.setText(f"명령을 만들 수 없습니다: {exc}")
            return
        self._plan = plan
        self.save_button.setEnabled(True)
        harness = f"// {plan.harness_filename}\n{plan.harness_source}\n" if plan.harness_source else ""
        self.preview.setPlainText(harness + plan.instructions())
        self.status.setText("1번 확인 명령으로 대상 함수에 도달하는지 먼저 본 뒤 2번으로 퍼징하세요.")

    @Slot()
    def _save(self) -> None:
        if self._plan is None:
            return
        directory = QFileDialog.getExistingDirectory(self, "퍼징 계획을 저장할 폴더")
        if not directory:
            return
        try:
            written = write_exe_fuzz_plan(self._plan, Path(directory))
        except (ExeFuzzError, OSError) as exc:
            QMessageBox.warning(self, "저장 실패", str(exc))
            return
        self.status.setText("저장했습니다: " + " · ".join(str(path) for path in written))
