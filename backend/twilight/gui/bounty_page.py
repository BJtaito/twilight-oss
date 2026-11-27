"""Web tab for bug bounty work: program scope and passive JavaScript review."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Slot
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QFileDialog,
    QHBoxLayout,
    QLineEdit,
    QLabel,
    QListWidget,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from twilight.local_file import LocalFileError
from twilight.web.access_compare import ROW_HEADERS, AccessCompareError, compare_har_accounts, compare_json_shapes
from twilight.web.json_shape import SHAPE_HEADERS
from twilight.web.leak_report import LEAK_HEADERS, LeakReportError, load_leak_report
from twilight.web.api_changes import API_CHANGE_HEADERS, ApiChangeError, load_api_changes
from twilight.web.asset_inventory import AssetInventoryError, load_asset_inventory
from twilight.web.recon_import import ReconImportError, convert_recon_files, write_recon_inventory
from twilight.web.js_analysis import (
    MAX_INPUT_FILES,
    JsAnalysisError,
    analyze_js_sources,
    har_scope_report,
    load_js_sources,
)
from twilight.web.scope import BountyScope, ScopeError

SCOPE_PLACEHOLDER = (
    "# 프로그램 페이지의 범위를 한 줄에 하나씩 적습니다.\n"
    "example.com\n*.example.com\napi.example.com/v2/\n!admin.example.com\n"
)


def _table(headers: list[str]) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.horizontalHeader().setStretchLastSection(True)
    return table


def _fill(table: QTableWidget, rows: list[tuple[str, ...]]) -> None:
    table.setRowCount(0)
    for values in rows:
        row = table.rowCount()
        table.insertRow(row)
        for column, value in enumerate(values):
            table.setItem(row, column, QTableWidgetItem(value))
    table.resizeColumnsToContents()


class BountyPage(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self._files: list[Path] = []
        self._recon_conversion = None
        layout = QVBoxLayout(self)
        intro = QLabel(
            "프로그램 범위를 적어 두면 URL 분석·Site Map·플러그인 요청을 범위 안으로 제한합니다. JS 분석은 "
            "저장한 .js 파일이나 HAR의 JavaScript 응답만 읽으며 요청을 보내지 않습니다."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._scope_panel())
        splitter.addWidget(self._analysis_panel())
        splitter.setStretchFactor(1, 2)
        layout.addWidget(splitter, 1)

    # --- Scope -----------------------------------------------------------

    def _scope_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.addWidget(QLabel("범위 규칙"))
        self.scope_input = QPlainTextEdit()
        self.scope_input.setPlaceholderText(SCOPE_PLACEHOLDER)
        layout.addWidget(self.scope_input, 1)
        buttons = QHBoxLayout()
        load = QPushButton("불러오기…")
        load.clicked.connect(self._load_scope)
        buttons.addWidget(load)
        save = QPushButton("저장…")
        save.clicked.connect(self._save_scope)
        buttons.addWidget(save)
        buttons.addStretch(1)
        layout.addLayout(buttons)
        self.enforce_scope = QCheckBox("URL 분석에 이 범위를 강제")
        # Off by default so ordinary URL analysis is unaffected; writing rules
        # turns it on unless the user has chosen otherwise.
        self._enforce_chosen = False
        self.enforce_scope.clicked.connect(self._remember_enforce_choice)
        self.enforce_scope.toggled.connect(self._validate_scope)
        layout.addWidget(self.enforce_scope)
        self.url_check_input = QPlainTextEdit()
        self.url_check_input.setPlaceholderText("확인할 URL (한 줄에 하나)")
        self.url_check_input.setMaximumHeight(80)
        layout.addWidget(self.url_check_input)
        self.url_check_button = QPushButton("URL 범위 확인")
        self.url_check_button.clicked.connect(self._check_urls)
        layout.addWidget(self.url_check_button)
        self.scope_status = QLabel("")
        self.scope_status.setTextFormat(Qt.TextFormat.PlainText)
        self.scope_status.setWordWrap(True)
        layout.addWidget(self.scope_status)
        self.scope_input.textChanged.connect(self._scope_text_changed)
        self._validate_scope()
        return panel

    def scope(self) -> BountyScope | None:
        """The scope written in the editor, or None when it is empty."""
        if not self.scope_input.toPlainText().strip():
            return None
        return BountyScope.from_text(self.scope_input.toPlainText())

    def scope_file_for_analysis(self, workspace: Path) -> Path | None:
        """Write the enforced scope where the analysis can read it, or None.

        Raises ScopeError when enforcement is on but the rules are invalid, so
        an analysis never starts with a scope the user did not intend.
        """
        if not self.enforce_scope.isChecked():
            return None
        if not self.scope_input.toPlainText().strip():
            raise ScopeError("범위 강제가 켜져 있지만 범위 규칙이 비어 있습니다. 규칙을 적거나 강제를 끄세요.")
        self.scope()  # validate before writing
        path = Path(workspace) / "scope" / "active-scope.txt"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.scope_input.toPlainText(), encoding="utf-8")
        return path

    @Slot()
    def _remember_enforce_choice(self) -> None:
        self._enforce_chosen = True

    @Slot()
    def _scope_text_changed(self) -> None:
        # Only new rules switch enforcement on; toggling the box never does.
        if not self._enforce_chosen and self.scope_input.toPlainText().strip():
            self.enforce_scope.setChecked(True)
        self._validate_scope()

    @Slot()
    def _validate_scope(self) -> None:
        try:
            scope = self.scope()
        except ScopeError as exc:
            self.scope_status.setText(f"범위 규칙 오류: {exc}")
            return
        if scope is None:
            self.scope_status.setText(
                "범위가 비어 있습니다. 범위 강제를 켠 채로는 URL 분석을 시작하지 않습니다."
                if self.enforce_scope.isChecked() else "범위 강제가 꺼져 있어 요청을 제한하지 않습니다."
            )
        else:
            included = sum(not rule.exclude for rule in scope.rules)
            self.scope_status.setText(f"포함 규칙 {included}개, 제외 규칙 {len(scope.rules) - included}개")

    @Slot()
    def _load_scope(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "범위 파일", "", "Scope (*.txt);;모든 파일 (*)")
        if not path:
            return
        try:
            scope = BountyScope.load(Path(path))
        except (ScopeError, LocalFileError) as exc:
            self.scope_status.setText(f"범위 파일을 읽지 못했습니다: {exc}")
            return
        self.scope_input.setPlainText("\n".join(rule.text for rule in scope.rules) + "\n")

    @Slot()
    def _save_scope(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "범위 저장", "scope.txt", "Scope (*.txt)")
        if path:
            Path(path).write_text(self.scope_input.toPlainText(), encoding="utf-8")

    @Slot()
    def _check_urls(self) -> None:
        try:
            scope = self.scope()
        except ScopeError as exc:
            self.scope_status.setText(f"범위 규칙 오류: {exc}")
            return
        if scope is None:
            self.scope_status.setText("먼저 범위 규칙을 적으세요.")
            return
        lines = []
        for url in (line.strip() for line in self.url_check_input.toPlainText().splitlines()):
            if url:
                decision = scope.check(url)
                lines.append(f"{'IN ' if decision.allowed else 'OUT'}  {url}  ({decision.reason})")
        self.scope_status.setText("\n".join(lines) or "확인할 URL을 적으세요.")

    # --- JavaScript and HAR ----------------------------------------------

    def _analysis_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.addWidget(QLabel(f".js·.har 파일 (최대 {MAX_INPUT_FILES}개)"))
        self.file_list = QListWidget()
        self.file_list.setMaximumHeight(90)
        layout.addWidget(self.file_list)
        buttons = QHBoxLayout()
        add = QPushButton("파일 추가…")
        add.clicked.connect(self._add_files)
        buttons.addWidget(add)
        clear = QPushButton("비우기")
        clear.clicked.connect(lambda: self.set_files([]))
        buttons.addWidget(clear)
        self.analyze_button = QPushButton("JS 분석")
        self.analyze_button.clicked.connect(self._analyze)
        buttons.addWidget(self.analyze_button)
        self.har_scope_button = QPushButton("HAR 범위 점검")
        self.har_scope_button.clicked.connect(self._check_har_scope)
        buttons.addWidget(self.har_scope_button)
        buttons.addStretch(1)
        layout.addLayout(buttons)
        compare = QHBoxLayout()
        self._account_hars: dict[str, Path | None] = {"A": None, "B": None}
        self.account_labels: dict[str, QLabel] = {}
        for account in ("A", "B"):
            choose = QPushButton(f"계정 {account} HAR…")
            choose.clicked.connect(lambda _checked=False, name=account: self._choose_account_har(name))
            compare.addWidget(choose)
            label = QLabel("-")
            label.setTextFormat(Qt.TextFormat.PlainText)
            self.account_labels[account] = label
            compare.addWidget(label)
        self.compare_button = QPushButton("권한 비교")
        self.compare_button.clicked.connect(self._compare_accounts)
        compare.addWidget(self.compare_button)
        self.copy_rows_button = QPushButton("선택 행 복사")
        self.copy_rows_button.clicked.connect(self._copy_access_rows)
        compare.addWidget(self.copy_rows_button)
        json_row = QHBoxLayout()
        json_row.addWidget(QLabel("A 항목 #"))
        self.a_entry_input = QLineEdit()
        self.a_entry_input.setPlaceholderText("기본: 첫 2xx")
        json_row.addWidget(self.a_entry_input)
        json_row.addWidget(QLabel("B 항목 #"))
        self.b_entry_input = QLineEdit()
        self.b_entry_input.setPlaceholderText("기본: 첫 2xx")
        json_row.addWidget(self.b_entry_input)
        self.json_diff_button = QPushButton("선택 행 JSON 구조 비교")
        self.json_diff_button.clicked.connect(self._compare_json_shape)
        json_row.addWidget(self.json_diff_button)
        self.copy_json_button = QPushButton("JSON 차이 복사")
        self.copy_json_button.clicked.connect(lambda: self._copy_rows(self.json_table, SHAPE_HEADERS))
        json_row.addWidget(self.copy_json_button)
        json_row.addStretch(1)
        self.leak_button = QPushButton("제출용 사본 점검 (gitleaks 리포트)…")
        self.leak_button.clicked.connect(self._choose_leak_report)
        json_row.addWidget(self.leak_button)
        self.api_changes_button = QPushButton("API 명세 변경 (oasdiff 결과)…")
        self.api_changes_button.clicked.connect(self._choose_api_changes)
        json_row.addWidget(self.api_changes_button)
        compare.addStretch(1)
        layout.addLayout(compare)
        layout.addLayout(json_row)
        self.analysis_status = QLabel("")
        self.analysis_status.setTextFormat(Qt.TextFormat.PlainText)
        self.analysis_status.setWordWrap(True)
        layout.addWidget(self.analysis_status)
        self.result_tabs = QTabWidget()
        self.endpoint_table = _table(["엔드포인트", "범위", "출처"])
        self.secret_table = _table(["종류", "값(가림)", "지문", "출처", "설명"])
        self.source_map_table = _table(["소스맵"])
        self.har_scope_table = _table(["호스트", "범위", "요청 수"])
        self.result_tabs.addTab(self.endpoint_table, "엔드포인트")
        self.result_tabs.addTab(self.secret_table, "비밀 후보")
        self.result_tabs.addTab(self.source_map_table, "소스맵")
        self.access_table = _table(list(ROW_HEADERS))
        self.access_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.result_tabs.addTab(self.har_scope_table, "HAR 범위")
        self.result_tabs.addTab(self.access_table, "권한 비교")
        self.json_table = _table(list(SHAPE_HEADERS))
        self.json_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.result_tabs.addTab(self.json_table, "JSON 구조")
        self.leak_table = _table(list(LEAK_HEADERS))
        self.result_tabs.addTab(self.leak_table, "누출 점검")
        self.api_changes_table = _table(list(API_CHANGE_HEADERS))
        self.api_changes_table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.result_tabs.addTab(self.api_changes_table, "API 변경")
        self.result_tabs.addTab(self._asset_inventory_panel(), "자산 목록")
        layout.addWidget(self.result_tabs, 1)
        return panel

    def _asset_inventory_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        hint = QLabel(
            "이미 비식별화한 JSON 목록을 불러오거나, 직접 실행한 정찰 결과를 asset#번호 목록으로 변환합니다. "
            "변환할 때 원본 호스트·URL은 판정에만 쓰고 남기지 않으므로, 번호를 원래 자산으로 되돌릴 수 없습니다."
        )
        hint.setWordWrap(True)
        layout.addWidget(hint)
        buttons = QHBoxLayout()
        self.asset_inventory_button = QPushButton("비식별 목록 가져오기…")
        self.asset_inventory_button.clicked.connect(self._choose_asset_inventory)
        self.recon_import_button = QPushButton("정찰 결과 변환…")
        self.recon_import_button.setToolTip(
            "직접 실행한 subfinder·httpx·naabu 결과나 호스트·URL 목록을 읽어 asset#번호로 바꿉니다. "
            "원본 값은 남기지 않으며, 범위를 강제하면 범위 밖 행은 버립니다."
        )
        self.recon_import_button.clicked.connect(self._choose_recon_files)
        self.recon_save_button = QPushButton("비식별 목록 저장…")
        self.recon_save_button.setEnabled(False)
        self.recon_save_button.clicked.connect(self._save_recon_inventory)
        for button in (self.asset_inventory_button, self.recon_import_button, self.recon_save_button):
            buttons.addWidget(button)
        buttons.addStretch(1)
        layout.addLayout(buttons)
        self.asset_inventory_status = QLabel("가져온 목록이 없습니다.")
        self.asset_inventory_status.setTextFormat(Qt.TextFormat.PlainText)
        self.asset_inventory_status.setWordWrap(True)
        layout.addWidget(self.asset_inventory_status)
        self.asset_inventory_table = _table(["자산", "유형", "등장 횟수"])
        layout.addWidget(self.asset_inventory_table, 1)
        return panel

    def set_files(self, paths: list[Path]) -> None:
        self._files = list(dict.fromkeys(paths))[:MAX_INPUT_FILES]
        self.file_list.clear()
        self.file_list.addItems([str(path) for path in self._files])

    @Slot()
    def _add_files(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(
            self, "JavaScript·HAR 파일", "", "JavaScript·HAR (*.js *.mjs *.har);;모든 파일 (*)",
        )
        if files:
            self.set_files([*self._files, *(Path(file) for file in files)])

    def _scope_or_report(self) -> tuple[bool, BountyScope | None]:
        try:
            return True, self.scope()
        except ScopeError as exc:
            self.analysis_status.setText(f"범위 규칙 오류: {exc}")
            return False, None

    @Slot()
    def _analyze(self) -> None:
        valid, scope = self._scope_or_report()
        if not valid:
            return
        if not self._files:
            self.analysis_status.setText("분석할 .js 또는 .har 파일을 추가하세요.")
            return
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            result = analyze_js_sources(load_js_sources(self._files), scope=scope)
        except JsAnalysisError as exc:
            self.analysis_status.setText(f"분석하지 못했습니다: {exc}")
            return
        finally:
            QApplication.restoreOverrideCursor()
        scope_label = {True: "범위 안", False: "범위 밖", None: "-"}
        _fill(self.endpoint_table, [
            (item.absolute or item.value, scope_label[item.in_scope], item.source) for item in result.endpoints
        ])
        _fill(self.secret_table, [
            (item.kind, item.masked, item.fingerprint, item.source, item.description) for item in result.secrets
        ])
        _fill(self.source_map_table, [(item,) for item in result.source_maps])
        self.analysis_status.setText(
            f"스크립트 {len(result.sources)}개 · 엔드포인트 {len(result.endpoints)}개 · 비밀 후보 "
            f"{len(result.secrets)}개 · 소스맵 {len(result.source_maps)}개. 단서일 뿐이니 범위 안에서 직접 확인하세요."
            + (" 결과 한도에 도달했습니다." if result.truncated else "")
        )
        self.result_tabs.setCurrentWidget(self.secret_table if result.secrets else self.endpoint_table)

    @Slot()
    def _check_har_scope(self) -> None:
        valid, scope = self._scope_or_report()
        if not valid:
            return
        hars = [path for path in self._files if path.suffix.lower() == ".har"]
        if scope is None or not hars:
            self.analysis_status.setText("범위 규칙과 .har 파일이 필요합니다.")
            return
        rows, outside = [], 0
        try:
            for path in hars:
                report = har_scope_report(path, scope)
                outside += report["out_of_scope_requests"]
                rows += [(row["host"], "범위 안" if row["in_scope"] else "범위 밖", str(row["requests"]))
                         for row in report["hosts"]]
        except (JsAnalysisError, LocalFileError) as exc:
            self.analysis_status.setText(f"HAR을 읽지 못했습니다: {exc}")
            return
        _fill(self.har_scope_table, rows)
        self.result_tabs.setCurrentWidget(self.har_scope_table)
        self.analysis_status.setText(f"범위 밖 요청 {outside}개" if outside else "모든 요청이 범위 안입니다.")

    def set_account_har(self, account: str, path: Path | None) -> None:
        self._account_hars[account] = path
        self.account_labels[account].setText(path.name if path else "-")

    @Slot()
    def _choose_account_har(self, account: str) -> None:
        path, _ = QFileDialog.getOpenFileName(self, f"계정 {account}로 기록한 HAR", "", "HAR (*.har)")
        if path:
            self.set_account_har(account, Path(path))

    @Slot()
    def _compare_accounts(self) -> None:
        valid, scope = self._scope_or_report()
        if not valid:
            return
        a, b = self._account_hars["A"], self._account_hars["B"]
        if a is None or b is None:
            self.analysis_status.setText("계정 A와 B의 HAR을 각각 고르세요.")
            return
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            result = compare_har_accounts(a, b, scope=scope)
        except (AccessCompareError, LocalFileError) as exc:
            self.analysis_status.setText(f"비교하지 못했습니다: {exc}")
            return
        finally:
            QApplication.restoreOverrideCursor()
        rows = [item.row() for item in result.endpoints]
        _fill(self.access_table, rows)
        self.result_tabs.setCurrentWidget(self.access_table)
        self.analysis_status.setText(
            f"엔드포인트 {len(result.endpoints)}개를 나란히 놓았습니다. 표시는 HAR에서 관찰된 사실이며 권한 문제를 "
            "확정하지 않습니다. ID 값은 id#지문으로만, 원래 요청은 #항목 번호로 찾을 수 있습니다."
        )

    @Slot()
    def _copy_access_rows(self) -> None:
        self._copy_rows(self.access_table, ROW_HEADERS)

    def _copy_rows(self, table: QTableWidget, headers) -> None:
        rows = sorted({index.row() for index in table.selectedIndexes()})
        if not rows:
            self.analysis_status.setText("복사할 행을 선택하세요.")
            return
        lines = ["\t".join(headers)]
        for row in rows:
            lines.append("\t".join(
                table.item(row, column).text() if table.item(row, column) else ""
                for column in range(table.columnCount())
            ))
        QApplication.clipboard().setText("\n".join(lines))
        self.analysis_status.setText(f"{len(rows)}개 행을 복사했습니다.")

    @Slot()
    def _compare_json_shape(self) -> None:
        valid, scope = self._scope_or_report()
        if not valid:
            return
        rows = sorted({index.row() for index in self.access_table.selectedIndexes()})
        a, b = self._account_hars["A"], self._account_hars["B"]
        if len(rows) != 1 or a is None or b is None:
            self.analysis_status.setText("권한 비교 표에서 행 하나를 고르세요.")
            return
        method, origin, path = (self.access_table.item(rows[0], column).text() for column in (1, 2, 3))
        entries = []
        for field in (self.a_entry_input, self.b_entry_input):
            text = field.text().strip().lstrip("#")
            if text and not text.isdigit():
                self.analysis_status.setText("항목 번호는 숫자로 적으세요.")
                return
            entries.append(int(text) if text else None)
        try:
            result = compare_json_shapes(
                a, b, origin=origin, method=method, path=path, a_entry=entries[0], b_entry=entries[1], scope=scope,
            )
        except (AccessCompareError, LocalFileError) as exc:
            self.analysis_status.setText(f"비교하지 못했습니다: {exc}")
            return
        _fill(self.json_table, [item.row() for item in result.rows])
        self.result_tabs.setCurrentWidget(self.json_table)
        missing = [side for side, ok in (("A", result.a_json), ("B", result.b_json)) if not ok]
        self.analysis_status.setText(
            f"A #{result.a_entry}(상태 {result.a_status})와 B #{result.b_entry}(상태 {result.b_status})의 "
            f"JSON 구조를 비교했습니다. 차이 {len(result.rows)}개."
            + (f" {', '.join(missing)} 응답은 JSON이 아닙니다." if missing else "")
            + " 값은 비교 결과에 넣지 않습니다."
        )

    @Slot()
    def _choose_leak_report(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "gitleaks JSON 리포트", "", "JSON (*.json)")
        if path:
            self.show_leak_report(Path(path))

    def show_leak_report(self, path: Path) -> None:
        try:
            report = load_leak_report(path)
        except (LeakReportError, LocalFileError) as exc:
            self.analysis_status.setText(f"리포트를 읽지 못했습니다: {exc}")
            return
        _fill(self.leak_table, [item.row() for item in report.findings])
        self.result_tabs.setCurrentWidget(self.leak_table)
        self.analysis_status.setText(
            "gitleaks가 누출 의심 항목을 찾지 못했습니다. 규칙에 없는 값은 직접 한 번 더 확인하세요."
            if report.clean else
            f"누출 의심 {len(report.findings)}건 ({', '.join(f'{rule} {count}' for rule, count in report.rules)}). "
            "값은 가져오지 않았으니 표의 파일·줄에서 확인하고 제출 전에 지우세요."
        )

    @Slot()
    def _choose_api_changes(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "oasdiff JSON changelog", "", "JSON (*.json)")
        if path:
            self.show_api_changes(Path(path))

    def show_api_changes(self, path: Path) -> None:
        try:
            report = load_api_changes(path)
        except (ApiChangeError, LocalFileError) as exc:
            self.analysis_status.setText(f"oasdiff 결과를 읽지 못했습니다: {exc}")
            return
        _fill(self.api_changes_table, [item.row() for item in report.changes])
        self.result_tabs.setCurrentWidget(self.api_changes_table)
        security = sum(item.security for item in report.changes)
        self.analysis_status.setText(
            f"명세 변경 {len(report.changes)}건"
            + (f", 그중 보안 요구 변경 {security}건(맨 위)" if security else "")
            + ". 명세에 적힌 변경이며 실제 동작은 직접 확인하세요."
        )

    @Slot()
    def _choose_asset_inventory(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "비식별 자산 목록", "", "JSON (*.json)")
        if path:
            self.show_asset_inventory(Path(path))

    def show_asset_inventory(self, path: Path) -> None:
        self._recon_conversion = None
        self.recon_save_button.setEnabled(False)
        try:
            inventory = load_asset_inventory(path)
        except AssetInventoryError as exc:
            self.asset_inventory_table.setRowCount(0)
            self.asset_inventory_status.setText(f"목록을 읽지 못했습니다: {exc}")
            return
        self._show_inventory(inventory)

    def _show_inventory(self, inventory, prefix: str = "") -> None:
        _fill(self.asset_inventory_table, [asset.row() for asset in inventory.assets])
        counts = ", ".join(f"{kind} {count}개" for kind, count in inventory.by_type().items())
        self.asset_inventory_status.setText(
            prefix
            + f"입력 {inventory.input_rows}행 · 고유 자산 {inventory.unique_assets}개 · "
            f"중복 {inventory.duplicate_rows}행\n유형별 고유 자산: {counts}"
        )

    @Slot()
    def _choose_recon_files(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(
            self, "정찰 결과 (JSONL·텍스트)", "", "정찰 결과 (*.json *.jsonl *.txt);;모든 파일 (*)",
        )
        if files:
            self.convert_recon(list(map(Path, files)))

    def convert_recon(self, paths: list[Path]) -> None:
        self._recon_conversion = None
        self.recon_save_button.setEnabled(False)
        scope = None
        if self.enforce_scope.isChecked():
            try:
                scope = self.scope()
            except ScopeError as exc:
                self.asset_inventory_table.setRowCount(0)
                self.asset_inventory_status.setText(f"범위 규칙 오류: {exc}")
                return
            if scope is None:
                self.asset_inventory_table.setRowCount(0)
                self.asset_inventory_status.setText("범위를 강제하려면 범위 규칙을 적으세요.")
                return
        try:
            conversion = convert_recon_files(paths, scope=scope)
        except ReconImportError as exc:
            self.asset_inventory_table.setRowCount(0)
            self.asset_inventory_status.setText(f"정찰 결과를 변환하지 못했습니다: {exc}")
            return
        scope_note = (
            f"범위 밖 {conversion.out_of_scope}행 제외" if conversion.scope_enforced else "범위 강제 안 함"
        )
        self._recon_conversion = conversion
        self.recon_save_button.setEnabled(bool(conversion.labels))
        self._show_inventory(
            conversion.inventory,
            f"정찰 결과 {conversion.files}개 파일 · {conversion.lines_read}줄 읽음 · "
            f"빈 줄·주석 {conversion.blank_lines}줄 · {scope_note}\n",
        )

    @Slot()
    def _save_recon_inventory(self) -> None:
        conversion = self._recon_conversion
        if conversion is None:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "비식별 목록 저장", "inventory.json", "JSON (*.json)",
            options=QFileDialog.Option.DontConfirmOverwrite,
        )
        if not path:
            return
        try:
            write_recon_inventory(conversion, Path(path))
        except ReconImportError as exc:
            self.asset_inventory_status.setText(f"저장하지 못했습니다: {exc}")
            return
        self.asset_inventory_status.setText(
            self.asset_inventory_status.text().split("\n저장했습니다")[0] + "\n저장했습니다. 원본 값은 들어 있지 않습니다."
        )
