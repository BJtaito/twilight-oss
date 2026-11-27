from PySide6.QtCore import Qt, Signal, Slot
from PySide6.QtGui import QAction, QKeySequence
from PySide6.QtWidgets import QApplication, QTableWidget


class SymbolTable(QTableWidget):
    """Copy the Name / Value column for the selected visible rows."""

    values_copied = Signal(int)

    def __init__(self, columns: int, *, value_column: int) -> None:
        super().__init__(0, columns)
        self._value_column = value_column
        self.setEditTriggers(self.EditTrigger.NoEditTriggers)
        self.setAlternatingRowColors(True)
        self.setSelectionBehavior(self.SelectionBehavior.SelectRows)
        self.setSelectionMode(self.SelectionMode.ExtendedSelection)

        copy_action = QAction("선택한 값 복사", self)
        copy_action.setShortcuts(QKeySequence.StandardKey.Copy)
        copy_action.setShortcutContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        copy_action.triggered.connect(self._copy_values)
        self.addAction(copy_action)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.ActionsContextMenu)

    @Slot()
    def _copy_values(self) -> None:
        selected = sorted(
            self.selectionModel().selectedRows(self._value_column),
            key=lambda index: index.row(),
        )
        values = [
            item.text()
            for index in selected
            if not self.isRowHidden(index.row())
            and (item := self.item(index.row(), self._value_column)) is not None
        ]
        if values:
            QApplication.clipboard().setText("\n".join(values))
            self.values_copied.emit(len(values))
