"""Visual tokens and switchable themes for TWILIGHT's desktop workbench."""

from __future__ import annotations


# Dark palette retained for long reverse-engineering sessions.
APP_BACKGROUND = "#061321"
PANEL_BACKGROUND = "#0a1b2d"
SURFACE_BACKGROUND = "#0d2238"
CODE_BACKGROUND = "#04101c"
TEXT_COLOR = "#dcecff"
MUTED_COLOR = "#8fa9c7"
BORDER_COLOR = "#21415f"
ACCENT_COLOR = "#38bdf8"
SELECTION_COLOR = "#164e63"

# Light is the default because controls and check states remain immediately visible.
LIGHT_APP_BACKGROUND = "#f4f8fc"
LIGHT_PANEL_BACKGROUND = "#ffffff"
LIGHT_SURFACE_BACKGROUND = "#edf5fb"
LIGHT_CODE_BACKGROUND = "#fbfdff"
LIGHT_TEXT_COLOR = "#14283d"
LIGHT_MUTED_COLOR = "#526b82"
LIGHT_BORDER_COLOR = "#a9bfd2"
LIGHT_ACCENT_COLOR = "#0369a1"
LIGHT_SELECTION_COLOR = "#bae6fd"

# Ergonomic starting ratios. Splitters remain user-resizable after startup.
MAIN_SPLITTER_SIZES = (300, 1300)
RESULT_NAVIGATION_SIZES = (205, 1095)
CTF_WORKSPACE_SIZES = (320, 1120)
# Keep Assembly/Bytes usable without an immediate vertical drag.  The previous
# 72/28 split left only a few instruction rows visible on common laptop panels.
CTF_DETAIL_SIZES = (520, 400)


def _build_stylesheet(
    *,
    app: str,
    panel: str,
    surface: str,
    code: str,
    text: str,
    muted: str,
    border: str,
    accent: str,
    selection: str,
    alternate: str,
    code_alternate: str,
    button: str,
    button_hover: str,
    button_pressed: str,
    button_disabled: str,
    disabled_text: str,
    tab: str,
    header: str,
    hover: str,
    splitter: str,
    status: str,
    tooltip: str,
    scrollbar: str,
    jump_panel: str,
    jump_text: str,
) -> str:
    return f"""
QMainWindow#twilightMainWindow,
QWidget#twilightRoot {{
    background-color: {app};
    color: {text};
}}

QWidget {{
    color: {text};
    font-family: "Segoe UI";
    font-size: 10pt;
}}

QLabel#appTitle {{
    color: {accent};
    font-size: 22px;
    font-weight: 700;
    letter-spacing: 1px;
}}

QLabel#appVersionLabel {{
    background-color: {surface};
    border: 1px solid {border};
    border-radius: 4px;
    padding: 2px 6px;
    color: {text};
    font-weight: 600;
}}

QLabel#mutedLabel {{ color: {muted}; }}
QLabel#ctfLocation {{
    background-color: {jump_panel};
    border-left: 3px solid #fb923c;
    padding: 3px 7px;
    color: {jump_text};
}}

QGroupBox {{
    background-color: {panel};
    border: 1px solid {border};
    border-radius: 7px;
    margin-top: 12px;
    padding-top: 8px;
    font-weight: 600;
}}

QGroupBox::title {{
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 5px;
    color: {text};
}}

QLineEdit,
QComboBox,
QSpinBox,
QPlainTextEdit,
QTextEdit,
QTextBrowser,
QTreeWidget,
QTableWidget {{
    background-color: {panel};
    alternate-background-color: {alternate};
    color: {text};
    border: 1px solid {border};
    border-radius: 4px;
    selection-background-color: {selection};
    selection-color: {text};
}}

QPlainTextEdit#codeView,
QTextBrowser#codeView,
QTableWidget#assemblyView,
QTableWidget#linearAssemblyView {{
    background-color: {code};
    alternate-background-color: {code_alternate};
    border-color: {border};
    color: {text};
}}

QLineEdit:focus,
QComboBox:focus,
QPlainTextEdit:focus,
QTextEdit:focus,
QTreeWidget:focus,
QTableWidget:focus {{ border-color: {accent}; }}

QCheckBox {{
    spacing: 8px;
    padding: 3px 2px;
}}
QCheckBox::indicator {{
    width: 16px;
    height: 16px;
    background-color: {panel};
    border: 2px solid {muted};
    border-radius: 4px;
}}
QCheckBox::indicator:hover {{ border-color: {accent}; }}
QCheckBox::indicator:checked {{
    background-color: {accent};
    border: 3px solid {accent};
}}
QCheckBox:checked {{ font-weight: 600; }}
QCheckBox::indicator:disabled {{
    background-color: {button_disabled};
    border-color: {border};
}}
QCheckBox:disabled {{ color: {disabled_text}; }}

QPushButton {{
    background-color: {button};
    color: {text};
    border: 1px solid {border};
    border-radius: 5px;
    padding: 6px 11px;
}}
QPushButton:hover {{
    background-color: {button_hover};
    border-color: {accent};
}}
QPushButton:pressed {{ background-color: {button_pressed}; }}
QPushButton:checked {{
    background-color: {accent};
    border-color: {accent};
    color: #ffffff;
    font-weight: 700;
}}
QPushButton:disabled {{
    background-color: {button_disabled};
    border-color: {border};
    color: {disabled_text};
}}
QPushButton#updateCenterButton {{
    background-color: {accent};
    border-color: {accent};
    color: #ffffff;
    font-weight: 700;
}}
QPushButton#updateCenterButton:hover {{
    border-color: {text};
}}

QTabWidget::pane {{
    border: 1px solid {border};
    background-color: {panel};
    top: -1px;
}}
QTabBar::tab {{
    background-color: {tab};
    color: {muted};
    border: 1px solid {border};
    border-bottom: none;
    padding: 7px 13px;
    margin-right: 2px;
}}
QTabBar::tab:selected {{
    background-color: {surface};
    color: {text};
    border-top: 2px solid {accent};
    font-weight: 600;
}}

QHeaderView::section {{
    background-color: {header};
    color: {text};
    border: none;
    border-right: 1px solid {border};
    border-bottom: 1px solid {border};
    padding: 6px;
    font-weight: 600;
}}
QAbstractItemView::item {{ padding: 3px 5px; }}
QAbstractItemView::item:hover {{ background-color: {hover}; }}

QSplitter::handle {{ background-color: {splitter}; }}
QSplitter::handle:hover {{ background-color: {accent}; }}

QProgressBar {{
    background-color: {panel};
    border: 1px solid {border};
    border-radius: 3px;
    max-height: 6px;
}}
QProgressBar::chunk {{ background-color: {accent}; }}

QStatusBar {{
    background-color: {status};
    color: {muted};
    border-top: 1px solid {border};
}}
QMenu {{
    background-color: {surface};
    color: {text};
    border: 1px solid {border};
}}
QMenu::item:selected {{ background-color: {selection}; }}
QToolTip {{
    background-color: {tooltip};
    color: {text};
    border: 1px solid {accent};
    padding: 4px;
}}

QScrollBar:vertical,
QScrollBar:horizontal {{
    background: {status};
    border: none;
    margin: 0;
}}
QScrollBar::handle:vertical,
QScrollBar::handle:horizontal {{
    background: {scrollbar};
    border-radius: 4px;
    min-height: 24px;
    min-width: 24px;
}}
QScrollBar::handle:hover {{ background: {accent}; }}
QScrollBar::add-line,
QScrollBar::sub-line {{ width: 0; height: 0; }}
"""


DARK_STYLESHEET = _build_stylesheet(
    app=APP_BACKGROUND,
    panel=PANEL_BACKGROUND,
    surface=SURFACE_BACKGROUND,
    code=CODE_BACKGROUND,
    text=TEXT_COLOR,
    muted=MUTED_COLOR,
    border=BORDER_COLOR,
    accent=ACCENT_COLOR,
    selection=SELECTION_COLOR,
    alternate="#0c2034",
    code_alternate="#071827",
    button="#10304a",
    button_hover="#164765",
    button_pressed="#0b293f",
    button_disabled="#0b1b2a",
    disabled_text="#5f7791",
    tab="#0a1a2a",
    header="#102a42",
    hover="#123b56",
    splitter="#28506e",
    status="#071827",
    tooltip="#102a42",
    scrollbar="#3b6685",
    jump_panel="#24170c",
    jump_text="#ffe6cf",
)

LIGHT_STYLESHEET = _build_stylesheet(
    app=LIGHT_APP_BACKGROUND,
    panel=LIGHT_PANEL_BACKGROUND,
    surface=LIGHT_SURFACE_BACKGROUND,
    code=LIGHT_CODE_BACKGROUND,
    text=LIGHT_TEXT_COLOR,
    muted=LIGHT_MUTED_COLOR,
    border=LIGHT_BORDER_COLOR,
    accent=LIGHT_ACCENT_COLOR,
    selection=LIGHT_SELECTION_COLOR,
    alternate="#f1f6fa",
    code_alternate="#f3f8fc",
    button="#e6f1f8",
    button_hover="#d4eaf6",
    button_pressed="#c3ddeb",
    button_disabled="#edf1f4",
    disabled_text="#8a9aaa",
    tab="#e8f0f6",
    header="#dceaf4",
    hover="#dff1fb",
    splitter="#7fa8c3",
    status="#eaf2f8",
    tooltip="#f7fbfe",
    scrollbar="#8eacc0",
    jump_panel="#fff3e6",
    jump_text="#7c2d12",
)

# Compatibility alias and startup default.
TWILIGHT_STYLESHEET = LIGHT_STYLESHEET
