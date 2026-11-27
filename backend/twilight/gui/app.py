from __future__ import annotations

import sys


def main() -> int:
    try:
        from PySide6.QtGui import QIcon
        from PySide6.QtWidgets import QApplication

        from twilight.application_identity import locate_application_icon
        from twilight.gui.window import TwilightMainWindow
    except ModuleNotFoundError as exc:
        if exc.name == "PySide6" or (exc.name and exc.name.startswith("PySide6.")):
            print(
                "TWILIGHT GUI에는 PySide6가 필요합니다. "
                "`pip install -e .[gui]`로 GUI 의존성을 설치하세요.",
                file=sys.stderr,
            )
            return 2
        raise

    application = QApplication(sys.argv)
    application.setApplicationName("TWILIGHT")
    application.setApplicationDisplayName("TWILIGHT")
    application.setOrganizationName("TWILIGHT")
    icon_path = locate_application_icon()
    if icon_path is not None:
        icon = QIcon(str(icon_path))
        if not icon.isNull():
            application.setWindowIcon(icon)
    window = TwilightMainWindow()
    window.show()
    return application.exec()


if __name__ == "__main__":
    raise SystemExit(main())
