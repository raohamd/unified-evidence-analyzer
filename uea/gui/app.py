"""Start the GUI: ``python -m uea`` (or ``python -m uea --sample``)."""

from __future__ import annotations

import sys


def run(case_path: str | None = None, sample: bool = False) -> int:
    from PySide6.QtWidgets import QApplication

    from uea.gui.main_window import APP_NAME, MainWindow

    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setApplicationName(APP_NAME)
    app.setStyle("Fusion")
    _soften_alternate_rows(app)
    win = MainWindow()
    if case_path:
        win.open_case_path(case_path)
    elif sample:
        win.load_sample()
    win.show()
    return app.exec()


def _soften_alternate_rows(app) -> None:
    """Fusion's dark palette uses a loud blue for alternate rows; use a subtle shade instead."""
    from PySide6.QtGui import QPalette

    pal = app.palette()
    base = pal.color(QPalette.ColorRole.Base)
    alt = base.lighter(125) if base.lightness() < 128 else base.darker(104)
    pal.setColor(QPalette.ColorRole.AlternateBase, alt)
    app.setPalette(pal)
