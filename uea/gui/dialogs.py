"""Small dialogs: report details and background evidence hashing."""

from __future__ import annotations

import hashlib
from pathlib import Path

from PySide6.QtCore import QThread, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLineEdit,
    QPlainTextEdit,
)

from uea.reporting.report import CaseInfo


class ReportDialog(QDialog):
    """Asks for case details before exporting a report."""

    def __init__(self, case: CaseInfo, filtered: int, total: int, fmt: str, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"Export {fmt} report")
        self.setMinimumWidth(460)
        form = QFormLayout(self)
        self.case_number = QLineEdit(case.case_number)
        self.case_name = QLineEdit(case.case_name)
        self.examiner = QLineEdit(case.examiner)
        self.organisation = QLineEdit(case.organisation)
        self.notes = QPlainTextEdit(case.notes)
        self.notes.setFixedHeight(70)
        form.addRow("Case number", self.case_number)
        form.addRow("Case name", self.case_name)
        form.addRow("Examiner", self.examiner)
        form.addRow("Organisation", self.organisation)
        form.addRow("Notes", self.notes)
        self.only_visible = QCheckBox(f"Only the {filtered} artifacts shown by the current "
                                      f"filters (of {total})")
        self.only_visible.setChecked(filtered != total)
        self.only_visible.setEnabled(filtered != total)
        form.addRow("", self.only_visible)
        self.verify = QCheckBox("Re-verify evidence hashes now (re-computes SHA-256; "
                                "slow for large images)")
        self.verify.setChecked(True)
        form.addRow("", self.verify)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                                   | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)

    def case_info(self) -> CaseInfo:
        return CaseInfo(
            case_number=self.case_number.text().strip(),
            case_name=self.case_name.text().strip(),
            examiner=self.examiner.text().strip(),
            organisation=self.organisation.text().strip(),
            notes=self.notes.toPlainText().strip(),
        )


class HashWorker(QThread):
    """Hashes an evidence file (MD5/SHA-1/SHA-256) without freezing the window."""

    progress = Signal(int)          # percent
    done = Signal(dict)             # {"md5":..., "sha1":..., "sha256":...}
    failed = Signal(str)

    CHUNK = 4 * 1024 * 1024

    def __init__(self, path: str | Path, parent=None):
        super().__init__(parent)
        self.path = Path(path)
        self._cancel = False

    def cancel(self) -> None:
        self._cancel = True

    def run(self) -> None:
        try:
            size = self.path.stat().st_size or 1
            hashers = {a: hashlib.new(a) for a in ("md5", "sha1", "sha256")}
            read = 0
            with open(self.path, "rb") as f:   # read-only: evidence is never modified
                while chunk := f.read(self.CHUNK):
                    if self._cancel:
                        self.failed.emit("Cancelled")
                        return
                    for h in hashers.values():
                        h.update(chunk)
                    read += len(chunk)
                    self.progress.emit(min(100, int(read * 100 / size)))
            self.done.emit({a: h.hexdigest() for a, h in hashers.items()})
        except OSError as e:
            self.failed.emit(str(e))
