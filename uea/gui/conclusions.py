"""The "Conclusions" tab: the examiner writes their findings and opinion for the report."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from uea.reporting.notes import SECTIONS, CaseNotes


class ConclusionsEditor(QScrollArea):
    saved = Signal(int)  # number of sections with text

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWidgetResizable(True)
        self.notes: CaseNotes | None = None
        self.examiner: str | None = None
        self._dirty = False

        inner = QWidget()
        lay = QVBoxLayout(inner)
        intro = QLabel("Write your conclusions here. They are printed in section 2 of the "
                       "report. Keep facts (what the evidence shows) separate from opinion.")
        intro.setWordWrap(True)
        lay.addWidget(intro)
        self.boxes: dict[str, QPlainTextEdit] = {}
        for key, heading, hint in SECTIONS:
            lay.addWidget(QLabel(f"<b>{heading}</b>"))
            box = QPlainTextEdit()
            box.setPlaceholderText(hint)
            box.setMinimumHeight(70)
            box.textChanged.connect(self._changed)
            lay.addWidget(box)
            self.boxes[key] = box
        row = QHBoxLayout()
        self.status = QLabel()
        self.save_btn = QPushButton("Save conclusions")
        self.save_btn.clicked.connect(self.save)
        row.addWidget(self.status, 1)
        row.addWidget(self.save_btn)
        lay.addLayout(row)
        self.setWidget(inner)
        self.set_store(None)

    def set_store(self, notes: CaseNotes | None, examiner: str | None = None) -> None:
        self.notes, self.examiner = notes, examiner
        for key, box in self.boxes.items():
            box.blockSignals(True)
            box.setPlainText(notes.get(key) if notes else "")
            box.blockSignals(False)
            box.setEnabled(notes is not None)
        self.save_btn.setEnabled(notes is not None)
        self._dirty = False
        self.status.setText("" if notes else "Open a case to write conclusions.")

    @property
    def dirty(self) -> bool:
        return self._dirty

    def _changed(self) -> None:
        self._dirty = True
        self.status.setText("Unsaved changes")

    def save(self) -> None:
        if self.notes is None:
            return
        for key, box in self.boxes.items():
            self.notes.set(key, box.toPlainText(), self.examiner)
        self._dirty = False
        filled = sum(bool(b.toPlainText().strip()) for b in self.boxes.values())
        self.status.setText(f"Saved ({filled} of {len(self.boxes)} sections filled)")
        self.saved.emit(filled)
