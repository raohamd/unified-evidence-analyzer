"""Clickable activity histogram shown above the timeline table."""

from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPalette, QPen
from PySide6.QtWidgets import QSizePolicy, QToolTip, QWidget

from uea.core.artifact import Artifact
from uea.reporting.analysis import Bucket, activity_buckets

NAVY = QColor("#3d6a99")
RED = QColor("#c0392b")


class ActivityHistogram(QWidget):
    """Bars = events per time bucket (red part = flagged). Click a bar to filter to it."""

    range_clicked = Signal(object, object)  # (start, end) as aware datetimes

    def __init__(self, parent=None):
        super().__init__(parent)
        self._buckets: list[Bucket] = []
        self._label = ""
        self._hover = -1
        self._selected: tuple[datetime, datetime] | None = None
        self.setMouseTracking(True)
        self.setMinimumHeight(90)
        self.setMaximumHeight(120)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setToolTip("Events over time. Click a bar to show only that period.")

    def set_artifacts(self, artifacts: list[Artifact], flagged_ids) -> None:
        self._buckets, self._label = activity_buckets(artifacts, flagged_ids, max_buckets=60)
        self._selected = None
        self.update()

    def set_selected(self, start: datetime | None, end: datetime | None) -> None:
        self._selected = (start, end) if start and end else None
        self.update()

    # ------------------------------------------------------------- geometry
    def _plot(self) -> QRectF:
        return QRectF(36, 8, max(1, self.width() - 46), max(1, self.height() - 30))

    def _index_at(self, x: float) -> int:
        p = self._plot()
        if not self._buckets or x < p.left() or x > p.right():
            return -1
        return min(len(self._buckets) - 1, int((x - p.left()) / (p.width() / len(self._buckets))))

    # ------------------------------------------------------------- painting
    def paintEvent(self, _event) -> None:
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        pal = self.palette()
        text = pal.color(QPalette.ColorRole.WindowText)
        grid = QColor(text)
        grid.setAlpha(40)
        p = self._plot()
        if not self._buckets:
            painter.setPen(text)
            painter.drawText(QRectF(self.rect()), Qt.AlignmentFlag.AlignCenter, "No data loaded")
            painter.end()
            return
        peak = max(b.total for b in self._buckets) or 1
        bw = p.width() / len(self._buckets)

        painter.setPen(QPen(grid))
        painter.drawLine(QPointF(p.left(), p.bottom()), QPointF(p.right(), p.bottom()))
        painter.drawLine(QPointF(p.left(), p.top()), QPointF(p.right(), p.top()))
        painter.setPen(text)
        painter.drawText(QRectF(0, p.top() - 6, 30, 14),
                         Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, str(peak))
        painter.drawText(QRectF(0, p.bottom() - 8, 30, 14),
                         Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, "0")

        last_day = None
        for i, b in enumerate(self._buckets):
            x = p.left() + i * bw
            selected = bool(self._selected and b.start <= self._selected[1]
                            and b.end > self._selected[0])
            if selected or i == self._hover:
                hl = QColor(pal.color(QPalette.ColorRole.Highlight))
                hl.setAlpha(70 if selected else 35)
                painter.fillRect(QRectF(x, p.top(), bw, p.height()), hl)
            h_all = p.height() * b.total / peak
            h_flag = p.height() * b.flagged / peak
            w = max(bw - 2, 1)
            painter.fillRect(QRectF(x + 1, p.bottom() - h_all, w, h_all - h_flag), NAVY)
            painter.fillRect(QRectF(x + 1, p.bottom() - h_flag, w, h_flag), RED)
            if b.start.date() != last_day:
                last_day = b.start.date()
                painter.setPen(text)
                painter.drawText(QRectF(x + 2, p.bottom() + 3, 90, 16),
                                 Qt.AlignmentFlag.AlignLeft, b.start.strftime("%d %b %Y"))
        painter.end()

    # ------------------------------------------------------------- mouse
    def mouseMoveEvent(self, event) -> None:
        i = self._index_at(event.position().x())
        if i != self._hover:
            self._hover = i
            self.update()
        if i >= 0:
            b = self._buckets[i]
            QToolTip.showText(event.globalPosition().toPoint(),
                              f"{b.start:%Y-%m-%d %H:%M} – {b.end:%H:%M} UTC\n"
                              f"{b.total} events, {b.flagged} flagged\nClick to filter", self)

    def leaveEvent(self, _event) -> None:
        self._hover = -1
        self.update()

    def mousePressEvent(self, event) -> None:
        i = self._index_at(event.position().x())
        if i >= 0 and event.button() == Qt.MouseButton.LeftButton:
            b = self._buckets[i]
            self.range_clicked.emit(b.start, b.end)
