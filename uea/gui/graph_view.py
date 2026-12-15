"""The "Graph" tab: the relationship graph (accounts - devices - indicators)."""

from __future__ import annotations

from PySide6.QtCore import QByteArray, Qt
from PySide6.QtWidgets import QLabel, QScrollArea

from uea.reporting.graph import Graph, graph_svg

try:
    from PySide6.QtSvgWidgets import QSvgWidget
except ImportError:  # very old / partial PySide6 installs
    QSvgWidget = None


class GraphView(QScrollArea):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWidgetResizable(False)
        self.setAlignment(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop)
        self._empty()

    def _empty(self, text: str = "Load a case to see how accounts, devices and indicators "
                                 "are connected.") -> None:
        label = QLabel(text)
        label.setMargin(20)
        self.setWidget(label)

    def set_graph(self, graph: Graph) -> None:
        svg = graph_svg(graph)
        if not svg:
            self._empty("Nothing to draw yet.")
            return
        if QSvgWidget is None:
            self._empty("This PySide6 install has no SVG support (QtSvgWidgets).")
            return
        w = QSvgWidget()
        w.load(QByteArray(svg.encode("utf-8")))
        w.setFixedSize(w.sizeHint())
        w.setToolTip("Red indicators appear on two or more devices. "
                     "Thicker lines mean more events.")
        self.setWidget(w)
