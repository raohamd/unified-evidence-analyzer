"""Qt table model + sort/filter proxy for the unified timeline."""

from __future__ import annotations

from datetime import timezone, tzinfo

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QColor, QFont, QGuiApplication, QPalette

from uea.core.artifact import Artifact
from uea.gui.filters import TimelineFilter, search_text
from uea.reporting.analysis import CATEGORY_COLORS, Finding, categories, classify
from uea.reporting.intel import WorkHours, detect_anomalies, short_label

# Same colours as the HTML report.
PLATFORM_COLORS = {
    "windows": "#1f6feb", "linux": "#b35900", "macos": "#6e40c9",
    "android": "#1a7f37", "browser": "#bf3989", "unknown": "#57606a",
}
FLAG_BG = QColor(155, 28, 28, 45)        # translucent: works in light and dark mode
BOOKMARK_BG = QColor(212, 160, 23, 70)
ANOMALY_FG = QColor("#c27c0e")

COLUMNS = ["Time", "Flags", "Anomalies", "Platform", "Type", "Description", "User",
           "Timestamp meaning", "Evidence", "Source path"]
(COL_TIME, COL_FLAGS, COL_ANOM, COL_PLATFORM, COL_TYPE, COL_DESC, COL_USER, COL_MEANING,
 COL_EVIDENCE, COL_PATH) = range(len(COLUMNS))

SORT_ROLE = Qt.ItemDataRole.UserRole + 1
ARTIFACT_ROLE = Qt.ItemDataRole.UserRole + 2


def tz_label(tz: tzinfo | None) -> str:
    if tz is None or tz == timezone.utc:
        return "UTC"
    off = tz.utcoffset(None)
    if off is None:
        return "local"
    mins = int(off.total_seconds() // 60)
    sign = "+" if mins >= 0 else "-"
    return f"UTC{sign}{abs(mins) // 60:02d}:{abs(mins) % 60:02d}"


def _readable(hex_color: str) -> QColor:
    """Category colours are dark; make them lighter when the app uses a dark theme."""
    c = QColor(hex_color)
    base = QGuiApplication.palette().color(QPalette.ColorRole.Base)
    return c.lighter(230) if base.lightness() < 128 else c


class TimelineModel(QAbstractTableModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._rows: list[Artifact] = []
        self._hay: list[str] = []
        self._findings: list[list[Finding]] = []
        self._anomalies: list[list[str]] = []
        self._bookmarks: dict[str, dict] = {}
        self._tz: tzinfo = timezone.utc
        self._bold = QFont()
        self._bold.setBold(True)

    # data ------------------------------------------------------------------
    def set_artifacts(self, artifacts: list[Artifact], bookmarks: dict | None = None,
                      work_hours: WorkHours | None = None,
                      findings: list[list[Finding]] | None = None) -> None:
        """``findings`` (one list per artifact) can be passed if already computed,
        e.g. by the background loader, so big cases are not classified twice."""
        self.beginResetModel()
        self._rows = list(artifacts)
        self._hay = [search_text(a) for a in self._rows]
        if findings is None or len(findings) != len(self._rows):
            findings = [classify(a) for a in self._rows]
        self._findings = list(findings)
        odd = detect_anomalies(self._rows, work_hours)
        self._anomalies = [odd.get(a.artifact_id, []) for a in self._rows]
        self._bookmarks = dict(bookmarks or {})
        self.endResetModel()

    def set_bookmarks(self, bookmarks: dict) -> None:
        self._bookmarks = dict(bookmarks)
        self._refresh()

    def set_display_tz(self, tz: tzinfo) -> None:
        """Show times in this time zone (filters and reports stay in UTC)."""
        self._tz = tz
        self.headerDataChanged.emit(Qt.Orientation.Horizontal, COL_TIME, COL_TIME)
        self._refresh()

    def _refresh(self) -> None:
        if self._rows:
            self.dataChanged.emit(self.index(0, 0),
                                  self.index(len(self._rows) - 1, len(COLUMNS) - 1))

    def artifact(self, row: int) -> Artifact:
        return self._rows[row]

    def haystack(self, row: int) -> str:
        return self._hay[row]

    def findings(self, row: int) -> list[Finding]:
        return self._findings[row]

    def anomalies(self, row: int) -> list[str]:
        return self._anomalies[row]

    def bookmark(self, row: int) -> dict | None:
        return self._bookmarks.get(self._rows[row].artifact_id)

    def bookmarks(self) -> dict:
        return dict(self._bookmarks)

    def all_artifacts(self) -> list[Artifact]:
        return list(self._rows)

    def row_of(self, artifact_id: str) -> int:
        for i, a in enumerate(self._rows):
            if a.artifact_id == artifact_id:
                return i
        return -1

    def flagged_ids(self) -> set[str]:
        return {a.artifact_id for a, f in zip(self._rows, self._findings, strict=True) if f}

    def anomalous_ids(self) -> set[str]:
        return {a.artifact_id for a, n in zip(self._rows, self._anomalies, strict=True) if n}

    def _cell(self, row: int, col: int) -> str:
        a = self._rows[row]
        if col == COL_TIME:
            return a.timestamp.astimezone(self._tz).strftime("%Y-%m-%d %H:%M:%S")
        if col == COL_FLAGS:
            star = "★ " if a.artifact_id in self._bookmarks else ""
            return star + ", ".join(categories(self._findings[row]))
        if col == COL_ANOM:
            return ", ".join(dict.fromkeys(short_label(n) for n in self._anomalies[row]))
        return {
            COL_PLATFORM: a.source.value, COL_TYPE: a.artifact_type.value,
            COL_DESC: a.description, COL_USER: a.user or "",
            COL_MEANING: a.timestamp_desc or "", COL_EVIDENCE: a.evidence_id,
            COL_PATH: a.source_path or "",
        }.get(col, "")

    # Qt API ---------------------------------------------------------------
    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: B008
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: B008
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            if section == COL_TIME:
                return f"Time ({tz_label(self._tz)})"
            return COLUMNS[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        row, col = index.row(), index.column()
        a = self._rows[row]
        if role == Qt.ItemDataRole.DisplayRole:
            return self._cell(row, col)
        if role == SORT_ROLE:
            # ISO strings sort correctly because every timestamp is UTC.
            return a.timestamp.isoformat() if col == COL_TIME else self._cell(row, col).lower()
        if role == ARTIFACT_ROLE:
            return a
        if role == Qt.ItemDataRole.ToolTipRole:
            if col == COL_FLAGS:
                lines = [(f"{f.category}: {f.technique} {f.technique_name} ({f.tactic})"
                          if f.technique else f.category)
                         + (f" – {f.rule}" if f.rule else "") for f in self._findings[row]]
                bm = self._bookmarks.get(a.artifact_id)
                if bm:
                    lines.append(f"★ Note: {bm['note'] or '(none)'}")
                return "\n".join(lines) or None
            if col == COL_ANOM:
                return "\n".join(self._anomalies[row]) or None
            if col == COL_TIME:
                return a.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
            if col in (COL_DESC, COL_PATH):
                return self._cell(row, col)
        if role == Qt.ItemDataRole.BackgroundRole:
            if a.artifact_id in self._bookmarks:
                return BOOKMARK_BG
            if self._findings[row]:
                return FLAG_BG
        if role == Qt.ItemDataRole.ForegroundRole:
            if col == COL_PLATFORM:
                return QColor(PLATFORM_COLORS.get(a.source.value, "#57606a"))
            if col == COL_FLAGS and self._findings[row]:
                return _readable(CATEGORY_COLORS.get(self._findings[row][0].category, "#9b1c1c"))
            if col == COL_ANOM:
                return ANOMALY_FG
        if role == Qt.ItemDataRole.FontRole and col in (COL_PLATFORM, COL_FLAGS, COL_ANOM):
            return self._bold
        return None


class TimelineProxy(QSortFilterProxyModel):
    """Applies a ``TimelineFilter`` and sorts by the raw values (not display text)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._filter = TimelineFilter()
        self.setSortRole(SORT_ROLE)
        self.setDynamicSortFilter(True)

    @property
    def timeline_filter(self) -> TimelineFilter:
        return self._filter

    def set_filter(self, f: TimelineFilter) -> None:
        # Qt 6.10+ replaces invalidateFilter() with begin/endFilterChange();
        # keep the old call for team members on an older PySide6.
        if hasattr(self, "beginFilterChange") and hasattr(self, "endFilterChange"):
            self.beginFilterChange()
            self._filter = f
            self.endFilterChange()
        else:
            self._filter = f
            self.invalidateFilter()

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:
        if self._filter.is_empty:
            return True
        m: TimelineModel = self.sourceModel()
        return self._filter.matches(m.artifact(source_row), m.haystack(source_row),
                                    flagged=bool(m.findings(source_row)),
                                    bookmarked=m.bookmark(source_row) is not None,
                                    anomalous=bool(m.anomalies(source_row)))

    def visible_artifacts(self) -> list[Artifact]:
        """Artifacts currently shown, in the current sort order (used for export)."""
        m: TimelineModel = self.sourceModel()
        return [m.artifact(self.mapToSource(self.index(r, 0)).row())
                for r in range(self.rowCount())]
