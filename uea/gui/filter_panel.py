"""Left-hand panel: search, presets, evidence tree, findings, platform, type and date filters."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from PySide6.QtCore import QDateTime, QSettings, Qt, QTimer, QTimeZone, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDateTimeEdit,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.gui.filters import TimelineFilter

DATE_FORMAT = "yyyy-MM-dd HH:mm:ss"

# Ready-made presets. Users can save their own (stored in QSettings).
BUILTIN_PRESETS: dict[str, dict] = {
    "Suspicious events only": {"flagged_only": True},
    "Anomalies (off-hours, new USB, log gaps)": {"anomalies_only": True},
    "USB activity": {"text": "usb"},
    "My bookmarks": {"bookmarked_only": True},
    "Windows event logs": {"platforms": ["windows"], "types": ["event_log"]},
    "Phone (SMS and calls)": {"platforms": ["android"], "types": ["sms", "call_log"]},
}


def _to_qdt(dt: datetime) -> QDateTime:
    return QDateTime.fromSecsSinceEpoch(int(dt.timestamp()), QTimeZone.utc())


def _from_qdt(q: QDateTime) -> datetime:
    return datetime.fromtimestamp(q.toSecsSinceEpoch(), tz=timezone.utc)


def _utc_edit() -> QDateTimeEdit:
    e = QDateTimeEdit()
    e.setCalendarPopup(True)
    e.setDisplayFormat(DATE_FORMAT)
    if hasattr(e, "setTimeZone"):          # Qt >= 6.7
        e.setTimeZone(QTimeZone.utc())
    else:                                   # older Qt
        e.setTimeSpec(Qt.TimeSpec.UTC)
    return e


class FilterPanel(QWidget):
    changed = Signal()
    preset_used = Signal(str)   # preset name (for the audit log)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._loading = False
        self.settings = QSettings("UEA", "UnifiedEvidenceAnalyzer")
        lay = QVBoxLayout(self)

        # Search (debounced so typing stays smooth on big timelines)
        lay.addWidget(QLabel("<b>Search</b>"))
        self.search = QLineEdit()
        self.search.setPlaceholderText('Words or "a phrase"…  (Ctrl+F)')
        self.search.setClearButtonEnabled(True)
        self.search.setToolTip("Searches description, path, user, type, evidence and extra "
                               "fields. All words must match. Use quotes for a phrase.")
        lay.addWidget(self.search)
        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(200)
        self._debounce.timeout.connect(self._emit)
        self.search.textChanged.connect(lambda _=None: self._debounce.start())

        # Presets
        box = QGroupBox("Saved filters")
        pl = QVBoxLayout(box)
        self.presets = QComboBox()
        self.presets.setToolTip("Apply a saved set of filters")
        pl.addWidget(self.presets)
        row = QHBoxLayout()
        save = QPushButton("Save current…")
        save.clicked.connect(self._save_preset)
        delete = QPushButton("Delete")
        delete.clicked.connect(self._delete_preset)
        row.addWidget(save)
        row.addWidget(delete)
        pl.addLayout(row)
        self.presets.activated.connect(self._apply_selected_preset)
        lay.addWidget(box)
        self._reload_presets()

        # Findings
        box = QGroupBox("Findings")
        fl = QVBoxLayout(box)
        self.flagged_only = QCheckBox("Flagged only (suspicious events)")
        self.flagged_only.setToolTip("Events matched by the analysis rules (MITRE ATT&CK)")
        self.anomalies_only = QCheckBox("Anomalies only")
        self.anomalies_only.setToolTip("Off-hours or weekend activity, first use of a USB "
                                       "device, log clearing")
        self.bookmarked_only = QCheckBox("★ Bookmarked only")
        for cb in (self.flagged_only, self.anomalies_only, self.bookmarked_only):
            cb.toggled.connect(self._emit)
            fl.addWidget(cb)
        lay.addWidget(box)

        # Evidence tree
        box = QGroupBox("Evidence")
        el = QVBoxLayout(box)
        self.evidence_tree = QTreeWidget()
        self.evidence_tree.setHeaderHidden(True)
        self.evidence_tree.setMinimumHeight(120)
        self.evidence_tree.setToolTip("Untick an evidence item to hide its events")
        self.evidence_tree.itemChanged.connect(self._emit)
        el.addWidget(self.evidence_tree)
        lay.addWidget(box)

        # Platforms
        box = QGroupBox("Platforms")
        pl = QVBoxLayout(box)
        self.platform_checks: dict[SourcePlatform, QCheckBox] = {}
        for p in SourcePlatform:
            cb = QCheckBox(p.value)
            cb.setChecked(True)
            cb.toggled.connect(self._emit)
            self.platform_checks[p] = cb
            pl.addWidget(cb)
        pl.addLayout(self._all_none(self._set_platforms))
        lay.addWidget(box)

        # Artifact types
        box = QGroupBox("Artifact types")
        tl = QVBoxLayout(box)
        self.type_list = QListWidget()
        self.type_list.setMinimumHeight(180)
        self.type_items: dict[ArtifactType, QListWidgetItem] = {}
        for t in ArtifactType:
            item = QListWidgetItem(t.value)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked)
            item.setData(Qt.ItemDataRole.UserRole, t.value)
            self.type_items[t] = item
            self.type_list.addItem(item)
        self.type_list.itemChanged.connect(self._emit)
        tl.addWidget(self.type_list)
        tl.addLayout(self._all_none(self._set_types))
        lay.addWidget(box)

        # Date range
        self.date_box = QGroupBox("Limit by date (UTC)")
        self.date_box.setCheckable(True)
        self.date_box.setChecked(False)
        form = QFormLayout(self.date_box)
        self.date_from = _utc_edit()
        self.date_to = _utc_edit()
        form.addRow("From", self.date_from)
        form.addRow("To", self.date_to)
        self.date_box.toggled.connect(self._emit)
        self.date_from.dateTimeChanged.connect(self._emit)
        self.date_to.dateTimeChanged.connect(self._emit)
        lay.addWidget(self.date_box)

        reset = QPushButton("Reset filters")
        reset.clicked.connect(self.reset)
        lay.addWidget(reset)
        lay.addStretch(1)
        self._data_range: tuple[datetime, datetime] | None = None

    # ------------------------------------------------------------------ helpers
    def _all_none(self, setter) -> QHBoxLayout:
        row = QHBoxLayout()
        for label, value in (("All", True), ("None", False)):
            b = QPushButton(label)
            b.setFlat(True)
            b.clicked.connect(lambda _=False, v=value: setter(v))
            row.addWidget(b)
        row.addStretch(1)
        return row

    def _batch(self, fn) -> None:
        self._loading = True
        try:
            fn()
        finally:
            self._loading = False
        self._emit()

    def _set_platforms(self, checked: bool) -> None:
        self._batch(lambda: [cb.setChecked(checked) for cb in self.platform_checks.values()])

    def _set_types(self, checked: bool) -> None:
        state = Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
        self._batch(lambda: [i.setCheckState(state) for i in self.type_items.values()])

    def _emit(self, *_) -> None:
        if not self._loading:
            self.changed.emit()

    def _evidence_items(self) -> list[QTreeWidgetItem]:
        root = self.evidence_tree.invisibleRootItem()
        return [root.child(i) for i in range(root.childCount())]

    # ------------------------------------------------------------------ presets
    def _user_presets(self) -> dict[str, dict]:
        try:
            return json.loads(self.settings.value("filter_presets", "{}") or "{}")
        except ValueError:
            return {}

    def _reload_presets(self) -> None:
        self.presets.blockSignals(True)
        self.presets.clear()
        self.presets.addItem("— choose a saved filter —", None)
        for name in BUILTIN_PRESETS:
            self.presets.addItem(name, ("builtin", name))
        for name in self._user_presets():
            self.presets.addItem(f"★ {name}", ("user", name))
        self.presets.blockSignals(False)

    def _apply_selected_preset(self, index: int) -> None:
        data = self.presets.itemData(index)
        if not data:
            return
        kind, name = data
        state = BUILTIN_PRESETS[name] if kind == "builtin" else self._user_presets().get(name, {})
        self.apply_state(state)
        self.preset_used.emit(name)

    def _save_preset(self) -> None:
        name, ok = QInputDialog.getText(self, "Save filter", "Name for the current filters:")
        name = name.strip()
        if not ok or not name:
            return
        presets = self._user_presets()
        presets[name] = self.state()
        self.settings.setValue("filter_presets", json.dumps(presets))
        self._reload_presets()
        self.presets.setCurrentIndex(self.presets.findText(f"★ {name}"))

    def _delete_preset(self) -> None:
        data = self.presets.currentData()
        if not data or data[0] != "user":
            QMessageBox.information(self, "Delete filter", "Choose one of your saved (★) "
                                    "filters first. Built-in filters can't be deleted.")
            return
        presets = self._user_presets()
        presets.pop(data[1], None)
        self.settings.setValue("filter_presets", json.dumps(presets))
        self._reload_presets()

    def state(self) -> dict:
        """Current filters as a plain dict (dates are not saved in presets)."""
        f = self.current_filter()
        return {
            "text": f.text,
            "platforms": sorted(p.value for p in f.platforms) if f.platforms is not None else None,
            "types": sorted(t.value for t in f.types) if f.types is not None else None,
            "flagged_only": f.flagged_only,
            "anomalies_only": f.anomalies_only,
            "bookmarked_only": f.bookmarked_only,
        }

    def apply_state(self, state: dict) -> None:
        def apply():
            self.search.setText(state.get("text", ""))
            self.flagged_only.setChecked(bool(state.get("flagged_only")))
            self.anomalies_only.setChecked(bool(state.get("anomalies_only")))
            self.bookmarked_only.setChecked(bool(state.get("bookmarked_only")))
            plats = state.get("platforms")
            for p, cb in self.platform_checks.items():
                cb.setChecked(plats is None or p.value in plats)
            types = state.get("types")
            for t, item in self.type_items.items():
                on = types is None or t.value in types
                item.setCheckState(Qt.CheckState.Checked if on else Qt.CheckState.Unchecked)
            for item in self._evidence_items():
                item.setCheckState(0, Qt.CheckState.Checked)
            self.date_box.setChecked(False)
        self._batch(apply)

    # ------------------------------------------------------------------ public
    def set_available(self, artifacts: list[Artifact], evidence: list[dict] | None = None) -> None:
        """Show counts next to each option, fill the evidence tree, set the date range."""
        pc = Counter(a.source for a in artifacts)
        tc = Counter(a.artifact_type for a in artifacts)
        per_ev: dict[str, Counter] = defaultdict(Counter)
        for a in artifacts:
            per_ev[a.evidence_id][a.source.value] += 1
        paths = {e["evidence_id"]: e.get("path", "") for e in (evidence or [])}

        def apply():
            for p, cb in self.platform_checks.items():
                cb.setText(f"{p.value}  ({pc.get(p, 0)})")
                cb.setEnabled(pc.get(p, 0) > 0 or not artifacts)
            for t, item in self.type_items.items():
                item.setText(f"{t.value}  ({tc.get(t, 0)})")
                item.setHidden(bool(artifacts) and tc.get(t, 0) == 0)
            self.evidence_tree.clear()
            for ev in sorted(set(paths) | set(per_ev)):
                counts = per_ev.get(ev, Counter())
                name = paths.get(ev, "").replace("\\", "/").rsplit("/", 1)[-1]
                top = QTreeWidgetItem([f"{ev}  {name}  ({sum(counts.values())})"])
                top.setData(0, Qt.ItemDataRole.UserRole, ev)
                top.setToolTip(0, paths.get(ev, ev))
                top.setFlags(top.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                top.setCheckState(0, Qt.CheckState.Checked)
                for plat, n in counts.most_common():
                    child = QTreeWidgetItem([f"{plat}: {n} events"])
                    child.setFlags(Qt.ItemFlag.ItemIsEnabled)
                    top.addChild(child)
                self.evidence_tree.addTopLevelItem(top)
            self.evidence_tree.expandAll()
            if artifacts:
                first = min(a.timestamp for a in artifacts)
                last = max(a.timestamp for a in artifacts)
                self._data_range = (first, last)
                self.date_from.setDateTime(_to_qdt(first))
                self.date_to.setDateTime(_to_qdt(last))
        self._batch(apply)

    def focus_search(self) -> None:
        self.search.setFocus()
        self.search.selectAll()

    def set_search(self, text: str) -> None:
        self.search.setText(text)  # the debounce timer applies it

    def set_date_range(self, start: datetime, end: datetime) -> None:
        """Turn on the date filter for [start, end) (used by the histogram)."""
        def apply():
            self.date_from.setDateTime(_to_qdt(start))
            self.date_to.setDateTime(_to_qdt(end - timedelta(seconds=1)))
            self.date_box.setChecked(True)
        self._batch(apply)

    def date_range(self) -> tuple[datetime, datetime] | tuple[None, None]:
        if not self.date_box.isChecked():
            return None, None
        return _from_qdt(self.date_from.dateTime()), _from_qdt(self.date_to.dateTime())

    def reset(self) -> None:
        self.apply_state({})
        self.presets.setCurrentIndex(0)
        if self._data_range:
            self._batch(lambda: (self.date_from.setDateTime(_to_qdt(self._data_range[0])),
                                 self.date_to.setDateTime(_to_qdt(self._data_range[1]))))

    def current_filter(self) -> TimelineFilter:
        plats = {p for p, cb in self.platform_checks.items() if cb.isChecked()}
        types = {t for t, i in self.type_items.items()
                 if i.checkState() == Qt.CheckState.Checked}
        evs = self._evidence_items()
        chosen = {i.data(0, Qt.ItemDataRole.UserRole) for i in evs
                  if i.checkState(0) == Qt.CheckState.Checked}
        start = end = None
        if self.date_box.isChecked():
            start = _from_qdt(self.date_from.dateTime())
            end = _from_qdt(self.date_to.dateTime())
        return TimelineFilter(
            platforms=None if len(plats) == len(SourcePlatform) else plats,
            types=None if len(types) == len(ArtifactType) else types,
            start=start, end=end, text=self.search.text(),
            evidence_ids=None if len(chosen) == len(evs) else chosen,
            flagged_only=self.flagged_only.isChecked(),
            anomalies_only=self.anomalies_only.isChecked(),
            bookmarked_only=self.bookmarked_only.isChecked(),
        )
