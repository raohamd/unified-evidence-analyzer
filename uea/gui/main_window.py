"""Main window: case handling, timeline, histogram, bookmarks, analysis tools and export.

Slow work (opening a big case, importing a timeline, YARA scans, loading hash sets) runs
in a background thread with a progress dialog, so the window never freezes.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from PySide6.QtCore import QSettings, Qt, QUrl
from PySide6.QtGui import QAction, QDesktopServices, QGuiApplication, QKeySequence
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFileDialog,
    QHeaderView,
    QInputDialog,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QProgressDialog,
    QScrollArea,
    QSplitter,
    QTableView,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QTextBrowser,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from uea import __version__
from uea.core.artifact import Artifact
from uea.core.case_db import CaseDB, EvidenceRecord, utcnow
from uea.core.evidence import EvidenceError, detect_kind, open_evidence
from uea.gui.conclusions import ConclusionsEditor
from uea.gui.dialogs import HashWorker, ReportDialog
from uea.gui.filter_panel import FilterPanel
from uea.gui.graph_view import GraphView
from uea.gui.histogram import ActivityHistogram
from uea.gui.sample_data import SAMPLE_CASE, populate_case_db
from uea.gui.timeline_model import COL_TIME, PLATFORM_COLORS, TimelineModel, TimelineProxy
from uea.gui.workers import LoadedCase, TaskWorker, analyse, load_case_job
from uea.importers.case_import import next_evidence_id, register_import
from uea.importers.timeline_csv import import_timeline_csv
from uea.reporting import sigma, yara_scan
from uea.reporting.analysis import CATEGORY_COLORS, Finding, classify
from uea.reporting.audit import AuditLog
from uea.reporting.bookmarks import BookmarkStore, add_demo_bookmarks
from uea.reporting.export import write_csv, write_json
from uea.reporting.graph import build_graph
from uea.reporting.hashsets import KNOWN_BAD, KNOWN_GOOD, HashSetStore, read_hash_file
from uea.reporting.intel import IOC, EntityIndex, WorkHours, extract_iocs, write_iocs_csv
from uea.reporting.notes import CaseNotes, add_demo_notes
from uea.reporting.report import CaseInfo, build_report, write_html, write_pdf

APP_NAME = "Unified Evidence Analyzer"

# Time zones offered in the "Show times in" box (filters and reports always use UTC).
DISPLAY_ZONES = [
    ("UTC", timezone.utc),
    ("This computer's time", datetime.now().astimezone().tzinfo),
    ("Pakistan (UTC+05:00)", timezone(timedelta(hours=5))),
]


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.db: CaseDB | None = None
        self.bookmarks: BookmarkStore | None = None
        self.audit: AuditLog | None = None
        self.entity_index: EntityIndex | None = None
        self.notes: CaseNotes | None = None
        self.hashsets: HashSetStore | None = None
        self._task: TaskWorker | None = None
        self._iocs: list[IOC] = []
        self.work_hours = WorkHours()
        self.case_path: str | None = None
        self.case_info = CaseInfo()
        self.settings = QSettings("UEA", "UnifiedEvidenceAnalyzer")
        self._hash_worker: HashWorker | None = None

        for folder in self.settings.value("sigma_dirs", []) or []:
            if Path(folder).is_dir():
                sigma.load_rules_dir(folder)

        self.resize(1450, 900)
        self._build_actions()
        self._build_ui()
        self._restore_layout()
        self._update_title()
        self._update_actions()

    # ================================================================== UI
    def _build_actions(self) -> None:
        def act(text, slot, shortcut=None, tip=None):
            a = QAction(text, self)
            if shortcut:
                a.setShortcut(QKeySequence(shortcut))
            if tip:
                a.setStatusTip(tip)
                a.setToolTip(tip)
            a.triggered.connect(slot)
            return a

        self.act_new = act("New case…", self.new_case, QKeySequence.StandardKey.New,
                           "Create a new case database")
        self.act_open = act("Open case…", self.open_case, QKeySequence.StandardKey.Open,
                            "Open an existing case database (.db)")
        self.act_sample = act("Load sample data", self.load_sample,
                              tip="Load a fake case to try the timeline and reports")
        self.act_add_ev = act("Add evidence…", self.add_evidence, "Ctrl+E",
                              "Register an image/backup and hash it (MD5, SHA-1, SHA-256)")
        self.act_parse = act("Run parsers", self.run_parsers, "Ctrl+R",
                             "Run all parsers on the case evidence")
        self.act_import = act("Import timeline…", self.import_timeline, "Ctrl+I",
                              "Import a CSV timeline from Plaso or KAPE "
                              "(EvtxECmd, MFTECmd, PECmd)")
        self.act_hashset = act("Load hash set…", self.load_hash_set,
                               tip="Load known-good (e.g. NSRL) or known-bad hashes")
        self.act_yara = act("YARA scan folder…", self.run_yara_scan,
                            tip="Scan exported files or a mounted image with YARA rules")
        self.act_sigma = act("Load Sigma rules…", self.load_sigma_rules,
                             tip="Add a folder of Sigma .yml rules to the analysis")
        self.act_hide_good = act("Hide known-good files", self._apply_filter,
                                 tip="Hide events whose file hash is in a known-good set")
        self.act_hide_good.setCheckable(True)
        self.act_html = act("Export HTML report…", lambda: self.export_report("HTML"),
                            "Ctrl+Shift+H", "Write the case report as HTML")
        self.act_pdf = act("Export PDF report…", lambda: self.export_report("PDF"),
                           "Ctrl+Shift+P", "Write the case report as PDF")
        self.act_docx = act("Export Word report…", lambda: self.export_report("DOCX"),
                            "Ctrl+Shift+W", "Write the case report as an editable Word file")
        self.act_csv = act("Export CSV…", lambda: self.export_data("CSV"),
                           tip="Export the timeline as CSV (Excel, Timesketch)")
        self.act_json = act("Export JSON…", lambda: self.export_data("JSON"),
                            tip="Export the timeline as JSON")
        self.act_iocs = act("Export IOCs (CSV)…", self.export_iocs,
                            tip="Export indicators of compromise for a SOC / threat-intel team")
        self.act_find = act("Search", self.filters_focus, QKeySequence.StandardKey.Find,
                            "Jump to the search box (Ctrl+F)")
        self.act_bookmark = act("★ Bookmark…", self.bookmark_selected, "Ctrl+B",
                                "Bookmark the selected event and add a note (Ctrl+B)")
        self.act_unbookmark = act("Remove bookmark", self.remove_bookmark_selected)
        self.act_copy = act("Copy row", self.copy_selected, QKeySequence.StandardKey.Copy,
                            "Copy the selected event as text")
        self.act_quit = act("Quit", self.close, QKeySequence.StandardKey.Quit)
        self.act_about = act("About", self.about)

        mb = self.menuBar()
        m = mb.addMenu("&File")
        for a in (self.act_new, self.act_open, self.act_sample, None, self.act_import, None,
                  self.act_quit):
            if a is None:
                m.addSeparator()
            else:
                m.addAction(a)
        m = mb.addMenu("&Edit")
        for a in (self.act_find, self.act_copy, self.act_bookmark, self.act_unbookmark):
            m.addAction(a)
        m = mb.addMenu("E&vidence")
        for a in (self.act_add_ev, self.act_parse, self.act_import, None, self.act_yara,
                  self.act_hashset, self.act_hide_good, None, self.act_sigma):
            if a is None:
                m.addSeparator()
            else:
                m.addAction(a)
        m = mb.addMenu("&Report")
        for a in (self.act_html, self.act_pdf, self.act_docx, None, self.act_csv,
                  self.act_json, self.act_iocs):
            if a is None:
                m.addSeparator()
            else:
                m.addAction(a)
        mb.addMenu("&Help").addAction(self.act_about)

        tb = QToolBar("Main")
        tb.setObjectName("main_toolbar")
        tb.setMovable(False)
        tb.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextOnly)
        for a in (self.act_new, self.act_open, self.act_sample, None, self.act_add_ev,
                  self.act_import, self.act_parse, None, self.act_bookmark, None,
                  self.act_html, self.act_pdf, self.act_docx, self.act_csv):
            if a is None:
                tb.addSeparator()
            else:
                tb.addAction(a)
        tb.addSeparator()
        tb.addWidget(QLabel(" Show times in: "))
        self.tz_box = QComboBox()
        for label, _tz in DISPLAY_ZONES:
            self.tz_box.addItem(label)
        self.tz_box.setToolTip("Only changes how times are displayed in the table. "
                               "Filters and reports always use UTC.")
        self.tz_box.currentIndexChanged.connect(self._tz_changed)
        tb.addWidget(self.tz_box)
        self.addToolBar(tb)

    def _build_ui(self) -> None:
        self.filters = FilterPanel()
        self.filters.changed.connect(self._apply_filter)
        self.filters.preset_used.connect(lambda name: self._log("Saved filter applied", name))
        scroll = QScrollArea()
        scroll.setWidget(self.filters)
        scroll.setWidgetResizable(True)
        scroll.setMinimumWidth(280)

        self.model = TimelineModel(self)
        self.proxy = TimelineProxy(self)
        self.proxy.setSourceModel(self.model)

        self.histogram = ActivityHistogram()
        self.histogram.range_clicked.connect(self.filters.set_date_range)

        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(COL_TIME, Qt.SortOrder.AscendingOrder)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setWordWrap(False)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(24)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)
        self.table.doubleClicked.connect(lambda _i: self.bookmark_selected())
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hdr.setStretchLastSection(True)
        for col, width in enumerate((150, 160, 110, 80, 120, 400, 90, 130, 70, 300)):
            self.table.setColumnWidth(col, width)
        self.table.selectionModel().currentRowChanged.connect(self._show_detail)

        top = QWidget()
        tl = QVBoxLayout(top)
        tl.setContentsMargins(0, 0, 0, 0)
        tl.setSpacing(4)
        tl.addWidget(self.histogram)
        tl.addWidget(self.table)

        self.detail = QTextBrowser()
        self.detail.setOpenExternalLinks(True)
        self.detail.setPlaceholderText("Select an event to see all its fields. "
                                       "Right-click or double-click to bookmark it.")

        self.related = QListWidget()
        self.related.setToolTip("Events that share a file name, IP, domain, phone number, "
                                "USB serial or hash with the selected event. Double-click to jump.")
        self.related.itemDoubleClicked.connect(self._jump_to_related)

        self.ioc_table = QTableWidget(0, 5)
        self.ioc_table.setHorizontalHeaderLabels(["Type", "Value", "Events", "Exhibits",
                                                  "Platforms"])
        self.ioc_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.ioc_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.ioc_table.verticalHeader().setVisible(False)
        self.ioc_table.horizontalHeader().setStretchLastSection(True)
        self.ioc_table.setSortingEnabled(True)
        self.ioc_table.setToolTip("Double-click an indicator to search the timeline for it")
        self.ioc_table.cellDoubleClicked.connect(self._search_ioc)

        self.tabs = QTabWidget()
        self.tabs.addTab(self.detail, "Details")
        self.tabs.addTab(self.related, "Related events")
        self.tabs.addTab(self.ioc_table, "IOCs")
        self.conclusions = ConclusionsEditor()
        self.conclusions.saved.connect(
            lambda n: self._log("Conclusions saved", f"{n} section(s) with text"))
        self.tabs.addTab(self.conclusions, "Conclusions")
        self.graph_view = GraphView()
        self.tabs.addTab(self.graph_view, "Graph")

        self.right_split = QSplitter(Qt.Orientation.Vertical)
        self.right_split.addWidget(top)
        self.right_split.addWidget(self.tabs)
        self.right_split.setSizes([640, 230])

        self.main_split = QSplitter(Qt.Orientation.Horizontal)
        self.main_split.addWidget(scroll)
        self.main_split.addWidget(self.right_split)
        self.main_split.setStretchFactor(1, 1)
        self.main_split.setSizes([300, 1150])
        self.setCentralWidget(self.main_split)

        self.count_label = QLabel()
        self.case_label = QLabel()
        self.statusBar().addWidget(self.count_label)
        self.statusBar().addPermanentWidget(self.case_label)
        self._update_count()

    # Window size and splitter positions are remembered between runs.
    def _restore_layout(self) -> None:
        geo = self.settings.value("window/geometry")
        if geo is not None:
            self.restoreGeometry(geo)
        for key, split in (("window/main_split", self.main_split),
                           ("window/right_split", self.right_split)):
            state = self.settings.value(key)
            if state is not None:
                split.restoreState(state)
        tz_index = int(self.settings.value("display_tz", 0) or 0)
        if 0 <= tz_index < len(DISPLAY_ZONES):
            self.tz_box.setCurrentIndex(tz_index)

    def _save_layout(self) -> None:
        self.settings.setValue("window/geometry", self.saveGeometry())
        self.settings.setValue("window/main_split", self.main_split.saveState())
        self.settings.setValue("window/right_split", self.right_split.saveState())
        self.settings.setValue("display_tz", self.tz_box.currentIndex())

    # ================================================================== state
    def _update_title(self) -> None:
        name = Path(self.case_path).name if self.case_path else "no case open"
        self.setWindowTitle(f"{APP_NAME} – {name}")
        self.case_label.setText(f"Case: {self.case_path or '(none)'}   ·   times in UTC")

    def _update_actions(self) -> None:
        has_case = self.db is not None
        for a in (self.act_add_ev, self.act_html, self.act_pdf, self.act_docx, self.act_csv,
                  self.act_json, self.act_iocs, self.act_bookmark, self.act_unbookmark,
                  self.act_import, self.act_hashset, self.act_yara):
            a.setEnabled(has_case)
        self.act_parse.setEnabled(has_case and _parser_runner() is not None)

    def _update_count(self) -> None:
        shown, total = self.proxy.rowCount(), self.model.rowCount()
        flagged = len(self.model.flagged_ids())
        marked = len(self.model.bookmarks())
        odd = len(self.model.anomalous_ids())
        text = (f"Showing {shown} of {total} events  ·  {flagged} flagged  ·  "
                f"{odd} anomalies  ·  ★ {marked} bookmarked")
        if shown != total:
            text += "  (filtered)"
        self.count_label.setText(text)

    def _set_case(self, db: CaseDB, path: str, info: CaseInfo | None = None) -> None:
        if self.db is not None:
            self.db.close()
        self.db, self.case_path = db, path
        self.bookmarks = BookmarkStore(db)
        self.audit = AuditLog(db)
        self.notes = CaseNotes(db)
        self.hashsets = HashSetStore(db)
        self.case_info = info or self._load_case_info(path)
        self.conclusions.set_store(self.notes, self.case_info.examiner or None)
        self.reload_timeline()
        self._update_title()
        self._update_actions()

    def reload_timeline(self) -> None:
        """Re-read the case. Case files are loaded in the background with a progress
        dialog; the in-memory sample case is small, so it is loaded directly."""
        if self.db is None:
            self._show_loaded(analyse([]))
            return
        if self.case_path and Path(self.case_path).is_file():
            worker = TaskWorker(parent=self)
            worker.set_job(load_case_job(self.case_path, worker))
            self._run_task("Loading case", worker, self._show_loaded)
        else:
            self._show_loaded(analyse(self.db.timeline(), hash_store=self.hashsets))

    def _show_loaded(self, loaded: LoadedCase) -> None:
        artifacts = loaded.artifacts
        evidence = ([dict(r) for r in self.db.conn.execute("SELECT * FROM evidence")]
                    if self.db else [])
        self.model.set_artifacts(artifacts, self.bookmarks.all() if self.bookmarks else {},
                                 self.work_hours, loaded.findings)
        self.filters.set_available(artifacts, evidence)
        self.histogram.set_artifacts(artifacts, self.model.flagged_ids())
        self.entity_index = loaded.index
        self._iocs = loaded.iocs
        self._fill_iocs(loaded.iocs)
        self.graph_view.set_graph(build_graph(artifacts, evidence, loaded.iocs))
        self.detail.clear()
        self.related.clear()
        self._apply_filter()
        if loaded.known_good:
            self.statusBar().showMessage(
                f"{loaded.known_good} known-good file event(s) found. "
                "Evidence > Hide known-good files hides them.", 6000)

    def _fill_iocs(self, iocs: list[IOC]) -> None:
        self.ioc_table.setSortingEnabled(False)
        self.ioc_table.setRowCount(len(iocs))
        for r, i in enumerate(iocs):
            count = QTableWidgetItem()
            count.setData(Qt.ItemDataRole.DisplayRole, i.count)
            cells = (QTableWidgetItem(i.label), QTableWidgetItem(i.display), count,
                     QTableWidgetItem(", ".join(sorted(i.evidence_ids))),
                     QTableWidgetItem(", ".join(sorted(i.platforms))))
            for c, item in enumerate(cells):
                self.ioc_table.setItem(r, c, item)
        self.ioc_table.setSortingEnabled(True)
        self.ioc_table.resizeColumnsToContents()
        self.tabs.setTabText(2, f"IOCs ({len(iocs)})")

    def _search_ioc(self, row: int, _col: int) -> None:
        value = self.ioc_table.item(row, 1).text()
        self.filters.set_search(f'"{value}"' if " " in value else value)
        self._log("Searched for IOC", value)

    def _tz_changed(self, index: int) -> None:
        self.model.set_display_tz(DISPLAY_ZONES[index][1])

    def _log(self, action: str, details: str = "") -> None:
        if self.audit is not None:
            self.audit.log(action, details, self.case_info.examiner or None)

    def _apply_filter(self) -> None:
        f = self.filters.current_filter()
        f.hide_known_good = self.act_hide_good.isChecked()
        self.proxy.set_filter(f)
        self.histogram.set_selected(*self.filters.date_range())
        self._update_count()

    def filters_focus(self) -> None:
        self.filters.focus_search()

    # Case details are not in the case DB schema, so they are remembered per case path.
    def _load_case_info(self, path: str) -> CaseInfo:
        raw = self.settings.value(f"cases/{path}")
        if raw:
            try:
                return CaseInfo(**json.loads(raw))
            except (TypeError, ValueError):
                pass
        return CaseInfo(examiner=self.settings.value("examiner", "") or "",
                        organisation=self.settings.value("organisation", "") or "")

    def _save_case_info(self) -> None:
        if self.case_path:
            self.settings.setValue(f"cases/{self.case_path}", json.dumps(vars(self.case_info)))
        self.settings.setValue("examiner", self.case_info.examiner)
        self.settings.setValue("organisation", self.case_info.organisation)

    # ================================================================== case actions
    def new_case(self) -> None:
        start = str(Path("cases").resolve() / "new-case.db")
        path, _ = QFileDialog.getSaveFileName(self, "New case", start, "Case database (*.db)")
        if not path:
            return
        if not path.endswith(".db"):
            path += ".db"
        if Path(path).exists():
            QMessageBox.warning(self, "New case", "That file already exists. Use Open case.")
            return
        db = CaseDB(path)
        info = self._load_case_info(path)
        db.log_custody("Case created", examiner=info.examiner or None)
        self._set_case(db, path, info)
        self._log("Case created", path)

    def open_case(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open case", str(Path("cases").resolve()),
                                              "Case database (*.db);;All files (*)")
        if path:
            self.open_case_path(path)

    def open_case_path(self, path: str) -> None:
        try:
            db = CaseDB(path)
            db.timeline()  # fail early if it isn't a case DB
        except Exception as e:  # noqa: BLE001 - show any DB error to the user
            QMessageBox.critical(self, "Open case", f"Could not open case:\n{e}")
            return
        self._set_case(db, path)
        self._log("Case opened", path)

    def load_sample(self) -> None:
        db = CaseDB(":memory:")
        populate_case_db(db)
        add_demo_bookmarks(BookmarkStore(db), db.timeline())
        add_demo_notes(CaseNotes(db))
        self._set_case(db, "sample (in memory)", CaseInfo(**SAMPLE_CASE))
        self._log("Sample case loaded", "29 synthetic events, 3 demo bookmarks, "
                  "demo conclusions")

    def add_evidence(self) -> None:
        if self.db is None:
            return
        path, _ = QFileDialog.getOpenFileName(
            self, "Add evidence", str(Path("evidence").resolve()),
            "Evidence (*.E01 *.e01 *.Ex01 *.001 *.dd *.raw *.img *.bin *.ab *.tar *.zip);;"
            "All files (*)")
        if not path:
            return
        progress = QProgressDialog(f"Hashing {Path(path).name}…", "Cancel", 0, 100, self)
        progress.setWindowTitle("Add evidence")
        progress.setWindowModality(Qt.WindowModality.WindowModal)
        progress.setMinimumDuration(0)

        worker = HashWorker(path, self)
        self._hash_worker = worker
        worker.progress.connect(progress.setValue)
        progress.canceled.connect(worker.cancel)
        worker.done.connect(
            lambda hashes: (progress.close(), self._evidence_hashed(path, hashes)))
        worker.failed.connect(lambda msg: (progress.close(),
                                           QMessageBox.warning(self, "Add evidence", msg)))
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _evidence_hashed(self, path: str, hashes: dict) -> None:
        same = self.db.find_by_sha256(hashes["sha256"])
        if same:
            answer = QMessageBox.question(
                self, "Duplicate evidence",
                f"{Path(path).name} has the same SHA-256 as {same[0].evidence_id} "
                f"({same[0].path}).\n\nAdding it again will show every artifact twice. "
                "Add it anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No)
            if answer != QMessageBox.StandardButton.Yes:
                self._log("Duplicate evidence not added", f"{path} = {same[0].evidence_id}")
                return
        kind = detect_kind(path)
        try:  # fail now, not later as "0 events" after Run parsers (the CLI does the same)
            with open_evidence(path, kind=kind):
                pass
        except (EvidenceError, OSError) as e:
            QMessageBox.warning(self, "Add evidence",
                                f"{Path(path).name} could not be opened as {kind} evidence, "
                                f"so it was not added.\n\n{e}")
            self._log("Evidence not added", f"{path}: {e}")
            return
        ev_id = self.db.next_evidence_id()
        self.db.add_evidence(EvidenceRecord(
            evidence_id=ev_id, path=path, kind=kind, md5=hashes["md5"],
            sha1=hashes["sha1"], sha256=hashes["sha256"], added_at=utcnow(),
            size_bytes=Path(path).stat().st_size, examiner=self.case_info.examiner or None,
        ))
        self.db.log_custody("Evidence added and hashed", evidence_id=ev_id,
                            examiner=self.case_info.examiner or None,
                            notes=f"{path} sha256={hashes['sha256']}")
        self._log("Evidence added", f"{ev_id} {path}")
        QMessageBox.information(
            self, "Evidence added",
            f"{ev_id}: {Path(path).name}\n\nMD5     {hashes['md5']}\n"
            f"SHA-1   {hashes['sha1']}\nSHA-256 {hashes['sha256']}")

    def _case_file(self) -> str | None:
        """Path of the case database when it is a real file (not the in-memory sample)."""
        return self.case_path if self.case_path and Path(self.case_path).is_file() else None

    def run_parsers(self) -> None:
        """Run every parser in the background with a progress dialog.

        A disk image can take many minutes; running it on the GUI thread made Windows mark
        the window "Not Responding". The job uses its own database connection (SQLite
        connections can't be shared between threads)."""
        runner = _parser_runner()
        if runner is None or self.db is None:
            return
        examiner = self.case_info.examiner or None
        case_file = self._case_file()
        if case_file is None:  # in-memory case: small, and its connection can't be shared
            self._parsers_done(runner(self.db, examiner=examiner))
            return
        self.db.conn.commit()  # nothing pending on this connection while the job writes
        worker = TaskWorker(parent=self)

        def job(report):
            report(0, "Opening the evidence…")
            db = CaseDB(case_file)
            try:
                return runner(db, examiner=examiner, progress=report,
                              should_stop=lambda: worker.cancelled)
            finally:
                db.close()
        worker.set_job(job)
        self._run_task("Run parsers", worker, self._parsers_done)
        # Cancel stops after the running parser; then show what was stored so far.
        # Connected after _run_task so its release() has cleared self._task first.
        worker.finished.connect(lambda: worker.cancelled and self._parsers_done(None))

    def _parsers_done(self, results) -> None:
        self.reload_timeline()
        if results is None:
            self._log("Parsers run", "stopped by the user")
            self.statusBar().showMessage("Parser run stopped. Events found so far are shown.",
                                         8000)
            return
        summary, details = parser_run_summary(results)
        self._log("Parsers run", summary)
        box = QMessageBox(self)
        box.setWindowTitle("Run parsers")
        box.setText(summary)
        if details:
            box.setIcon(QMessageBox.Icon.Warning)
            box.setInformativeText("Some files could not be read completely. The problems are "
                                   "saved in the case and listed in the report.")
            box.setDetailedText(details)
        box.exec()

    # ================================================================== background tasks
    def _run_task(self, title: str, worker: TaskWorker, on_done) -> None:
        """Run ``worker`` with a progress dialog; call ``on_done(result)`` when it ends."""
        if self._task is not None:
            QMessageBox.information(self, title, "Another task is still running. "
                                                 "Please wait for it to finish.")
            return
        dlg = QProgressDialog(f"{title}…", "Cancel", 0, 100, self)
        dlg.setWindowTitle(title)
        dlg.setWindowModality(Qt.WindowModality.WindowModal)
        dlg.setMinimumDuration(300)
        dlg.setAutoClose(False)
        dlg.setAutoReset(False)
        dlg.setMinimumWidth(420)

        def progress(pct: int, msg: str) -> None:
            if pct < 0:
                dlg.setRange(0, 0)  # busy indicator: total unknown
            else:
                dlg.setRange(0, 100)
                dlg.setValue(pct)
            if msg:
                dlg.setLabelText(msg)

        def release() -> None:
            # Called on done/failed/finished. Clearing _task here (not only when the
            # thread has fully stopped) lets on_done start the next task, e.g. a reload.
            if self._task is worker:
                self._task = None
            dlg.close()

        def done(result) -> None:
            release()
            on_done(result)

        def failed(msg: str) -> None:
            release()
            QMessageBox.critical(self, title, msg)

        def finished() -> None:
            release()
            worker.deleteLater()

        worker.progress.connect(progress)
        dlg.canceled.connect(worker.cancel)
        worker.done.connect(done)
        worker.failed.connect(failed)
        worker.finished.connect(finished)
        self._task = worker
        worker.start()

    # ================================================================== analysis tools
    def import_timeline(self) -> None:
        if self.db is None:
            return
        folder = self.settings.value("last_import_dir") or str(Path("evidence").resolve())
        path, _ = QFileDialog.getOpenFileName(
            self, "Import timeline (Plaso / KAPE CSV)", folder,
            "CSV timeline (*.csv);;All files (*)")
        if not path:
            return
        self.settings.setValue("last_import_dir", str(Path(path).parent))
        ev_id, ok = QInputDialog.getText(self, "Import timeline",
                                         f"Evidence ID for {Path(path).name}:",
                                         text=next_evidence_id(self.db))
        ev_id = ev_id.strip()
        if not ok or not ev_id:
            return

        def job(report):
            report(-1, f"Reading {Path(path).name}…")
            return import_timeline_csv(path, ev_id,
                                       progress=lambda n: report(-1, f"Read {n:,} rows…"))

        self._run_task("Import timeline", TaskWorker(job, self),
                       lambda result: self._imported(path, ev_id, result))

    def _imported(self, path: str, ev_id: str, result) -> None:
        register_import(self.db, path, result, ev_id, self.case_info.examiner or None)
        self._log("Timeline imported", f"{ev_id} {Path(path).name}: {result.summary()}")
        text = f"{result.summary()}\n\nAdded to the case as {ev_id}."
        if result.errors:
            text += "\n\nProblems (first few):\n" + "\n".join(result.errors[:5])
        QMessageBox.information(self, "Import timeline", text)
        self.reload_timeline()

    def load_hash_set(self) -> None:
        if self.hashsets is None:
            return
        path, _ = QFileDialog.getOpenFileName(
            self, "Load hash set", str(Path("evidence").resolve()),
            "Hash lists (*.txt *.csv *.md5 *.sha1 *.sha256 *.hash);;All files (*)")
        if not path:
            return
        choices = ["Known-bad: flag events with these hashes",
                   "Known-good: can be hidden (e.g. NSRL)"]
        choice, ok = QInputDialog.getItem(self, "Load hash set", "What kind of list is this?",
                                          choices, 0, False)
        if not ok:
            return
        kind = KNOWN_BAD if choice == choices[0] else KNOWN_GOOD
        name, ok = QInputDialog.getText(self, "Load hash set", "Name for this hash set:",
                                        text=Path(path).stem)
        name = name.strip()
        if not ok or not name:
            return

        def job(report):
            report(-1, f"Reading hashes from {Path(path).name}…")
            return read_hash_file(path)

        self._run_task("Load hash set", TaskWorker(job, self),
                       lambda hashes: self._hashes_read(hashes, kind, name, path))

    def _hashes_read(self, hashes: list[str], kind: str, name: str, path: str) -> None:
        n = self.hashsets.add(hashes, kind, name)
        if n == 0:
            QMessageBox.warning(self, "Load hash set",
                                "No MD5, SHA-1 or SHA-256 hashes were found in that file.")
            return
        self._log("Hash set loaded", f"{name} ({kind}, {n:,} hashes) from {path}")
        what = ("Events with these hashes are flagged as 'Known-bad hash'." if kind == KNOWN_BAD
                else "Use Evidence > Hide known-good files to hide matching events.")
        QMessageBox.information(self, "Load hash set",
                                f"Loaded {n:,} hashes as {kind} set '{name}'.\n\n{what}")
        self.reload_timeline()

    def run_yara_scan(self) -> None:
        if self.db is None:
            return
        if not yara_scan.available():
            QMessageBox.warning(self, "YARA scan", "YARA is not installed.\n\n"
                                "Run:   pip install yara-python\nthen start the program again.")
            return
        box = QMessageBox(self)
        box.setWindowTitle("YARA scan")
        box.setText("Which YARA rules do you want to use?")
        bundled = box.addButton("Bundled sample rules", QMessageBox.ButtonRole.AcceptRole)
        one = box.addButton("A rule file…", QMessageBox.ButtonRole.AcceptRole)
        many = box.addButton("A folder of rules…", QMessageBox.ButtonRole.AcceptRole)
        box.addButton(QMessageBox.StandardButton.Cancel)
        box.exec()
        rules: str | None = None
        if box.clickedButton() == one:
            rules, _ = QFileDialog.getOpenFileName(self, "YARA rule file", "",
                                                   "YARA rules (*.yar *.yara);;All files (*)")
            if not rules:
                return
        elif box.clickedButton() == many:
            rules = QFileDialog.getExistingDirectory(self, "Folder with .yar files")
            if not rules:
                return
        elif box.clickedButton() != bundled:
            return
        folder = QFileDialog.getExistingDirectory(
            self, "Folder to scan (exported files or a mounted image)")
        if not folder:
            return
        ev_id = next_evidence_id(self.db)
        worker = TaskWorker(parent=self)

        def job(report):
            report(-1, "Compiling rules and listing files…")
            return yara_scan.scan_folder(
                folder, ev_id, rules,
                progress=lambda d, t, name: report(int(100 * d / max(t, 1)),
                                                   f"Scanning {d:,} of {t:,}: {name}"),
                cancelled=lambda: worker.cancelled)

        worker.set_job(job)
        self._run_task("YARA scan", worker,
                       lambda arts: self._yara_done(folder, ev_id, rules, arts))

    def _yara_done(self, folder: str, ev_id: str, rules: str | None, arts: list) -> None:
        rules_name = Path(rules).name if rules else "bundled sample rules"
        self._log("YARA scan", f"{folder} with {rules_name}: {len(arts)} matching file(s)")
        if not arts:
            QMessageBox.information(self, "YARA scan", "No files matched the rules.")
            return
        self.db.add_evidence(EvidenceRecord(
            evidence_id=ev_id, path=folder, kind="folder (YARA scan)", md5=None, sha1=None,
            sha256=None, added_at=utcnow(), examiner=self.case_info.examiner or None,
        ), replace=True)
        self.db.add_artifacts(arts)
        self.db.log_custody("YARA scan", evidence_id=ev_id,
                            examiner=self.case_info.examiner or None,
                            notes=f"{folder}: {len(arts)} file(s) matched {rules_name}")
        QMessageBox.information(self, "YARA scan",
                                f"{len(arts)} file(s) matched. They were added to the "
                                f"timeline as {ev_id} and flagged as 'YARA match'.")
        self.reload_timeline()

    def load_sigma_rules(self) -> None:
        if not sigma.available():
            QMessageBox.warning(self, "Sigma rules", "PyYAML is not installed.\n\n"
                                "Run:   pip install pyyaml\nthen start the program again.")
            return
        folder = QFileDialog.getExistingDirectory(self, "Folder with Sigma rules (.yml)")
        if not folder:
            return
        n = sigma.load_rules_dir(folder)
        saved = list(self.settings.value("sigma_dirs", []) or [])
        if folder not in saved:
            self.settings.setValue("sigma_dirs", saved + [folder])
        self._log("Sigma rules loaded", f"{n} rule(s) from {folder}")
        text = (f"Read {n} rule(s) from {folder}.\n"
                f"{len(sigma.rules())} Sigma rules are now active (including the bundled ones)."
                "\n\nThis folder will be loaded again next time.")
        errors = sigma.errors()
        if errors:
            text += "\n\nSkipped files:\n" + "\n".join(errors[:8])
        QMessageBox.information(self, "Sigma rules", text)
        if self.db is not None:
            self.reload_timeline()

    # ================================================================== bookmarks
    def _selected(self) -> tuple[int, Artifact] | None:
        idx = self.table.currentIndex()
        if not idx.isValid():
            return None
        row = self.proxy.mapToSource(idx).row()
        return row, self.model.artifact(row)

    def _context_menu(self, pos) -> None:
        idx = self.table.indexAt(pos)
        if not idx.isValid() or self.db is None:
            return
        self.table.setCurrentIndex(idx)
        row, _a = self._selected()
        menu = QMenu(self)
        menu.addAction(self.act_bookmark)
        remove = menu.addAction("Remove bookmark")
        remove.setEnabled(self.model.bookmark(row) is not None)
        remove.triggered.connect(self.remove_bookmark_selected)
        menu.addSeparator()
        menu.addAction(self.act_copy)
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def bookmark_selected(self) -> None:
        sel = self._selected()
        if sel is None or self.bookmarks is None:
            return
        row, a = sel
        current = self.model.bookmark(row)
        note, ok = QInputDialog.getMultiLineText(
            self, "Bookmark event",
            f"{a.timestamp:%Y-%m-%d %H:%M:%S} UTC – {a.description}\n\nExaminer note:",
            current["note"] if current else "")
        if not ok:
            return
        self.bookmarks.set(a.artifact_id, note.strip(), self.case_info.examiner or None)
        self._log("Bookmark edited" if current else "Bookmark added",
                  f"{a.timestamp:%Y-%m-%d %H:%M:%S} UTC {a.description[:80]}")
        self._bookmarks_changed()

    def remove_bookmark_selected(self) -> None:
        sel = self._selected()
        if sel is None or self.bookmarks is None:
            return
        self.bookmarks.remove(sel[1].artifact_id)
        self._log("Bookmark removed", sel[1].description[:80])
        self._bookmarks_changed()

    def _bookmarks_changed(self) -> None:
        self.model.set_bookmarks(self.bookmarks.all())
        self._apply_filter()
        cur = self.table.currentIndex()
        if cur.isValid():
            self._show_detail(cur)

    def copy_selected(self) -> None:
        sel = self._selected()
        if sel is None:
            return
        a = sel[1]
        text = "\t".join([a.timestamp.isoformat(), a.source.value, a.artifact_type.value,
                          a.description, a.user or "", a.evidence_id, a.source_path or ""])
        QGuiApplication.clipboard().setText(text)
        self.statusBar().showMessage("Row copied to clipboard", 2500)

    # ================================================================== export
    def _ask_scope(self, what: str) -> list[Artifact] | None:
        shown, total = self.proxy.rowCount(), self.model.rowCount()
        if shown == total:
            return self.model.all_artifacts()
        box = QMessageBox(self)
        box.setWindowTitle(f"Export {what}")
        box.setText(f"Filters are on: {shown} of {total} events are shown.\n"
                    "What do you want to export?")
        visible = box.addButton(f"Only the {shown} shown", QMessageBox.ButtonRole.AcceptRole)
        everything = box.addButton(f"All {total}", QMessageBox.ButtonRole.AcceptRole)
        box.addButton(QMessageBox.StandardButton.Cancel)
        box.exec()
        if box.clickedButton() == visible:
            return self.proxy.visible_artifacts()
        if box.clickedButton() == everything:
            return self.model.all_artifacts()
        return None

    def _save_path(self, fmt: str, stem: str) -> str | None:
        ext = fmt.lower()
        folder = self.settings.value("last_export_dir") or str(Path("reports_out").resolve())
        path, _ = QFileDialog.getSaveFileName(self, f"Save {fmt}",
                                              str(Path(folder) / f"{stem}.{ext}"),
                                              f"{fmt} (*.{ext})")
        if not path:
            return None
        if not path.lower().endswith("." + ext):
            path += "." + ext
        self.settings.setValue("last_export_dir", str(Path(path).parent))
        return path

    def _exported(self, what: str, path: str, count: int, sha: str) -> None:
        self.db.log_custody(f"Exported {what}", examiner=self.case_info.examiner or None,
                            notes=f"{path} sha256={sha}")
        self._log(f"Exported {what}", f"{count} items → {path}")
        box = QMessageBox(self)
        box.setWindowTitle("Export complete")
        box.setText(f"Saved {count} items to:\n{path}\n\nSHA-256:\n{sha}\n\n"
                    f"The hash was saved next to the file as {Path(path).name}.sha256 "
                    "and recorded in the chain-of-custody log.")
        open_btn = box.addButton("Open", QMessageBox.ButtonRole.AcceptRole)
        box.addButton(QMessageBox.StandardButton.Close)
        box.exec()
        if box.clickedButton() == open_btn:
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def _stem(self) -> str:
        safe = "".join(c if c.isalnum() or c in "-_" else "-"
                       for c in (self.case_info.case_number or "report")).strip("-")
        return safe or "report"

    def export_report(self, fmt: str) -> None:
        if self.db is None:
            return
        shown, total = self.proxy.rowCount(), self.model.rowCount()
        if self.conclusions.dirty:
            self.conclusions.save()
        dlg = ReportDialog(self.case_info, shown, total, "Word" if fmt == "DOCX" else fmt, self)
        if not dlg.exec():
            return
        self.case_info = dlg.case_info()
        self.conclusions.examiner = self.case_info.examiner or None
        self._save_case_info()
        path = self._save_path(fmt, self._stem())
        if not path:
            return

        only_visible = dlg.only_visible.isChecked()
        artifacts = self.proxy.visible_artifacts() if only_visible else self.model.all_artifacts()
        filters = self.proxy.timeline_filter.describe() if only_visible else []
        self._log(f"{fmt} report started", "; ".join(filters) or "all events")
        kwargs = dict(filters=filters, total_artifacts=total,
                      verify_hashes=dlg.verify.isChecked(), bookmarks=self.model.bookmarks(),
                      work_hours=self.work_hours)
        case_info = self.case_info

        def write(data, report=lambda _p, _m="": None) -> str:
            if fmt == "DOCX":
                from uea.reporting.docx_report import write_docx
                report(-1, "Writing the Word report…")
                return write_docx(data, path)
            report(-1, "Writing the HTML report…")
            return write_html(data, path)

        def finish(result) -> None:
            data, sha = result
            if sha is None:  # PDF is printed with Qt, which must run on the GUI thread
                QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
                try:
                    sha = write_pdf(data, path)
                except Exception as e:  # noqa: BLE001
                    QApplication.restoreOverrideCursor()
                    QMessageBox.critical(self, "Export report",
                                         f"Could not write the report:\n{e}")
                    return
                QApplication.restoreOverrideCursor()
            bad = [e["evidence_id"] for e in data.evidence if e.get("verify") == "mismatch"]
            if bad:
                QMessageBox.warning(self, "Integrity warning",
                                    "Hash MISMATCH for: " + ", ".join(bad) +
                                    "\nThe evidence may have been altered. "
                                    "See the section 'Evidence items and integrity'.")
            self._exported(f"{fmt} report", path, len(artifacts), sha)

        case_file = self._case_file()
        if case_file is None:  # in-memory sample case: small, its connection can't be shared
            QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
            try:
                data = build_report(case_info, artifacts, db=self.db, **kwargs)
                result = (data, None if fmt == "PDF" else write(data))
            except Exception as e:  # noqa: BLE001
                QApplication.restoreOverrideCursor()
                QMessageBox.critical(self, "Export report", f"Could not write the report:\n{e}")
                return
            QApplication.restoreOverrideCursor()
            finish(result)
            return

        # Re-hashing a disk image and writing a big report take minutes: do it in the
        # background so the window stays responsive and shows what it is doing.
        self.db.conn.commit()

        def job(report):
            report(-1, "Collecting the case details…")
            db = CaseDB(case_file)
            try:
                data = build_report(case_info, artifacts, db=db, progress=report, **kwargs)
            finally:
                db.close()
            return data, (None if fmt == "PDF" else write(data, report))
        self._run_task(f"{fmt} report", TaskWorker(job, self), finish)

    def export_data(self, fmt: str) -> None:
        if self.db is None:
            return
        artifacts = self._ask_scope(fmt)
        if artifacts is None:
            return
        path = self._save_path(fmt, self._stem() + "-timeline")
        if not path:
            return
        writer = write_csv if fmt == "CSV" else write_json
        try:
            sha = writer(artifacts, path, self.model.bookmarks())
        except OSError as e:
            QMessageBox.critical(self, f"Export {fmt}", f"Could not write the file:\n{e}")
            return
        self._exported(f"timeline {fmt}", path, len(artifacts), sha)

    def export_iocs(self) -> None:
        if self.db is None:
            return
        artifacts = self._ask_scope("IOCs")
        if artifacts is None:
            return
        path = self._save_path("CSV", self._stem() + "-iocs")
        if not path:
            return
        iocs = extract_iocs(artifacts)
        try:
            sha = write_iocs_csv(iocs, path)
        except OSError as e:
            QMessageBox.critical(self, "Export IOCs", f"Could not write the file:\n{e}")
            return
        self._exported("IOCs CSV", path, len(iocs), sha)

    def about(self) -> None:
        QMessageBox.about(self, "About", f"<b>{APP_NAME}</b> {__version__}<br>"
                          "Multi-platform digital forensics: one timeline, one report.<br><br>"
                          "Shortcuts: Ctrl+F search · Ctrl+B bookmark · Ctrl+C copy row · "
                          "Ctrl+I import timeline<br><br>"
                          f"Active Sigma rules: {len(sigma.rules())} · YARA: "
                          f"{'installed' if yara_scan.available() else 'not installed'}")

    # ================================================================== detail
    def _show_detail(self, current, _previous=None) -> None:
        if not current.isValid():
            self.detail.clear()
            return
        row = self.proxy.mapToSource(current).row()
        a = self.model.artifact(row)
        self.detail.setHtml(artifact_html(a, self.model.findings(row), self.model.bookmark(row),
                                          self.model.anomalies(row)))
        self.related.clear()
        rel = self.entity_index.related(a.artifact_id) if self.entity_index else []
        for other, shared in rel:
            item = QListWidgetItem(
                f"{other.timestamp:%Y-%m-%d %H:%M:%S} UTC  ·  {other.evidence_id} "
                f"{other.source.value}  ·  {other.description}   [shares: {', '.join(shared)}]")
            item.setData(Qt.ItemDataRole.UserRole, other.artifact_id)
            self.related.addItem(item)
        self.tabs.setTabText(1, f"Related events ({len(rel)})")

    def _jump_to_related(self, item: QListWidgetItem) -> None:
        src_row = self.model.row_of(item.data(Qt.ItemDataRole.UserRole))
        if src_row < 0:
            return
        idx = self.proxy.mapFromSource(self.model.index(src_row, 0))
        if not idx.isValid():  # hidden by the current filters
            self.filters.reset()
            idx = self.proxy.mapFromSource(self.model.index(src_row, 0))
        if idx.isValid():
            self.table.setCurrentIndex(idx)
            self.table.scrollTo(idx, QAbstractItemView.ScrollHint.PositionAtCenter)

    def closeEvent(self, event) -> None:
        if self.conclusions.dirty:
            answer = QMessageBox.question(
                self, "Unsaved conclusions", "Save your conclusions before closing?",
                QMessageBox.StandardButton.Save | QMessageBox.StandardButton.Discard
                | QMessageBox.StandardButton.Cancel)
            if answer == QMessageBox.StandardButton.Cancel:
                event.ignore()
                return
            if answer == QMessageBox.StandardButton.Save:
                self.conclusions.save()
        if self._task is not None and self._task.isRunning():
            self._task.cancel()
            self._task.wait(3000)
        self._save_layout()
        if self._hash_worker is not None and self._hash_worker.isRunning():
            self._hash_worker.cancel()
            self._hash_worker.wait(3000)
        if self.db is not None:
            self.db.close()
        super().closeEvent(event)


def artifact_html(a: Artifact, findings: list[Finding] | None = None,
                  bookmark: dict | None = None, anomalies: list[str] | None = None) -> str:
    e = html.escape
    findings = classify(a) if findings is None else findings
    color = PLATFORM_COLORS.get(a.source.value, "#57606a")
    parts = [f"<p style='font-size:14px'><b style='color:{color}'>{e(a.source.value)}</b> · "
             f"{e(a.description)}</p>"]
    if bookmark:
        note = f": {e(bookmark['note'])}" if bookmark["note"] else ""
        parts.append(f"<p style='background:#fdf6e3;color:#5c4400;padding:4px'>"
                     f"★ <b>Bookmarked</b>{note}</p>")
    if findings:
        items = []
        for f in findings:
            c = CATEGORY_COLORS.get(f.category, "#9b1c1c")
            t = (f" – <a href='{f.attack_url}'>{e(f.technique)}</a> "
                 f"{e(f.technique_name or '')} <i>({e(f.tactic or '')})</i>"
                 if f.technique else "")
            r = f" – <i>{e(f.rule)}</i>" if f.rule else ""
            items.append(f"<span style='color:{c}'><b>{e(f.category)}</b></span>{t}{r}")
        parts.append("<p>⚑ " + "<br>⚑ ".join(items) + "</p>")
    if anomalies:
        parts.append("<p style='color:#c27c0e'>◷ " + "<br>◷ ".join(e(n) for n in anomalies)
                     + "</p>")
    rows = [
        ("Time (UTC)", a.timestamp.strftime("%Y-%m-%d %H:%M:%S")),
        ("Timestamp meaning", a.timestamp_desc or ""),
        ("Platform", a.source.value),
        ("Artifact type", a.artifact_type.value),
        ("User", a.user or ""),
        ("Evidence", a.evidence_id),
        ("Source path", a.source_path or ""),
        ("Source SHA-256", a.source_hash or ""),
        ("Parser", a.parser or ""),
        ("Artifact ID", a.artifact_id),
    ]
    rows += [(f"extra.{k}", v if isinstance(v, str) else json.dumps(v, default=str))
             for k, v in a.extra.items()]
    body = "".join(f"<tr><td style='color:#59636e;padding-right:14px'>{e(k)}</td>"
                   f"<td style='font-family:monospace'>{e(str(v))}</td></tr>" for k, v in rows)
    parts.append(f"<table cellspacing='0' cellpadding='2'>{body}</table>")
    return "".join(parts)


def parser_run_summary(results) -> tuple[str, str]:
    """(one-line summary, problem details) for the (evidence_id, ParserResult) pairs."""
    total = sum(len(r.artifacts) for _, r in results)
    errors = [(ev, r) for ev, r in results if r.status == "error"]
    warned = [(ev, r) for ev, r in results if r.warnings]
    evidence = len({ev for ev, _ in results})
    summary = f"{total} artifacts from {evidence} evidence item(s)"
    if errors:
        summary += f", {len(errors)} parser error(s)"
    if warned:
        summary += f", {sum(len(r.warnings) for _, r in warned)} warning(s)"
    lines = []
    for ev, r in errors:
        lines.append(f"{ev}  {r.parser}: ERROR {r.error}")
    for ev, r in warned:
        lines += [f"{ev}  {r.parser}: {w}" for w in r.warnings]
    return summary, "\n".join(lines)


def _parser_runner():
    """Return the core parser runner if Hamd has added it, else None."""
    try:
        from uea.core import runner  # type: ignore[attr-defined]
    except ImportError:
        return None
    return getattr(runner, "run_all", None)
