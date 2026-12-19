"""GUI tests with pytest-qt (pip install pytest-qt). Skipped if PySide6/pytest-qt are missing.

They use a temporary settings file, so your real window layout and presets are untouched.
"""

import pytest

pytest.importorskip("PySide6")
pytest.importorskip("pytestqt")

from PySide6.QtCore import QSettings  # noqa: E402

import uea.gui.main_window as mw  # noqa: E402
from uea.core.case_db import CaseDB  # noqa: E402
from uea.gui.workers import TaskWorker  # noqa: E402
from uea.importers.timeline_csv import import_timeline_csv  # noqa: E402
from uea.reporting.hashsets import KNOWN_GOOD  # noqa: E402
from uea.reporting.notes import CaseNotes  # noqa: E402

PECMD = (
    "SourceFilename,ExecutableName,RunCount,LastRun,Hash\n"
    "C:\\Windows\\Prefetch\\RCLONE.EXE-1A2B.pf,RCLONE.EXE,3,2024-03-14 10:00:00,1A2B\n"
)


@pytest.fixture
def win(qtbot, monkeypatch, tmp_path):
    ini = str(tmp_path / "settings.ini")
    monkeypatch.setattr(mw, "QSettings",
                        lambda *_a: QSettings(ini, QSettings.Format.IniFormat))
    # Message boxes would wait for a click; answer them automatically.
    monkeypatch.setattr(mw.QMessageBox, "information", lambda *a, **k: None)
    monkeypatch.setattr(mw.QMessageBox, "warning", lambda *a, **k: None)
    w = mw.MainWindow()
    qtbot.addWidget(w)
    yield w
    w.conclusions._dirty = False  # don't ask "save conclusions?" on close


def test_sample_case_loads(win):
    win.load_sample()
    assert win.model.rowCount() == 29
    assert win.proxy.rowCount() == 29
    tabs = [win.tabs.tabText(i) for i in range(win.tabs.count())]
    assert tabs[0] == "Details" and "Conclusions" in tabs and "Graph" in tabs
    assert tabs[2].startswith("IOCs (")
    assert "finance share" in win.conclusions.boxes["summary"].toPlainText()
    assert type(win.graph_view.widget()).__name__ == "QSvgWidget"
    assert win.act_docx.isEnabled() and win.act_import.isEnabled()


def test_search_box_filters_table(win, qtbot):
    win.load_sample()
    win.filters.set_search("4C530001230517")
    qtbot.waitUntil(lambda: win.proxy.rowCount() == 1, timeout=3000)
    win.filters.set_search("")
    qtbot.waitUntil(lambda: win.proxy.rowCount() == 29, timeout=3000)


def test_sigma_findings_shown(win):
    win.load_sample()
    rules = {f.rule for row in range(win.model.rowCount()) for f in win.model.findings(row)}
    assert "Windows command shell executed" in rules


def test_hide_known_good(win):
    win.load_sample()
    target = win.model.artifact(0).source_hash
    same = sum(win.model.artifact(r).source_hash == target
               for r in range(win.model.rowCount()))
    win.hashsets.add([target], KNOWN_GOOD, "test-nsrl")
    win.reload_timeline()
    win.act_hide_good.trigger()  # checks it and re-applies the filter
    assert win.act_hide_good.isChecked()
    assert win.proxy.rowCount() == 29 - same
    win.act_hide_good.trigger()
    assert win.proxy.rowCount() == 29


def test_conclusions_saved_to_case(win):
    win.load_sample()
    win.conclusions.boxes["conclusions"].setPlainText("Tested conclusion")
    assert win.conclusions.dirty
    win.conclusions.save()
    assert CaseNotes(win.db).get("conclusions") == "Tested conclusion"
    assert not win.conclusions.dirty


def test_case_file_loads_in_background_and_import(win, qtbot, tmp_path):
    case = tmp_path / "case.db"
    CaseDB(case).close()
    win.open_case_path(str(case))
    qtbot.waitUntil(lambda: win._task is None, timeout=5000)
    assert win.model.rowCount() == 0

    csv_path = tmp_path / "pecmd.csv"
    csv_path.write_text(PECMD, encoding="utf-8")
    win._imported(str(csv_path), "EV001", import_timeline_csv(csv_path, "EV001"))
    qtbot.waitUntil(lambda: win.model.rowCount() == 1, timeout=5000)
    a = win.model.artifact(0)
    assert a.evidence_id == "EV001" and "RCLONE" in a.description
    assert any(f.category == "Sigma rule" for f in win.model.findings(0))


def test_worker_reports_errors(qtbot):
    def job(_report):
        raise ValueError("bad file")

    worker = TaskWorker(job)
    with qtbot.waitSignal(worker.failed, timeout=3000) as sig:
        worker.start()
    assert sig.args == ["bad file"]
    worker.wait(2000)


class _FakeReportDialog:
    """Stands in for the report options dialog (which waits for a click)."""

    def __init__(self, info, *_a):
        self._info = info
        self.only_visible = self.verify = type("B", (), {"isChecked": lambda _s: True})()

    def exec(self):
        return True

    def case_info(self):
        return self._info


def _real_case(tmp_path, samples):
    from uea.core.case import Case

    case = Case.create(tmp_path / "CASE-GUI", "GUI case", "Hamd")
    case.add_evidence(samples["dir"] / "windows_c_drive")
    db_path = str(case.db.path)
    case.close()
    return db_path


def test_parsers_and_report_run_in_background(win, qtbot, monkeypatch, tmp_path, samples):
    """Parsing and the report used to run on the GUI thread, so Windows showed the window as
    "Not Responding" on real disk images. Both must now run as background tasks."""
    monkeypatch.setattr(mw.QMessageBox, "exec", lambda *_a: 0)
    win.open_case_path(_real_case(tmp_path, samples))
    qtbot.waitUntil(lambda: win._task is None, timeout=5000)
    assert win.model.rowCount() == 0

    win.run_parsers()
    assert win._task is not None  # returned at once; the parsers run in a worker thread
    qtbot.waitUntil(lambda: win._task is None and win.model.rowCount() > 0, timeout=30000)
    assert any("Prefetch" in (win.model.artifact(i).source_path or "")
               for i in range(win.model.rowCount()))

    out = tmp_path / "report.html"
    monkeypatch.setattr(mw, "ReportDialog", _FakeReportDialog)
    monkeypatch.setattr(win, "_save_path", lambda *_a: str(out))
    win.export_report("HTML")
    assert win._task is not None
    qtbot.waitUntil(lambda: win._task is None and out.exists(), timeout=30000)
    assert "SHA-256 re-computed and matches" in out.read_text(encoding="utf-8")


def test_parser_run_can_be_stopped(tmp_path, samples):
    from uea.core import runner
    from uea.core.case_db import CaseDB

    db = CaseDB(_real_case(tmp_path, samples))
    seen = []
    results = runner.run_all(db, progress=lambda p, m: seen.append(m),
                             should_stop=lambda: len(seen) >= 3)
    assert len(results) == 3 and len(seen) == 3
    assert "parser 1 of" in seen[0]
    assert "stopped by the user" in db.custody()[-1]["notes"]
    db.close()
