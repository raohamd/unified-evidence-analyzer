"""Warnings that parsers log (damaged or unreadable files) are kept with each parser run."""

import logging
import sqlite3
from datetime import datetime, timezone

import pytest

from uea.core.artifact import Artifact
from uea.core.case import Case
from uea.core.case_db import CaseDB, EvidenceRecord
from uea.core.evidence import open_evidence
from uea.core.runner import MAX_WARNINGS, ParserInfo, run_all, run_parser

log = logging.getLogger("uea.parsers.test_dummy")


def warning_parser(evidence, evidence_id):
    log.warning("could not read %s: %s", "/Users/bob/NTUSER.DAT", "damaged hive")
    return [Artifact(timestamp=datetime(2026, 11, 21, tzinfo=timezone.utc), source="windows",
                     artifact_type="other", description="x", evidence_id=evidence_id)]


def failing_parser(evidence, evidence_id):
    log.warning("first file was damaged")
    raise RuntimeError("boom")


def noisy_parser(evidence, evidence_id):
    for i in range(MAX_WARNINGS + 5):
        log.warning("bad record %d", i)
    return []


@pytest.fixture
def case(tmp_path, samples):
    with Case.create(tmp_path / "case", "Warnings", "Hamd") as c:
        c.add_evidence(samples["dir"] / "windows_c_drive")
        yield c


def test_run_parser_collects_warnings(samples):
    with open_evidence(samples["dir"] / "windows_c_drive") as ev:
        res = run_parser(ParserInfo("t.warn", "Warn", warning_parser), ev, "EV001")
        assert res.status == "ok" and len(res.artifacts) == 1
        assert res.warnings == ["could not read /Users/bob/NTUSER.DAT: damaged hive"]

        res = run_parser(ParserInfo("t.fail", "Fail", failing_parser), ev, "EV001")
        assert res.status == "error" and res.warnings == ["first file was damaged"]

        res = run_parser(ParserInfo("t.noisy", "Noisy", noisy_parser), ev, "EV001")
        assert len(res.warnings) == MAX_WARNINGS + 1 and "5 more" in res.warnings[-1]

    # the handler is removed again after each run
    assert not logging.getLogger("uea.parsers").handlers


def test_warnings_saved_with_parser_run(case, monkeypatch):
    infos = [ParserInfo("t.warn", "Warn", warning_parser), ParserInfo("t.fail", "Fail",
                                                                      failing_parser)]
    monkeypatch.setattr(case, "parsers", lambda: infos)
    case.run_parsers("EV001")
    runs = {r["parser"]: r for r in case.db.parser_runs()}
    assert runs["t.warn"]["warnings"] == ["could not read /Users/bob/NTUSER.DAT: damaged hive"]
    assert runs["t.fail"]["status"] == "error"
    assert {r["parser"] for r in case.db.parser_issues()} == {"t.warn", "t.fail"}
    assert "2 parser(s) with warnings" in case.db.custody()[-1]["notes"]

    # a clean re-run clears the issue for that parser
    monkeypatch.setattr(case, "parsers", lambda: [ParserInfo("t.warn", "Warn",
                                                             lambda ev, eid: [])])
    case.run_parsers("EV001")
    assert {r["parser"] for r in case.db.parser_issues()} == {"t.fail"}


def test_old_case_database_is_upgraded(tmp_path):
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.executescript("""
        CREATE TABLE parser_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, evidence_id TEXT,
            parser TEXT, started_at TEXT, finished_at TEXT, status TEXT,
            artifact_count INTEGER DEFAULT 0, error TEXT);
        INSERT INTO parser_runs (evidence_id, parser, started_at, status)
            VALUES ('EV001', 'old.parser', '2026-12-01T00:00:00+00:00', 'ok');
    """)
    old.commit()
    old.close()
    db = CaseDB(path)
    assert db.parser_runs()[0]["warnings"] == []
    assert db.conn.execute("PRAGMA user_version").fetchone()[0] == 2
    db.close()


def test_run_all_for_gui_skips_imported_results(case, monkeypatch):
    case.db.add_evidence(EvidenceRecord("EV002", "plaso.csv", "timeline CSV (Plaso)", None,
                                        None, None, "2026-12-01T00:00:00+00:00"))
    case.db.add_evidence(EvidenceRecord("EV003", str(case.folder / "gone.dd"), "raw", None,
                                        None, None, "2026-12-01T00:00:00+00:00"))
    monkeypatch.setattr(Case, "parsers",
                        lambda self: [ParserInfo("t.warn", "Warn", warning_parser)])
    results = run_all(case.db)
    by_ev = {}
    for ev, r in results:
        by_ev.setdefault(ev, []).append(r)
    assert set(by_ev) == {"EV001", "EV003"}  # the imported CSV is not parsed
    assert by_ev["EV001"][0].warnings and by_ev["EV003"][0].status == "error"


def test_report_lists_parser_problems(case, monkeypatch):
    pytest.importorskip("jinja2")
    from uea.reporting.report import CaseInfo, build_report, render_html

    monkeypatch.setattr(case, "parsers", lambda: [ParserInfo("t.warn", "Warn", warning_parser)])
    case.run_parsers("EV001")
    data = build_report(CaseInfo(), case.db.timeline(), db=case.db)
    assert data.parser_issues[0]["parser"] == "t.warn"
    html = render_html(data)
    assert "Parser problems" in html and "damaged hive" in html


def test_run_left_running_is_marked_interrupted(case, monkeypatch):
    # a run that was stopped (Ctrl+C) stays "running" until the next parse of that evidence
    case.db.start_parser_run("EV001", "t.stopped")
    monkeypatch.setattr(case, "parsers", lambda: [ParserInfo("t.ok", "OK",
                                                             lambda ev, eid: [])])
    case.run_parsers("EV001")
    runs = {r["parser"]: r for r in case.db.parser_runs()}
    assert runs["t.stopped"]["status"] == "interrupted"
    assert runs["t.ok"]["status"] == "ok"
    assert [r["parser"] for r in case.db.parser_issues()] == ["t.stopped"]
