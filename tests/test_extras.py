"""Tests for Sigma rules, hash sets, conclusions, the graph, Word export, YARA and imports."""

import hashlib
from datetime import datetime, timezone

import pytest

from uea.core.artifact import Artifact
from uea.core.case_db import CaseDB
from uea.gui.sample_data import SAMPLE_CASE, populate_case_db, sample_artifacts
from uea.importers.case_import import next_evidence_id, register_import
from uea.importers.timeline_csv import import_timeline_csv
from uea.reporting import sigma, yara_scan
from uea.reporting.analysis import classify
from uea.reporting.graph import build_graph, graph_svg
from uea.reporting.hashsets import (
    KNOWN_BAD,
    KNOWN_GOOD,
    HashSetStore,
    is_known_good,
    read_hash_file,
)
from uea.reporting.notes import SECTIONS, CaseNotes, add_demo_notes


@pytest.fixture
def db():
    d = CaseDB(":memory:")
    populate_case_db(d)
    yield d
    d.close()


def _art(desc, **kw):
    kw.setdefault("source", "windows")
    kw.setdefault("artifact_type", "other")
    return Artifact(timestamp=datetime(2024, 3, 14, 10, tzinfo=timezone.utc), description=desc,
                    evidence_id="EV009", **kw)


# ------------------------------------------------------------------ Sigma

needs_yaml = pytest.mark.skipif(not sigma.available(), reason="pip install pyyaml")


@needs_yaml
def test_bundled_sigma_rules_load_and_match():
    titles = {r.title for r in sigma.rules()}
    assert "Windows command shell executed" in titles and not sigma.errors()
    hits = {h.title for a in sample_artifacts() for h in sigma.match(a)}
    assert hits == {"Windows command shell executed", "Message asking to delete or wipe data",
                    "Failed logon to a built-in administrator account",
                    "Hidden file with encrypted or packed content"}


@needs_yaml
def test_sigma_condition_language():
    rule = sigma.parse_rule({
        "title": "t", "tags": ["attack.exfiltration", "attack.t1567.002"],
        "logsource": {"product": "windows"},
        "detection": {"sel_a": {"description|contains|all": ["rclone", "copy"]},
                      "sel_b": {"user|startswith": "adm"},
                      "filter": ["harmless"],
                      "condition": "(1 of sel_*) and not filter"},
    })
    assert rule.technique == "T1567.002" and rule.tactic == "Exfiltration"
    assert rule.matches(_art("rclone copy C:\\data remote:"))
    assert rule.matches(_art("anything", user="administrator"))
    assert not rule.matches(_art("rclone copy harmless test"))
    assert not rule.matches(_art("rclone only"))
    assert not rule.matches(_art("rclone copy", source="linux"))  # logsource.product


@needs_yaml
def test_sigma_finding_does_not_duplicate_technique():
    a = _art("rclone copy done, 7z a archive", artifact_type="prefetch")
    found = classify(a)
    techs = [f.technique for f in found if f.technique]
    assert len(techs) == len(set(techs))
    assert any(f.category == "Sigma rule" and f.rule for f in found)


@needs_yaml
def test_sigma_rules_dir(tmp_path):
    (tmp_path / "mine.yml").write_text(
        "title: Custom test rule\ndetection:\n  s:\n    - zebra\n  condition: s\n",
        encoding="utf-8")
    (tmp_path / "broken.yml").write_text("title: [unclosed\n", encoding="utf-8")
    try:
        assert sigma.load_rules_dir(tmp_path) == 1
        assert any(h.title == "Custom test rule" for h in sigma.match(_art("a zebra")))
        assert any("broken.yml" in e for e in sigma.errors())
    finally:
        sigma._extra_dirs.clear()
        sigma.reset()


# ------------------------------------------------------------------ hash sets

def test_hash_sets(db, tmp_path):
    arts = db.timeline()
    bad_hash = arts[0].source_hash
    good_hash = next(a.source_hash for a in arts if a.source_hash != bad_hash)
    lst = tmp_path / "bad.txt"
    lst.write_text(f"{bad_hash.upper()}  evil.exe\nnot-a-hash\n", encoding="utf-8")
    nsrl = tmp_path / "NSRLFile.txt"
    nsrl.write_text('"SHA-1","MD5","FileName"\n'
                    f'"{"a" * 40}","{good_hash[:32]}","x.dll"\n', encoding="utf-8")
    assert read_hash_file(lst) == [bad_hash]
    assert read_hash_file(nsrl) == ["a" * 40, good_hash[:32]]

    store = HashSetStore(db)
    assert store.load_file(lst, KNOWN_BAD, "malware") == 1
    store.add([good_hash], KNOWN_GOOD, "nsrl")
    bad, good = store.tag(arts)
    assert bad >= 1 and good >= 1
    flagged = [a for a in arts if any(f.category == "Known-bad hash" for f in classify(a))]
    assert flagged and all(a.source_hash == bad_hash for a in flagged)
    assert any(is_known_good(a) for a in arts)
    assert ("malware", KNOWN_BAD, 1) in store.sets()


# ------------------------------------------------------------------ conclusions / graph

def test_case_notes(db):
    notes = CaseNotes(db)
    notes.set("summary", "  Line one\nLine two  ", "Ali")
    notes.set("conclusions", "")
    assert notes.get("summary") == "Line one\nLine two"
    assert notes.for_report() == [("Summary of findings", "Line one\nLine two")]
    add_demo_notes(notes)
    assert len(notes.for_report()) == len(SECTIONS)
    with pytest.raises(ValueError):
        notes.set("nope", "x")


def test_graph(db):
    arts = db.timeline()
    g = build_graph(arts)
    assert [n.label for n in g.exhibits] == ["EV001", "EV002", "EV003", "EV004"]
    assert any(n.label == "jdoe" for n in g.users)
    assert any(n.linked and n.label == "q1.tgz" for n in g.iocs)
    svg = graph_svg(g)
    assert svg.startswith("<svg") and "q1.tgz" in svg
    assert graph_svg(build_graph([])) == ""


# ------------------------------------------------------------------ reports

def test_html_report_has_conclusions_and_graph(db, tmp_path):
    pytest.importorskip("jinja2")
    from uea.reporting.report import CaseInfo, build_report, render_html

    add_demo_notes(CaseNotes(db))
    data = build_report(CaseInfo(**SAMPLE_CASE), db.timeline(), db=db)
    html = render_html(data)
    assert "Examiner&#39;s conclusions" in html and "finance share" in html
    assert "Relationship graph" in html and 'aria-label="Relationship graph"' in html
    assert "Sigma rule(s)" in html
    assert '<span class="no">15.</span>' in html          # 15 numbered sections
    pdf_html = render_html(data, pdf=True)
    assert "Relationship graph" in pdf_html
    assert "<svg" not in pdf_html.split("Relationship")[1][:2000]


def test_docx_report(db, tmp_path):
    pytest.importorskip("docx")
    from docx import Document

    from uea.reporting.docx_report import write_docx
    from uea.reporting.report import CaseInfo, build_report

    add_demo_notes(CaseNotes(db))
    data = build_report(CaseInfo(**SAMPLE_CASE), db.timeline(), db=db)
    out = tmp_path / "r.docx"
    sha = write_docx(data, out)
    assert sha == hashlib.sha256(out.read_bytes()).hexdigest()
    assert (tmp_path / "r.docx.sha256").read_text().startswith(sha)
    doc = Document(str(out))
    text = "\n".join(p.text for p in doc.paragraphs)
    for heading in ("Executive summary", "Examiner's conclusions", "Evidence items",
                    "Key findings", "Chain of custody", "Glossary"):
        assert heading in text, heading
    cells = " ".join(c.text for t in doc.tables for r in t.rows for c in r.cells)
    assert "T1070.001" in cells and SAMPLE_CASE["case_number"] in cells


# ------------------------------------------------------------------ import into a case

def test_register_import(tmp_path):
    db = CaseDB(tmp_path / "c.db")
    csv_path = tmp_path / "p.csv"
    csv_path.write_text("SourceFilename,ExecutableName,RunCount,LastRun\n"
                        "x.pf,RCLONE.EXE,3,2024-03-14 10:00:00\n", encoding="utf-8")
    assert next_evidence_id(db) == "EV001"
    ev = register_import(db, csv_path, import_timeline_csv(csv_path, "tmp"), examiner="Ali")
    assert ev == "EV001" and next_evidence_id(db) == "EV002"
    assert [a.evidence_id for a in db.timeline()] == ["EV001"]
    row = db.conn.execute("SELECT kind, sha256 FROM evidence").fetchone()
    assert "PECmd" in row[0] and len(row[1]) == 64
    assert "Timeline imported" in [r[0] for r in db.conn.execute("SELECT action FROM custody_log")]
    db.close()


# ------------------------------------------------------------------ YARA

@pytest.mark.skipif(not yara_scan.available(), reason="pip install yara-python")
def test_yara_scan(tmp_path):
    folder = tmp_path / "export"
    folder.mkdir()
    (folder / "tool.bin").write_bytes(b"xx sekurlsa::logonpasswords gentilkiwi xx")
    (folder / "clean.txt").write_text("nothing here", encoding="utf-8")
    arts = yara_scan.scan_folder(folder, "EV010")
    assert len(arts) == 1
    a = arts[0]
    assert a.extra["yara"] == ["Mimikatz_Strings"] and a.extra["yara_attack"] == ["T1003.001"]
    found = classify(a)
    assert any(f.category == "YARA match" and f.technique == "T1003.001" for f in found)
