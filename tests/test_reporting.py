import hashlib
import json
from datetime import datetime, timezone

import pytest

from uea.core.artifact import Artifact
from uea.core.case_db import CaseDB, EvidenceRecord
from uea.gui.filters import TimelineFilter
from uea.gui.sample_data import SAMPLE_CASE, populate_case_db
from uea.reporting.bookmarks import BookmarkStore, add_demo_bookmarks
from uea.reporting.export import write_csv, write_json

pytest.importorskip("jinja2")

from uea.reporting.report import (  # noqa: E402
    CaseInfo,
    build_report,
    render_html,
    write_html,
    write_pdf,
)


@pytest.fixture
def db():
    d = CaseDB(":memory:")
    populate_case_db(d)
    add_demo_bookmarks(BookmarkStore(d), d.timeline())
    yield d
    d.close()


def test_html_report_contains_all_sections(db, tmp_path):
    data = build_report(CaseInfo(**SAMPLE_CASE), db.timeline(), db=db)
    out = tmp_path / "r.html"
    sha = write_html(data, out)
    assert sha == hashlib.sha256(out.read_bytes()).hexdigest()
    html = out.read_text(encoding="utf-8")
    for heading in ("Executive summary", "Case details", "Evidence items and integrity",
                    "Attack narrative", "Key findings", "Indicators of compromise",
                    "Cross-device correlation", "Anomalies", "Examiner bookmarks",
                    "Activity overview", "Unified timeline", "Chain of custody",
                    "s declaration", "MITRE ATT&amp;CK techniques observed", "Glossary",
                    "Examiner activity log"):
        assert heading in html, heading
    assert SAMPLE_CASE["case_number"] in html
    assert "2024-03-02 05:05:00 UTC" in html          # PKT source time shown as UTC
    assert html.count('<tr class="flag">') + html.count('<tr class="bm">') == len(
        set(data.flags) | set(data.bookmarks))
    assert "T1070.001" in html and "attack.mitre.org/techniques/T1070/001/" in html
    assert "<svg" in html                              # activity chart
    assert "Request the physical device" in html       # bookmark note
    assert data.fingerprint in html                    # report verification
    assert (tmp_path / "r.html.sha256").read_text().startswith(sha)
    assert "4C530001230517" in html                    # IOC table
    assert "First use of USB device" in html           # anomaly


def test_html_is_escaped():
    evil = Artifact(timestamp=datetime(2024, 1, 1, tzinfo=timezone.utc), source="browser",
                    artifact_type="browser_history", evidence_id="EV001",
                    description='<script>alert("x")</script>')
    html = render_html(build_report(CaseInfo(), [evil]))
    assert '<script>alert("x")</script>' not in html
    assert "&lt;script&gt;" in html


def test_filtered_report_says_so(db):
    arts = db.timeline()
    f = TimelineFilter(text="sms")
    data = build_report(CaseInfo(case_number="T1"), f.apply(arts), db=db,
                        filters=f.describe(), total_artifacts=len(arts))
    html = render_html(data)
    assert f"2 of {len(arts)} artifacts" in html and "Partial report" in html
    assert "Search: sms" in html


def test_hash_verification(tmp_path):
    ev = tmp_path / "disk.dd"
    ev.write_bytes(b"evidence bytes")
    good = hashlib.sha256(b"evidence bytes").hexdigest()
    d = CaseDB(":memory:")
    added = "2024-01-01T00:00:00+00:00"
    for ev_id, path, sha in [("EV001", str(ev), good),
                             ("EV002", str(ev), "0" * 64),
                             ("EV003", str(tmp_path / "gone.dd"), good)]:
        d.add_evidence(EvidenceRecord(ev_id, path, "raw", "", "", sha, added))
    data = build_report(CaseInfo(), [], db=d, verify_hashes=True)
    assert [e["verify"] for e in data.evidence] == ["verified", "mismatch", "missing"]
    html = render_html(data)
    assert "✔ Verified" in html and "✘ MISMATCH" in html
    d.close()


def test_bookmarks_store_roundtrip(db):
    store = BookmarkStore(db)
    assert len(store.all()) == 3
    a = db.timeline()[0]
    store.set(a.artifact_id, "first note", "Ali")
    store.set(a.artifact_id, "edited note", "Ali")
    assert store.all()[a.artifact_id]["note"] == "edited note"
    store.remove(a.artifact_id)
    assert a.artifact_id not in store.all()


def test_csv_and_json_export(db, tmp_path):
    arts = db.timeline()
    marks = BookmarkStore(db).all()
    sha = write_csv(arts, tmp_path / "t.csv", marks)
    assert sha == hashlib.sha256((tmp_path / "t.csv").read_bytes()).hexdigest()
    text = (tmp_path / "t.csv").read_text(encoding="utf-8-sig")
    assert text.splitlines()[0].startswith("timestamp_utc,platform")
    write_json(arts, tmp_path / "t.json", marks)
    rows = json.loads((tmp_path / "t.json").read_text(encoding="utf-8"))
    assert len(rows) == len(arts)
    assert sum(r["bookmarked"] == "yes" for r in rows) == 3
    assert any("T1052.001" in r["attack_techniques"] for r in rows)


def test_pdf_mode_markup_renders(db):
    html = render_html(build_report(CaseInfo(), db.timeline(), db=db), pdf=True)
    assert "<script" not in html and 'border="1"' in html and "<svg" not in html


def test_pdf_export(db, tmp_path):
    pytest.importorskip("PySide6")
    out = tmp_path / "r.pdf"
    write_pdf(build_report(CaseInfo(**SAMPLE_CASE), db.timeline(), db=db), out)
    assert out.read_bytes().startswith(b"%PDF")
