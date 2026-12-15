from datetime import datetime, timedelta, timezone

from uea.core.artifact import ArtifactType, SourcePlatform
from uea.core.case_db import CaseDB
from uea.gui.filters import TimelineFilter, split_terms
from uea.gui.sample_data import SAMPLE_EVIDENCE, populate_case_db, sample_artifacts


def test_sample_data_is_valid_and_sorted():
    arts = sample_artifacts()
    assert len(arts) >= 25
    assert all(a.timestamp.utcoffset() == timedelta(0) for a in arts)
    assert [a.timestamp for a in arts] == sorted(a.timestamp for a in arts)
    platforms = {a.source for a in arts}
    assert {SourcePlatform.WINDOWS, SourcePlatform.LINUX, SourcePlatform.MACOS,
            SourcePlatform.ANDROID, SourcePlatform.BROWSER} <= platforms


def test_sample_case_db_roundtrip(tmp_path):
    db = CaseDB(tmp_path / "case.db")
    populate_case_db(db)
    assert len(db.timeline()) == len(sample_artifacts())
    n_ev = db.conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
    assert n_ev == len(SAMPLE_EVIDENCE)
    assert db.conn.execute("SELECT COUNT(*) FROM custody_log").fetchone()[0] >= n_ev
    db.close()


def test_empty_filter_matches_everything():
    arts = sample_artifacts()
    f = TimelineFilter()
    assert f.is_empty
    assert f.apply(arts) == arts
    assert f.describe() == []


def test_platform_and_type_filters():
    arts = sample_artifacts()
    f = TimelineFilter(platforms={SourcePlatform.ANDROID})
    out = f.apply(arts)
    assert out and all(a.source is SourcePlatform.ANDROID for a in out)

    f = TimelineFilter(types={ArtifactType.PREFETCH, ArtifactType.SMS})
    out = f.apply(arts)
    assert {a.artifact_type for a in out} == {ArtifactType.PREFETCH, ArtifactType.SMS}

    assert TimelineFilter(platforms=set()).apply(arts) == []


def test_date_range_is_inclusive_and_utc():
    arts = sample_artifacts()
    day2 = datetime(2024, 3, 2, tzinfo=timezone.utc)
    f = TimelineFilter(start=day2, end=day2 + timedelta(days=1) - timedelta(seconds=1))
    out = f.apply(arts)
    assert out and all(a.timestamp.date() == day2.date() for a in out)
    # naive bounds are read as UTC
    g = TimelineFilter(start=datetime(2024, 3, 2), end=datetime(2024, 3, 2, 23, 59, 59))
    assert g.apply(arts) == out
    # local-time bound converted to UTC: 10:05 PKT == 05:05 UTC
    pkt = timezone(timedelta(hours=5))
    exact = TimelineFilter(start=datetime(2024, 3, 2, 10, 5, tzinfo=pkt),
                           end=datetime(2024, 3, 2, 5, 5, tzinfo=timezone.utc)).apply(arts)
    assert [a.description for a in exact] == ["CMD.EXE executed (run count 7)"]


def test_search_terms_and_phrases():
    assert split_terms('  Logon "bad password"  admin ') == ["logon", "bad password", "admin"]
    arts = sample_artifacts()
    # searches description, case-insensitive
    assert len(TimelineFilter(text="usb").apply(arts)) >= 2
    # every term must match
    assert len(TimelineFilter(text="usb robocopy").apply(arts)) == 0
    # extra fields and paths are searchable too
    assert len(TimelineFilter(text="4C530001230517").apply(arts)) == 1
    assert all("mmssms.db" in a.source_path for a in TimelineFilter(text="mmssms").apply(arts))
    assert len(TimelineFilter(text='"bad password"').apply(arts)) == 1


def test_describe_for_report():
    f = TimelineFilter(platforms={SourcePlatform.LINUX}, text="sudo",
                       start=datetime(2024, 3, 1, tzinfo=timezone.utc))
    lines = f.describe()
    assert "Platforms: linux" in lines
    assert "Search: sudo" in lines
    assert "From: 2024-03-01 00:00:00 UTC" in lines
