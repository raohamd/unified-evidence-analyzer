from datetime import datetime, timedelta, timezone

import pytest

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.case_db import CaseDB


def make(**kw):
    base = dict(
        timestamp=datetime(2024, 5, 1, 10, 0, tzinfo=timezone(timedelta(hours=5))),
        source="windows",
        artifact_type="prefetch",
        description="CMD.EXE executed",
        evidence_id="EV001",
    )
    base.update(kw)
    return Artifact(**base)


def test_normalises_to_utc_and_enums():
    a = make()
    assert a.timestamp.utcoffset() == timedelta(0)
    assert a.timestamp.hour == 5
    assert a.source is SourcePlatform.WINDOWS
    assert a.artifact_type is ArtifactType.PREFETCH


def test_rejects_naive_timestamp():
    with pytest.raises(ValueError):
        make(timestamp=datetime(2024, 1, 1))


def test_roundtrip_dict():
    a = make(extra={"run_count": 3})
    assert Artifact.from_dict(a.to_dict()) == a


def test_case_db_timeline(tmp_path):
    db = CaseDB(tmp_path / "case.db")
    db.conn.execute(
        "INSERT INTO evidence (evidence_id, path, kind, added_at)"
        " VALUES ('EV001','x.dd','raw','now')"
    )
    later = make(timestamp=datetime(2024, 6, 1, tzinfo=timezone.utc))
    earlier = make()
    db.add_artifacts([later, earlier])
    tl = db.timeline()
    assert [a.artifact_id for a in tl] == [earlier.artifact_id, later.artifact_id]
    db.close()
