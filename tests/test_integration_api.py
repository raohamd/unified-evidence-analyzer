"""The parts of the core that the parsers, GUI and reports build on."""

import sqlite3
import threading
from datetime import datetime, timezone

import pytest

from uea.core import timeutil
from uea.core.artifact import Artifact, ArtifactType
from uea.core.case import Case
from uea.core.evidence import open_evidence
from uea.core.runner import ParserInfo, discover_parsers, run_parser
from uea.parsers.browser_android_macos import example_sqlite_parser
from uea.parsers.windows_linux import example_parser


def art(minute, desc="event", **kw):
    fields = {"source": "windows", "artifact_type": "other", "evidence_id": "EV001", **kw}
    return Artifact(timestamp=datetime(2026, 11, 21, 22, minute, tzinfo=timezone.utc),
                    description=desc, **fields)


@pytest.fixture
def case(tmp_path, samples):
    with Case.create(tmp_path / "case", "API", "Hamd") as c:
        c.add_evidence(samples["dir"] / "windows_c_drive")
        yield c


# ------------------------------------------------------------------ parser helpers
@pytest.mark.parametrize("module, count", [(example_parser, 2), (example_sqlite_parser, 3)])
def test_templates_work(samples, module, count):
    with open_evidence(samples["dir"] / "windows_c_drive") as ev:
        res = run_parser(ParserInfo("templates.x", module.NAME, module.parse), ev, "EV001")
    assert res.status == "ok", res.error
    assert len(res.artifacts) == count
    assert {a.parser for a in res.artifacts} == {"templates.x"}


def test_sqlite_template_converts_time(samples):
    with open_evidence(samples["dir"] / "windows_c_drive") as ev:
        arts = example_sqlite_parser.parse(ev, "EV001")
    upload = [a for a in arts if a.extra["url"].endswith("/upload")][0]
    assert upload.timestamp == datetime(2026, 11, 21, 22, 41, tzinfo=timezone.utc)


def test_open_sqlite_includes_wal_and_leaves_evidence_alone(tmp_path):
    folder = tmp_path / "ev"
    folder.mkdir()
    writer = sqlite3.connect(folder / "a.db")
    writer.execute("PRAGMA journal_mode=WAL")
    writer.execute("CREATE TABLE t (x)")
    writer.execute("INSERT INTO t VALUES (42)")
    writer.commit()  # still only in a.db-wal, because the connection stays open
    before = {p.name: p.read_bytes() for p in folder.iterdir() if not p.name.endswith("-shm")}
    with open_evidence(folder) as ev, ev.open_sqlite("/a.db") as db:
        assert db.execute("SELECT x FROM t").fetchone()["x"] == 42
    assert before == {p.name: p.read_bytes() for p in folder.iterdir()
                      if not p.name.endswith("-shm")}
    writer.close()


def test_time_converters():
    expected = datetime(2026, 11, 21, 22, 0, tzinfo=timezone.utc)
    unix = int(expected.timestamp())
    since_1601 = unix + 11_644_473_600
    assert timeutil.from_unix(unix) == expected
    assert timeutil.from_unix_ms(unix * 1000) == expected
    assert timeutil.from_prtime(unix * 10**6) == expected
    assert timeutil.from_webkit(since_1601 * 10**6) == expected
    assert timeutil.from_filetime(since_1601 * 10**7) == expected
    assert timeutil.from_cocoa(unix - 978_307_200) == expected
    assert timeutil.from_webkit(0) is None
    assert timeutil.from_filetime(2**63) is None


def test_broken_module_does_not_stop_the_others(tmp_path, monkeypatch, samples):
    pkg = tmp_path / "fakeparsers"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "broken.py").write_text("import module_that_does_not_exist\n")
    (pkg / "works.py").write_text("def parse(evidence, evidence_id):\n    return []\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    broken, works = discover_parsers("fakeparsers")
    with open_evidence(samples["dir"] / "windows_c_drive") as ev:
        res = run_parser(broken, ev, "EV001")
        assert res.status == "error" and "module_that_does_not_exist" in res.error
        assert run_parser(works, ev, "EV001").status == "ok"


# ------------------------------------------------------------------ running parsers again
def test_reparsing_does_not_duplicate(case):
    case.run_parsers("EV001")
    first = case.db.count_artifacts()
    case.run_parsers("EV001")
    assert case.db.count_artifacts() == first > 0


def test_failed_rerun_keeps_earlier_artifacts(case, monkeypatch):
    state = {"fail": False}

    def flaky(ev, eid):
        if state["fail"]:
            raise RuntimeError("boom")
        return [art(1)]

    monkeypatch.setattr("uea.core.case.discover_parsers",
                        lambda: [ParserInfo("x.flaky", "flaky", flaky)])
    case.run_parsers("EV001")
    state["fail"] = True
    assert case.run_parsers("EV001")[0].status == "error"
    assert case.db.count_artifacts() == 1


# ------------------------------------------------------------------ queries for the GUI
def test_filters_pages_and_counts(case):
    case.db.add_artifacts([
        art(1, "alpha", user="bob"), art(2, "beta", source="linux"),
        art(3, "gamma", source="browser", artifact_type="browser_history", user="carol"),
        art(4, "100% done"), art(5, "100 done"),
    ])
    db = case.db
    assert [a.description for a in db.timeline(limit=2, offset=1)] == ["beta", "gamma"]
    assert db.timeline(newest_first=True, limit=1)[0].description == "100 done"
    assert db.count_artifacts(source=["linux", "browser"]) == 2
    assert db.count_artifacts(user="bob") == 1
    assert db.count_artifacts(source=[]) == 0
    assert [a.description for a in db.timeline(search="100%")] == ["100% done"]
    values = db.filter_values()
    assert values["source"] == ["browser", "linux", "windows"]
    assert values["user"] == ["bob", "carol"]
    one = db.timeline(search="gamma")[0]
    assert db.get_artifact(one.artifact_id) == one
    with pytest.raises(KeyError):
        db.get_artifact("nope")


def test_histogram(case):
    case.db.add_artifacts([art(1), art(1), art(2, source="linux")])
    assert case.db.histogram() == [("2026-11-21", 3)]
    assert case.db.histogram("minute", source="windows") == [("2026-11-21T22:01", 2)]
    with pytest.raises(ValueError):
        case.db.histogram("century")


def test_report_data(case):
    case.run_parsers("EV001")
    data = case.db.report_data(search="Prefetch")
    assert data["case"]["name"] == "API"
    assert data["evidence"][0].sha256
    assert data["artifacts"] and all("Prefetch" in a.source_path for a in data["artifacts"])
    assert data["custody_log"] and data["parser_runs"] and data["stats"]


def test_worker_thread_with_its_own_case(case):
    errors = []

    def work():
        try:
            with Case.open(case.folder) as mine:
                mine.run_parsers("EV001")
        except Exception as e:  # noqa: BLE001 - reported by the assert below
            errors.append(e)

    t = threading.Thread(target=work)
    t.start()
    t.join()
    assert errors == []
    assert case.db.count_artifacts() > 0


@pytest.mark.parametrize("name", ["windows_c_drive", "macos_collection.zip",
                                  "android_backup.ab", "usb_stick.dd", "usb_stick.E01"])
def test_path_based_parsers_can_use_any_evidence(samples, name):
    """walk() -> str(entry) -> open_file() and stat() work on every kind of evidence."""
    with open_evidence(samples["dir"] / name) as ev:
        files = [e for e in ev.walk() if not e.is_dir and not e.deleted and e.mtime]
        assert files
        for e in files:
            assert str(e) == e.path
            with ev.open_file(str(e)) as f:
                assert len(f.read()) == e.size
            st = ev.stat(str(e))
            assert st.mtime == e.mtime
            assert st.st_mtime == e.mtime.timestamp()


def test_instant_message_type_is_stored(case):
    case.db.add_artifacts([art(1, source="android",
                               artifact_type=ArtifactType.INSTANT_MESSAGE)])
    rows = case.db.timeline(artifact_type="instant_message")
    assert [r.artifact_type for r in rows] == [ArtifactType.INSTANT_MESSAGE]
