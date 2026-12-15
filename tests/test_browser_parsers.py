"""Tests for the Chrome/Edge and Firefox parsers.

The sample databases are built here with the real table layouts and synthetic data,
so no evidence or personal data is committed to the repo.
"""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from uea.core.artifact import ArtifactType, SourcePlatform
from uea.parsers.browser_android_macos import chrome, firefox
from uea.parsers.browser_android_macos._common import (
    cocoa_to_utc,
    prtime_to_utc,
    sha256_file,
    unix_ms_to_utc,
    user_from_path,
    webkit_to_utc,
)

UTC = timezone.utc
T1 = datetime(2024, 3, 2, 14, 5, 30, tzinfo=UTC)
T2 = datetime(2024, 3, 2, 14, 7, 0, tzinfo=UTC)


def webkit(dt):  # datetime -> Chrome time
    return int((dt.timestamp() + 11_644_473_600) * 1_000_000)


def prtime(dt):  # datetime -> Firefox time
    return int(dt.timestamp() * 1_000_000)


# --------------------------------------------------------------------------- timestamps


def test_timestamp_converters():
    assert webkit_to_utc(webkit(T1)) == T1
    assert prtime_to_utc(prtime(T1)) == T1
    assert unix_ms_to_utc(int(T1.timestamp() * 1000)) == T1
    assert cocoa_to_utc(T1.timestamp() - 978_307_200) == T1
    assert webkit_to_utc(0) is None and prtime_to_utc(None) is None


def test_user_from_path():
    assert user_from_path("/Users/alice/AppData/Local/x") == "alice"
    assert user_from_path("C:\\Users\\Bob\\AppData\\x") == "Bob"
    assert user_from_path("/home/carol/.mozilla/x") == "carol"
    assert user_from_path("/Users/Public/x") is None


# --------------------------------------------------------------------------- Chrome


def make_chrome_history(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
            visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);
        CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER,
            from_visit INTEGER, transition INTEGER, segment_id INTEGER, visit_duration INTEGER);
        CREATE TABLE downloads (id INTEGER PRIMARY KEY, guid VARCHAR, current_path LONGVARCHAR,
            target_path LONGVARCHAR, start_time INTEGER, received_bytes INTEGER,
            total_bytes INTEGER, state INTEGER, danger_type INTEGER, interrupt_reason INTEGER,
            end_time INTEGER, opened INTEGER, referrer VARCHAR, tab_url VARCHAR,
            mime_type VARCHAR);
        CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url LONGVARCHAR,
            PRIMARY KEY (id, chain_index));
        """
    )
    con.execute("INSERT INTO urls VALUES (1,'https://example.com/','Example Domain',2,1,?,0)",
                (webkit(T2),))
    con.execute("INSERT INTO urls VALUES (2,'https://no-title.test/page',NULL,1,0,?,0)",
                (webkit(T1),))
    # transition 0x30000001 = TYPED with qualifier bits set
    con.execute("INSERT INTO visits VALUES (10,1,?,0,?,0,5000000)", (webkit(T2), 0x30000001))
    con.execute("INSERT INTO visits VALUES (11,2,?,0,0,0,0)", (webkit(T1),))
    con.execute("INSERT INTO visits VALUES (12,1,0,0,0,0,0)")  # no timestamp: skipped
    con.execute(
        "INSERT INTO downloads VALUES (1,'g','C:\\Users\\alice\\Downloads\\tool.exe',"
        "'C:\\Users\\alice\\Downloads\\tool.exe',?,1024,1024,1,0,0,?,1,"
        "'https://example.com/','https://example.com/','application/octet-stream')",
        (webkit(T1), webkit(T2)),
    )
    con.execute("INSERT INTO downloads_url_chains VALUES (1,0,'https://example.com/dl')")
    con.execute("INSERT INTO downloads_url_chains VALUES (1,1,'https://cdn.example.com/tool.exe')")
    con.commit()
    con.close()
    return path


def test_chrome_history_db(tmp_path):
    db = make_chrome_history(tmp_path / "History")
    arts = chrome.parse_history_db(db, "EV001")
    visits = [a for a in arts if a.artifact_type is ArtifactType.BROWSER_HISTORY]
    downloads = [a for a in arts if a.artifact_type is ArtifactType.BROWSER_DOWNLOAD]

    assert len(visits) == 2 and len(downloads) == 1
    assert [v.timestamp for v in visits] == [T1, T2]  # sorted, UTC
    assert all(a.timestamp.utcoffset().total_seconds() == 0 for a in arts)
    assert all(a.source is SourcePlatform.BROWSER for a in arts)

    typed = visits[1]
    assert typed.extra["transition"] == "typed"
    assert typed.extra["visit_duration_s"] == 5.0
    assert "Example Domain" in typed.description
    assert "no-title.test" in visits[0].description  # falls back to URL

    dl = downloads[0]
    assert dl.timestamp == T1
    assert dl.extra["url"] == "https://cdn.example.com/tool.exe"
    assert dl.extra["url_chain"][0] == "https://example.com/dl"
    assert dl.extra["state"] == "complete"
    assert dl.extra["end_time"] == T2.isoformat()
    assert "tool.exe" in dl.description
    assert dl.source_hash == sha256_file(db)
    for a in arts:
        json.dumps(a.extra)  # must be JSON-serialisable for the case DB


def test_chrome_parse_folder_detects_edge_user_and_leaves_evidence_untouched(tmp_path):
    root = tmp_path / "evidence"
    db = make_chrome_history(
        root / "Users/alice/AppData/Local/Microsoft/Edge/User Data/Default/History"
    )
    (root / "Users/alice/notes.txt").write_text("not a browser file")
    before = sha256_file(db)

    arts = chrome.parse(root, "EV002")

    assert len(arts) == 3
    assert all(a.extra["browser"] == "Edge" for a in arts)
    assert all(a.user == "alice" and a.evidence_id == "EV002" for a in arts)
    assert arts[0].source_path.endswith("/Edge/User Data/Default/History")
    assert arts[0].extra["profile"] == "Default"
    assert sha256_file(db) == before  # read-only
    assert sorted(p.name for p in db.parent.iterdir()) == ["History"]  # no journal left


def test_chrome_ignores_non_sqlite_history(tmp_path):
    (tmp_path / "History").write_text("plain text file named History")
    assert chrome.parse(tmp_path, "EV003") == []


class FakeImage:
    """Stands in for the future core evidence API: walk() + open_file()."""

    def __init__(self, files: dict[str, bytes]):
        self.files = files

    def walk(self):
        return list(self.files)

    def open_file(self, path):
        return self.files[path]


def test_chrome_parse_image_api(tmp_path):
    db = make_chrome_history(tmp_path / "History")
    image = FakeImage({
        "/Users/bob/Library/Application Support/Google/Chrome/Profile 1/History": db.read_bytes(),
        "/Users/bob/other.txt": b"x",
    })
    arts = chrome.parse(image, "EV004")
    assert len(arts) == 3
    assert arts[0].extra["browser"] == "Chrome" and arts[0].user == "bob"
    assert arts[0].extra["profile"] == "Profile 1"


# --------------------------------------------------------------------------- Firefox


def make_places(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
            rev_host LONGVARCHAR, visit_count INTEGER, hidden INTEGER, typed INTEGER,
            frecency INTEGER, last_visit_date INTEGER, guid TEXT);
        CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER,
            place_id INTEGER, visit_date INTEGER, visit_type INTEGER, session INTEGER);
        CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY, name VARCHAR(32));
        CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER,
            anno_attribute_id INTEGER, content LONGVARCHAR, flags INTEGER, expiration INTEGER,
            type INTEGER, dateAdded INTEGER, lastModified INTEGER);
        """
    )
    con.execute("INSERT INTO moz_places VALUES (1,'https://www.mozilla.org/','Mozilla',"
                "'gro.allizom.www.',1,0,1,100,?,'a')", (prtime(T1),))
    con.execute("INSERT INTO moz_places VALUES (2,'https://dl.test/report.pdf',NULL,"
                "'tset.ld.',0,0,0,0,NULL,'b')")
    con.execute("INSERT INTO moz_historyvisits VALUES (1,0,1,?,2,0)", (prtime(T1),))
    con.execute("INSERT INTO moz_historyvisits VALUES (2,1,2,?,7,0)", (prtime(T2),))
    con.execute("INSERT INTO moz_anno_attributes VALUES (1,'downloads/destinationFileURI')")
    con.execute("INSERT INTO moz_anno_attributes VALUES (2,'downloads/metaData')")
    con.execute("INSERT INTO moz_anno_attributes VALUES (3,'other/anno')")
    con.execute("INSERT INTO moz_annos VALUES (1,2,1,"
                "'file:///home/carol/Downloads/My%20Report.pdf',0,4,3,?,?)",
                (prtime(T2), prtime(T2)))
    meta = json.dumps({"state": 1, "endTime": int(T2.timestamp() * 1000) + 3000,
                       "fileSize": 2048})
    con.execute("INSERT INTO moz_annos VALUES (2,2,2,?,0,4,3,?,?)",
                (meta, prtime(T2), prtime(T2)))
    con.commit()
    con.close()
    return path


def test_firefox_places(tmp_path):
    root = tmp_path / "evidence"
    db = make_places(root / "home/carol/.mozilla/firefox/ab12.default-release/places.sqlite")
    before = sha256_file(db)

    arts = firefox.parse(root, "EV010")
    visits = [a for a in arts if a.artifact_type is ArtifactType.BROWSER_HISTORY]
    downloads = [a for a in arts if a.artifact_type is ArtifactType.BROWSER_DOWNLOAD]

    assert len(visits) == 2 and len(downloads) == 1
    assert visits[0].timestamp == T1 and visits[0].extra["transition"] == "typed"
    assert visits[1].extra["transition"] == "download"
    assert "Mozilla" in visits[0].description
    assert all(a.user == "carol" for a in arts)
    assert visits[0].extra["profile"] == "ab12.default-release"

    dl = downloads[0]
    assert dl.timestamp == T2
    assert dl.extra["target_path"] == "/home/carol/Downloads/My Report.pdf"
    assert dl.extra["state"] == "complete" and dl.extra["total_bytes"] == 2048
    assert "My Report.pdf" in dl.description
    assert sha256_file(db) == before
    for a in arts:
        json.dumps(a.extra)


def test_chrome_skips_history_folder_and_unreadable_files(tmp_path):
    """Windows has a *folder* called History; a file that can't be read must not stop the rest."""
    from uea.core.evidence import open_evidence

    root = tmp_path / "evidence"
    (root / "Users/alice/AppData/Local/Microsoft/Windows/History").mkdir(parents=True)
    make_chrome_history(root / "Users/alice/AppData/Local/Google/Chrome/User Data/Default/History")
    make_chrome_history(root / "Users/bob/AppData/Local/Google/Chrome/User Data/Default/History")

    class Flaky:
        """The core evidence object, but bob's History can't be read (like a damaged file)."""

        def __init__(self, ev):
            self._ev = ev

        def __getattr__(self, name):
            return getattr(self._ev, name)

        def open_file(self, path):
            if "/bob/" in path and path.endswith("/History"):
                raise OSError("simulated read error")
            return self._ev.open_file(path)

    with open_evidence(root) as ev:
        arts = chrome.parse(Flaky(ev), "EV001")
    assert len(arts) == 3 and all(a.user == "alice" for a in arts)
