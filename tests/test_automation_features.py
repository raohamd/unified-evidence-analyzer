"""Tests for Amcache, Shimcache, SRUM, Chrome searches, hash lookup, keyword search,
triage and the plain-English summary (synthetic data only)."""

import hashlib
import io
import json
import sqlite3
import struct
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from wl_samples import filetime

from uea.cli import main
from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.case import Case
from uea.core.filehash import count_file_hashes, lookup_file_hashes
from uea.core.keyword_search import _patterns, document_text, search_bytes
from uea.parsers.browser_android_macos import chrome
from uea.parsers.windows_linux import amcache, lnk, shimcache, srum
from uea.reporting.hashsets import KNOWN_BAD, KNOWN_GOOD, HashSetStore
from uea.reporting.narrative import build_narrative, narrative_text
from uea.reporting.report import CaseInfo, build_report, render_html

UTC = timezone.utc
T1 = datetime(2026, 11, 21, 22, 30, 5, tzinfo=UTC)
T2 = datetime(2026, 11, 20, 9, 0, 0, tzinfo=UTC)


def check(arts):
    assert all(a.timestamp.utcoffset() == timedelta(0) for a in arts)
    for a in arts:
        json.dumps(a.extra)


# --------------------------------------------------------------------------- fake registry

class V:
    def __init__(self, name, value):
        self._name, self._value = name, value

    def name(self):
        return self._name

    def value(self):
        return self._value


class K:
    def __init__(self, name, values=None, subkeys=(), written=T1):
        self._name = name
        self._values = [V(k, v) for k, v in (values or {}).items()]
        self._subkeys = list(subkeys)
        self._written = written.replace(tzinfo=None)

    def name(self):
        return self._name

    def values(self):
        return self._values

    def subkeys(self):
        return self._subkeys

    def subkey(self, name):
        for k in self._subkeys:
            if k.name().lower() == name.lower():
                return k
        raise KeyError(name)

    def timestamp(self):
        return self._written


def path_keys(path, leaf):
    key = leaf
    for part in reversed(path.split("\\")):
        key = K(part, subkeys=[key])
    return key


# --------------------------------------------------------------------------- Amcache

SHA1 = "a" * 40


def test_amcache_windows10_layout():
    files = K("InventoryApplicationFile", subkeys=[
        K("rclone.exe|abc", {"LowerCaseLongPath": "c:\\tools\\rclone.exe", "Name": "rclone.exe",
                             "FileId": "0000" + SHA1, "Size": 1234, "Publisher": "Rclone",
                             "Version": "1.66", "LinkDate": "03/15/2024 10:20:30",
                             "IsOsComponent": 0}, written=T1)])
    apps = K("InventoryApplication", subkeys=[
        K("0000abc", {"Name": "7-Zip 23.01", "Version": "23.01", "Publisher": "Igor Pavlov",
                      "InstallDate": "11/20/2026 09:00:00"}, written=T1)])
    root = K("{guid}", subkeys=[K("Root", subkeys=[files, apps])])
    arts = amcache.artifacts_from_hive(root, "EV001", "/C/Windows/AppCompat/Programs/Amcache.hve")
    check(arts)
    assert all(a.artifact_type is ArtifactType.AMCACHE for a in arts)
    prog = next(a for a in arts if a.description.startswith("Amcache: program file"))
    assert prog.extra["sha1"] == SHA1 and prog.timestamp == T1
    assert "c:\\tools\\rclone.exe" in prog.description and prog.extra["size"] == 1234
    compiled = next(a for a in arts if "compiled" in a.description)
    assert compiled.timestamp == datetime(2024, 3, 15, 10, 20, 30, tzinfo=UTC)
    inst = next(a for a in arts if a.description.startswith("Program installed (Amcache)"))
    assert inst.timestamp == T2 and inst.timestamp_desc == "Install Date"


def test_amcache_windows7_layout_and_hash_set_match(tmp_path):
    entry = K("12345", {"15": "C:\\Users\\bob\\Desktop\\evil.exe", "101": "0000" + SHA1,
                        "6": 99, "11": filetime(T2)}, written=T1)
    root = K("Root", subkeys=[K("File", subkeys=[K("{vol}", subkeys=[entry])])])
    arts = amcache.artifacts_from_hive(root, "EV001")
    assert len(arts) == 1 and arts[0].extra["modified"] == T2.isoformat()
    store = HashSetStore(sqlite3.connect(":memory:"))
    store.add([SHA1], KNOWN_BAD, "malware")
    assert store.tag(arts) == (1, 0) and arts[0].extra["hashset"] == "known-bad: malware"


# --------------------------------------------------------------------------- Shimcache

def w(path):
    return path.encode("utf-16-le")


def win10_cache(entries, header=0x34):
    data = bytearray(struct.pack("<I", header) + b"\0" * (header - 4))
    for path, ts in entries:
        p = w(path)
        body = struct.pack("<H", len(p)) + p + struct.pack("<QI", filetime(ts), 0)
        data += b"10ts" + struct.pack("<II", 0, len(body)) + body
    return bytes(data)


def win8_cache(entries):
    data = bytearray(struct.pack("<I", 0x80) + b"\0" * 124)
    for path, ts, flags in entries:
        p = w(path)
        body = (struct.pack("<H", len(p)) + p + struct.pack("<H", 0)
                + struct.pack("<IIQI", flags, 0, filetime(ts), 0))
        data += b"10ts" + struct.pack("<II", 0, len(body)) + body
    return bytes(data)


def win7_cache(entries, x64=True):
    size = 48 if x64 else 32
    data = bytearray(struct.pack("<II", 0xBADC0FEE, len(entries)) + b"\0" * 120)
    strings = bytearray()
    base = 128 + size * len(entries)
    for path, ts, flags in entries:
        p = w(path)
        off = base + len(strings)
        strings += p
        if x64:
            data += struct.pack("<HHIQQIIQQ", len(p), len(p), 0, off, filetime(ts), flags, 0, 0, 0)
        else:
            data += struct.pack("<HHIQIIII", len(p), len(p), off, filetime(ts), flags, 0, 0, 0)
    return bytes(data + strings)


def xp_cache(entries):
    data = bytearray(struct.pack("<II", 0xDEADBEEF, len(entries)) + b"\0" * (0x190 - 8))
    for path, ts, updated in entries:
        p = w(path).ljust(0x210, b"\0")
        data += p + struct.pack("<QQQ", filetime(ts), 5000, filetime(updated))
    return bytes(data)


def test_shimcache_formats():
    ver, e = shimcache.parse_cache(win10_cache([("C:\\Tools\\rclone.exe", T1),
                                                ("\\??\\C:\\Windows\\notepad.exe", T2)]))
    assert ver == "Windows 10 / 11" and [x["path"] for x in e] == [
        "C:\\Tools\\rclone.exe", "C:\\Windows\\notepad.exe"]
    assert e[0]["modified"] == T1 and "executed" not in e[0]
    assert shimcache.parse_cache(win10_cache([("a.exe", T1)], header=0x30))[1][0]["path"] == "a.exe"

    ver, e = shimcache.parse_cache(win8_cache([("C:\\x.exe", T2, 2), ("C:\\y.exe", T1, 0)]))
    assert ver == "Windows 8 / 8.1" and e[0]["executed"] and not e[1]["executed"]
    assert e[0]["modified"] == T2

    for x64 in (True, False):
        ver, e = shimcache.parse_cache(win7_cache([("C:\\a.exe", T1, 2), ("C:\\b.exe", T2, 0)],
                                                  x64=x64))
        assert ver.startswith("Windows 7") and [x["path"] for x in e] == ["C:\\a.exe", "C:\\b.exe"]
        assert e[0]["executed"] and not e[1]["executed"] and e[1]["modified"] == T2

    ver, e = shimcache.parse_cache(xp_cache([("C:\\WINDOWS\\system32\\cmd.exe", T2, T1)]))
    assert ver == "Windows XP" and e[0]["path"] == "C:\\WINDOWS\\system32\\cmd.exe"
    assert e[0]["modified"] == T2 and e[0]["last_update"] == T1 and e[0]["size"] == 5000

    with pytest.raises(shimcache.ShimcacheError):
        shimcache.parse_cache(b"\x01\x02\x03\x04" * 10)


def test_shimcache_hive_uses_current_control_set_and_skips_duplicates():
    cache = win7_cache([("C:\\Tools\\psexec.exe", T2, 2)])
    old = xp_cache([("C:\\old.exe", T2, T1)])
    root = K("ROOT", subkeys=[
        K("Select", {"Current": 2}),
        path_keys("ControlSet001\\Control\\Session Manager",
                  K("AppCompatCache", {"AppCompatCache": cache})),
        path_keys("ControlSet002\\Control\\Session Manager",
                  K("AppCompatibility", {"AppCompatCache": old})),
    ])
    assert shimcache.control_sets(root) == ["ControlSet002", "ControlSet001"]
    arts = shimcache.artifacts_from_hive(root, "EV001", "/C/Windows/System32/config/SYSTEM")
    check(arts)
    descs = [a.description for a in arts]
    assert "Shimcache #1: C:\\Tools\\psexec.exe (marked as executed)" in descs
    assert "Shimcache entry updated (near last run): C:\\old.exe" in descs
    psexec = next(a for a in arts if "psexec" in a.description)
    assert psexec.timestamp == T2 and psexec.timestamp_desc == "File Last Modified (Shimcache)"
    assert psexec.artifact_type is ArtifactType.SHIMCACHE

    twice = K("ROOT", subkeys=[
        path_keys(f"ControlSet00{i}\\Control\\Session Manager",
                  K("AppCompatCache", {"AppCompatCache": cache})) for i in (1, 2)])
    assert len(shimcache.artifacts_from_hive(twice, "EV001")) == 1


# --------------------------------------------------------------------------- SRUM

def ole(dt):
    return (dt - datetime(1899, 12, 30, tzinfo=UTC)).total_seconds() / 86400


def test_srum_time_and_sid_helpers():
    assert abs((srum.to_datetime(ole(T1)) - T1).total_seconds()) < 0.01
    raw_bits = struct.unpack("<q", struct.pack("<d", ole(T1)))[0]  # how dissect returns it
    assert abs((srum.to_datetime(raw_bits) - T1).total_seconds()) < 0.01
    assert srum.to_datetime(filetime(T2)) == T2
    assert srum.to_datetime(0) is None
    sid = bytes([1, 5, 0, 0, 0, 0, 0, 5]) + struct.pack("<5I", 21, 1, 2, 3, 1001)
    assert srum.sid_to_str(sid) == "S-1-5-21-1-2-3-1001"


def test_srum_tables_to_artifacts():
    sid = bytes([1, 1, 0, 0, 0, 0, 0, 5]) + struct.pack("<I", 18)
    tables = {
        srum.ID_MAP: [
            {"IdType": 0, "IdIndex": 10, "IdBlob": "\\device\\harddiskvolume2\\tools\\rclone.exe"
             .encode("utf-16-le")},
            {"IdType": 3, "IdIndex": 20, "IdBlob": sid},
        ],
        srum.NETWORK_USAGE: [{"TimeStamp": ole(T1), "AppId": 10, "UserId": 20,
                              "BytesSent": 50 * 1024 * 1024, "BytesRecvd": 2048}],
        srum.APP_USAGE: [{"TimeStamp": ole(T1), "AppId": 10, "UserId": 20,
                          "ForegroundBytesRead": 1024 * 1024, "ForegroundBytesWritten": 0}],
        srum.NETWORK_CONNECTIONS: [{"TimeStamp": ole(T1), "ConnectStartTime": filetime(T2),
                                    "ConnectedTime": 3700, "L2ProfileId": 7}],
    }
    arts = srum.artifacts_from_tables(tables, "EV001", "/C/Windows/System32/sru/SRUDB.dat")
    check(arts)
    by_table = {a.extra["table"]: a for a in arts}
    net = by_table["Network Usage"]
    assert net.description == "SRUM network use: rclone.exe sent 50.0 MB, received 2.0 KB"
    assert net.user == "SYSTEM" and net.extra["sid"] == "S-1-5-18"
    assert "read 1.0 MB" in by_table["Application Resource Usage"].description
    conn = by_table["Network Connections"]
    assert conn.timestamp == T2 and "1h 1m" in conn.description


def test_srum_parser_reports_damaged_database(tmp_path):
    pytest.importorskip("dissect.esedb")
    from uea.core.evidence import open_evidence
    sru = tmp_path / "Windows" / "System32" / "sru"
    sru.mkdir(parents=True)
    (sru / "SRUDB.dat").write_bytes(b"\0" * 8192)
    with open_evidence(tmp_path) as ev:
        assert srum.parse(ev, "EV001") == []


# --------------------------------------------------------------------------- Jump list names

def test_jump_list_app_names():
    assert lnk.app_name("5D696D521DE238C3") == "Google Chrome"
    assert lnk.app_name("0123456789abcdef") is None


# --------------------------------------------------------------------------- Chrome searches

def test_chrome_search_terms(tmp_path):
    db = tmp_path / "Users" / "bob" / "AppData" / "Local" / "Microsoft" / "Edge" / "User Data" \
        / "Default" / "History"
    db.parent.mkdir(parents=True)
    con = sqlite3.connect(db)
    webkit = int((T1 - datetime(1601, 1, 1, tzinfo=UTC)).total_seconds() * 1_000_000)
    con.executescript(f"""
        CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER,
                           typed_count INTEGER, last_visit_time INTEGER);
        CREATE TABLE keyword_search_terms (keyword_id INTEGER, url_id INTEGER, term TEXT,
                                           normalized_term TEXT);
        INSERT INTO urls VALUES (1, 'https://www.bing.com/search?q=wipe+disk', 'wipe disk',
                                 1, 0, {webkit});
        INSERT INTO keyword_search_terms VALUES (2, 1, 'how to wipe disk', 'how to wipe disk');
    """)
    con.commit()
    con.close()
    # the path inside the evidence (the temp folder on Windows is under another Users\<name>)
    inside = "/C/Users/bob/AppData/Local/Microsoft/Edge/User Data/Default/History"
    arts = chrome.parse_history_db(db, "EV001", source_path=inside)
    assert len(arts) == 1
    a = arts[0]
    assert a.description == 'Edge search: "how to wipe disk"' and a.timestamp == T1
    assert a.extra["search_term"] == "how to wipe disk" and a.user == "bob"


# --------------------------------------------------------------------------- hashes + keywords

def docx_bytes(text):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", f"<w:document><w:body><w:p><w:r><w:t>{text}</w:t>"
                                        "</w:r></w:p></w:body></w:document>")
    return buf.getvalue()


EVIL = b"MZ this is a pretend malware sample"


@pytest.fixture
def evidence_folder(tmp_path):
    root = tmp_path / "evidence" / "laptop"
    docs = root / "Users" / "bob" / "Documents"
    docs.mkdir(parents=True)
    (docs / "notes.txt").write_text("Meeting about the Project Falcon invoice tomorrow")
    (docs / "plan.docx").write_bytes(docx_bytes("Falcon budget for Q4"))
    (docs / "wide.dat").write_bytes("secret FALCON data".encode("utf-16-le"))
    (root / "Users" / "bob" / "Downloads").mkdir()
    (root / "Users" / "bob" / "Downloads" / "tool.exe").write_bytes(EVIL)
    (root / "big.bin").write_bytes(b"falcon" + b"\0" * (2 * 1024 * 1024))
    return root


def test_search_bytes_finds_text_utf16_and_document_text():
    pats = _patterns(["falcon"], regex=False)
    assert search_bytes(b"xx Falcon yy", pats)[0].encoding == "text"
    hit = search_bytes("a FALCON b".encode("utf-16-le"), pats)[0]
    assert hit.encoding == "utf-16le" and "FALCON" in hit.context
    doc = docx_bytes("Falcon plan")
    assert document_text(doc).strip().startswith(b"Falcon")
    assert search_bytes(doc, pats)[0].encoding == "document text"
    assert search_bytes(b"nothing here", pats) == []
    assert search_bytes(b"invoice 2026-114", _patterns([r"invoice \d{4}"], regex=True))


def test_hash_files_and_keyword_search_on_a_case(tmp_path, evidence_folder):
    case = Case.create(tmp_path / "case", "Test", "Hamd")
    rec = case.add_evidence(evidence_folder)
    case.run_parsers(rec.evidence_id, only=["filesystem_timeline"])
    store = HashSetStore(case.db)
    store.add([hashlib.md5(EVIL).hexdigest()], KNOWN_BAD, "bad-tools")
    notes = (evidence_folder / "Users/bob/Documents/notes.txt").read_bytes()
    store.add([hashlib.sha256(notes).hexdigest()], KNOWN_GOOD, "nsrl")

    run = case.hash_files(rec.evidence_id, max_size=1024 * 1024)
    assert len(run.hashed) == 4 and run.skipped_large == 1
    assert count_file_hashes(case.db) == 4
    matches = lookup_file_hashes(case.db)
    assert [(m["kind"], m["path"].rsplit("/", 1)[-1]) for m in matches] == [
        ("known-bad", "tool.exe"), ("known-good", "notes.txt")]

    # the hashes are on the file system events, so the report flags the file
    arts = case.db.timeline()
    store.tag(arts)
    tool = [a for a in arts if a.source_path.endswith("tool.exe")]
    assert tool and all(a.extra["hashset"] == "known-bad: bad-tools" for a in tool)
    # ... and survive re-running the file system parser
    case.run_parsers(rec.evidence_id, only=["filesystem_timeline"])
    again = [a for a in case.db.timeline() if a.source_path.endswith("tool.exe")]
    assert again[0].extra["sha256"] == hashlib.sha256(EVIL).hexdigest()

    sr = case.keyword_search(rec.evidence_id, ["falcon"], max_size=1024 * 1024)
    assert sorted(h.path.rsplit("/", 1)[-1] for h in sr.hits) == ["notes.txt", "plan.docx",
                                                                  "wide.dat"]
    hits = case.db.timeline(artifact_type="keyword_hit")
    assert len(hits) == 3 and all(h.description.startswith('Keyword "falcon" found') for h in hits)
    case.keyword_search(rec.evidence_id, ["budget"])  # a new search replaces the old hits
    assert [h.extra["keyword"] for h in case.db.timeline(artifact_type="keyword_hit")] == [
        "budget"]
    actions = [r["action"] for r in case.db.custody()]
    assert "File hashes computed" in actions and actions.count("Keyword search") == 2
    case.close()


# --------------------------------------------------------------------------- narrative

def art(ts, kind, desc, **extra):
    user = extra.pop("user", None)
    src = extra.pop("source", SourcePlatform.WINDOWS)
    path = extra.pop("source_path", None)
    return Artifact(timestamp=ts, source=src, artifact_type=kind, description=desc,
                    evidence_id="EV001", user=user, source_path=path, extra=extra)


def test_narrative_reads_like_a_summary():
    arts = [
        art(T2, ArtifactType.PREFETCH, "RCLONE.EXE executed", executable="RCLONE.EXE",
            user="bob"),
        art(T2, ArtifactType.REGISTRY, "Program run (UserAssist): C:\\Tools\\rclone.exe",
            key="UserAssist", program="C:\\Tools\\rclone.exe", user="bob"),
        art(T1, ArtifactType.REGISTRY, "Program installed: 7-Zip", key="Uninstall", name="7-Zip"),
        art(T1, ArtifactType.REGISTRY, "Recent document (RecentDocs #1): payroll.xlsx",
            key="RecentDocs", name="payroll.xlsx", user="bob"),
        art(T1, ArtifactType.REGISTRY, "USB device last connected: Kingston DT (serial 123)",
            serial="123", friendly_name="Kingston DT"),
        art(T1, ArtifactType.BROWSER_HISTORY, "Chrome visit: x", source=SourcePlatform.BROWSER,
            url="https://www.mega.nz/upload", browser="Chrome"),
        art(T1, ArtifactType.BROWSER_HISTORY, 'Chrome search: "wipe disk"',
            source=SourcePlatform.BROWSER, search_term="wipe disk", browser="Chrome"),
        art(T1, ArtifactType.RECYCLE_BIN, "File deleted to Recycle Bin: C:\\secret.docx",
            original_path="C:\\secret.docx"),
        art(T1, ArtifactType.KEYWORD_HIT, 'Keyword "falcon" found 2x in /x.txt',
            source_path="/x.txt", keyword="falcon"),
        art(T1, ArtifactType.FILE_SYSTEM, "[M...] /tool.exe", source_path="/tool.exe",
            hashset="known-bad: bad-tools"),
    ]
    data = build_report(CaseInfo(case_name="T"), arts)
    paras = dict(build_narrative(data))
    assert "10 events" in paras["Overview"] and "21 Nov 2026" in paras["Overview"]
    assert "bob" in paras["User accounts"]
    assert "rclone.exe (2)" in paras["Programs"] and "7-Zip" in paras["Programs"]
    assert "payroll.xlsx" in paras["Files and documents opened"]
    assert "mega.nz (1)" in paras["Internet activity"]
    assert '1 search was typed, most recently "wipe disk"' in paras["Internet activity"]
    assert "Kingston DT (serial 123" in paras["Removable media"]
    assert "secret.docx" in paras["Deleted files"]
    assert "/tool.exe" in paras["Hash and keyword matches"]
    assert '"falcon" in 1 file' in paras["Hash and keyword matches"]
    assert "not proof" in paras["Flagged events"]
    assert "not who was at the keyboard" in narrative_text(build_narrative(data))
    html = render_html(data)
    assert "Case summary in plain English" in html and "payroll.xlsx" in html


def test_narrative_without_events():
    data = build_report(CaseInfo(), [])
    assert build_narrative(data)[0][0] == "Overview"


# --------------------------------------------------------------------------- CLI + triage

def test_cli_triage_end_to_end(tmp_path, evidence_folder, capsys):
    bad = tmp_path / "bad.txt"
    bad.write_text(f"{hashlib.sha256(EVIL).hexdigest()}  tool.exe\n")
    case_dir = tmp_path / "cases" / "TRIAGE-1"
    report = tmp_path / "out" / "triage.html"
    rc = main(["triage", str(case_dir), str(evidence_folder), "--examiner", "Hamd",
               "--name", "Triage test", "--bad-hashes", str(bad), "--keywords", "falcon",
               "-o", str(report)])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "1 file(s) match a KNOWN-BAD hash list" in out
    assert "Keyword search  4 hit(s)" in out and "Case summary" in out
    assert report.exists() and (tmp_path / "out" / "triage.html.sha256").exists()
    html = report.read_text(encoding="utf-8")
    assert "Case summary in plain English" in html and "KNOWN-BAD" in html
    assert "Known-bad hash" in html and "Keyword hit" in html

    # running it again reuses the evidence and verifies it against the intake hashes
    rc = main(["triage", str(case_dir), str(evidence_folder), "-o", str(tmp_path / "r2.docx")])
    out = capsys.readouterr().out
    assert rc == 0 and "already in case" in out and "passed: matches the intake hashes" in out
    with Case.open(case_dir) as case:
        actions = [r["action"] for r in case.db.custody()]
        assert "Integrity check PASSED" in actions and "Hash set loaded" in actions
        assert sum(a.startswith("Triage report written") for a in actions) == 2

    assert main(["summary", str(case_dir)]) == 0
    assert "Overview" in capsys.readouterr().out
    assert main(["hashset", str(case_dir)]) == 0
    assert "bad" in capsys.readouterr().out
    assert main(["hash-lookup", str(case_dir)]) == 0
    assert "tool.exe" in capsys.readouterr().out
    assert main(["keyword-search", str(case_dir), "budget"]) == 0
    assert "plan.docx" in capsys.readouterr().out


def test_cli_triage_new_case_needs_examiner(tmp_path, evidence_folder, capsys):
    assert main(["triage", str(tmp_path / "c"), str(evidence_folder)]) == 2
    assert "examiner" in capsys.readouterr().err


def test_cli_hashset_add_and_remove(tmp_path, capsys):
    Case.create(tmp_path / "c", "X", "Hamd").close()
    lst = tmp_path / "good.csv"
    lst.write_text('"SHA-1","MD5","FileName"\n"' + "B" * 40 + '","' + "C" * 32 + '","a.dll"\n')
    assert main(["hashset", str(tmp_path / "c"), "add", str(lst), "--kind", "known-good"]) == 0
    assert "Loaded 2 known-good hashes" in capsys.readouterr().out
    assert main(["hashset", str(tmp_path / "c"), "remove", "--name", "good"]) == 0
    assert "No hash sets loaded" in capsys.readouterr().out
