"""Tests for the parsers that were in the duty division but missing: Recycle Bin, Linux user
accounts, installed programs and RecentDocs, macOS recent and login items (synthetic data)."""

from __future__ import annotations

import os
import plistlib
import struct
from datetime import datetime, timezone

from wl_samples import filetime

from uea.core.artifact import ArtifactType, SourcePlatform
from uea.core.evidence import open_evidence
from uea.parsers.browser_android_macos import macos_plist
from uea.parsers.windows_linux import linux_accounts, recycle_bin, registry

UTC = timezone.utc
T1 = datetime(2026, 12, 9, 21, 14, 5, tzinfo=UTC)
T2 = datetime(2026, 12, 10, 1, 2, 3, tzinfo=UTC)
SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"


def i_file_v2(path: str, size: int, when: datetime) -> bytes:
    name = (path + "\0").encode("utf-16-le")
    return struct.pack("<QQQI", 2, size, filetime(when), len(name) // 2) + name


def i_file_v1(path: str, size: int, when: datetime) -> bytes:
    raw = path.encode("utf-16-le").ljust(520, b"\0")
    return struct.pack("<QQQ", 1, size, filetime(when)) + raw


def info2(records) -> bytes:
    out = bytearray(struct.pack("<IIIII", 5, 0, 0, 800, 0))
    for index, path, when, size, removed in records:
        rec = bytearray(800)
        ansi = path.encode("cp1252")
        rec[:len(ansi)] = ansi
        if removed:
            rec[0] = 0
        struct.pack_into("<IIQI", rec, 260, index, 2, filetime(when), size)
        uni = path.encode("utf-16-le")
        rec[280:280 + len(uni)] = uni
        out += rec
    return bytes(out)


# --------------------------------------------------------------------------- Recycle Bin

def test_recycle_bin_vista_and_later(tmp_path):
    folder = tmp_path / "$Recycle.Bin" / SID
    folder.mkdir(parents=True)
    (folder / "$IABC123.zip").write_bytes(i_file_v2("C:\\Users\\bilal\\Desktop\\falcon.zip",
                                                    4_096_000, T1))
    (folder / "$RABC123.zip").write_bytes(b"PK")
    (folder / "$IXYZ999.docx").write_bytes(i_file_v1("C:\\Users\\bilal\\notes.docx", 2048, T2))
    (folder / "$Ibroken.txt").write_bytes(b"\x07" * 40)
    with open_evidence(tmp_path) as ev:
        arts = recycle_bin.parse(ev, "EV001")
    assert [a.timestamp for a in arts] == [T1, T2]
    zip_a, doc_a = arts
    assert zip_a.artifact_type is ArtifactType.RECYCLE_BIN
    assert zip_a.source is SourcePlatform.WINDOWS and zip_a.timestamp_desc == "Deleted"
    assert zip_a.extra["original_path"] == "C:\\Users\\bilal\\Desktop\\falcon.zip"
    assert zip_a.extra["size"] == 4_096_000 and zip_a.extra["format"] == 2
    assert zip_a.extra["still_in_bin"] is True and zip_a.user == SID
    assert doc_a.extra["format"] == 1 and doc_a.extra["still_in_bin"] is False
    assert "falcon.zip (4,096,000 bytes, still in Recycle Bin)" in zip_a.description


def test_recycle_bin_xp_info2(tmp_path):
    folder = tmp_path / "RECYCLER" / SID
    folder.mkdir(parents=True)
    (folder / "INFO2").write_bytes(info2([
        (1, "C:\\Documents and Settings\\jean\\My Documents\\m57biz.xls", T1, 291_840, False),
        (2, "C:\\Documents and Settings\\jean\\Desktop\\old.txt", T2, 10, True),
    ]))
    (folder / "Dc1.xls").write_bytes(b"x")
    with open_evidence(tmp_path) as ev:
        arts = recycle_bin.parse(ev, "EV001")
    assert len(arts) == 2
    assert arts[0].extra["file_name"] == "m57biz.xls" and arts[0].extra["still_in_bin"]
    assert arts[1].extra["removed_from_bin"] is True and not arts[1].extra["still_in_bin"]


def test_recycle_bin_damaged_file_is_logged(tmp_path, caplog):
    folder = tmp_path / "$Recycle.Bin" / SID
    folder.mkdir(parents=True)
    (folder / "$Ibad.txt").write_bytes(b"\x09" * 30)
    with open_evidence(tmp_path) as ev:
        assert recycle_bin.parse(ev, "EV001") == []
    assert "$Ibad.txt" in caplog.text


# --------------------------------------------------------------------------- Linux accounts

def test_linux_accounts(tmp_path):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "bilal:x:1000:1000:Bilal,,,:/home/bilal:/bin/bash\n"
        "backup2:x:1001:1001::/home/backup2:/bin/sh\n"
        "ubuntu:x:999:999:Live session user,,,:/home/ubuntu:/bin/bash\n"
        "sshd:x:110:65534::/var/run/sshd:/bin/bash\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n")
    (etc / "shadow").write_text(
        "root:!:20400:0:99999:7:::\n"
        "daemon:*:20000:0:99999:7:::\n"
        "bilal:$6$salt$hash:20431:0:99999:7:::\n"
        "backup2::20432:0:99999:7:::\n")
    (etc / "group").write_text("root:x:0:\nsudo:x:27:bilal\nbilal:x:1000:\nbackup2:x:1001:\n")
    mtime = T2.timestamp()
    os.utime(etc / "passwd", (mtime, mtime))
    with open_evidence(tmp_path) as ev:
        arts = linux_accounts.parse(ev, "EV002")
    users = {a.user for a in arts}
    # system accounts are left out; the live-session user (UID 999, /home/ubuntu) is kept
    assert users == {"root", "bilal", "backup2", "ubuntu"}
    changed = {a.user: a for a in arts if a.timestamp_desc == "Password Last Changed"}
    assert changed["bilal"].timestamp == datetime(2025, 12, 9, tzinfo=UTC)
    assert changed["bilal"].extra["admin"] is True and "sudo" in changed["bilal"].extra["groups"]
    assert changed["root"].extra["password"] == "locked"
    assert changed["backup2"].extra["password"] == "empty"
    listed = [a for a in arts if a.timestamp_desc == "passwd File Modified"]
    assert len(listed) == 4 and all(a.timestamp == T2 for a in listed)
    assert all(a.artifact_type is ArtifactType.USER_ACCOUNT for a in arts)
    assert not any("$6$" in str(a.extra) for a in arts)  # hashes are never copied


# --------------------------------------------------------------------------- registry

class V:
    def __init__(self, name, value=None, raw=None):
        self._n, self._v = name, value
        self._r = raw if raw is not None else str(value).encode("utf-16-le")

    def name(self):
        return self._n

    def value(self):
        return self._v

    def raw_data(self):
        return self._r


class K:
    def __init__(self, name, values=(), subkeys=(), written=T1):
        self._n, self._vals, self._subs = name, list(values), list(subkeys)
        self._w = written.replace(tzinfo=None)

    def name(self):
        return self._n

    def values(self):
        return self._vals

    def subkeys(self):
        return self._subs

    def subkey(self, name):
        for k in self._subs:
            if k.name().lower() == name.lower():
                return k
        raise KeyError(name)

    def timestamp(self):
        return self._w


def nest(path, leaf):
    for part in reversed(path.split("\\")):
        leaf = K(part, subkeys=[leaf])
    return leaf


def test_registry_installed_programs():
    rclone = K("rclone", values=[V("DisplayName", "rclone"), V("DisplayVersion", "1.68.2"),
                                 V("Publisher", "rclone.org"), V("InstallDate", "20261209")],
               written=T2)
    no_name = K("{GUID}", values=[V("Comments", "x")])
    hidden = K("KB123", values=[V("DisplayName", "Update"), V("SystemComponent", 1)])
    zip7 = K("7-Zip", values=[V("DisplayName", "7-Zip 24.08 (x64)")], written=T1)
    software = K("ROOT", subkeys=[nest("Microsoft\\Windows\\CurrentVersion",
                                       K("Uninstall", subkeys=[rclone, no_name, hidden, zip7]))])
    arts = registry.artifacts_from_hive("software", software, "EV001",
                                        "/Windows/System32/config/SOFTWARE")
    by = {a.extra.get("name"): a for a in arts}
    assert set(by) == {"rclone", "7-Zip 24.08 (x64)"}
    assert by["rclone"].description == "Program installed: rclone 1.68.2 (rclone.org)"
    assert by["rclone"].timestamp == datetime(2026, 12, 9, tzinfo=UTC)
    assert by["rclone"].timestamp_desc == "Install Date (day only)"
    assert by["7-Zip 24.08 (x64)"].timestamp == T1
    assert by["7-Zip 24.08 (x64)"].timestamp_desc == "Key Last Written"


def recent_value(idx, name):
    return V(str(idx), raw=(name + "\0").encode("utf-16-le") + b"\x14\x00\x1f\x00junk")


def mru(*order):
    return V("MRUListEx", raw=struct.pack(f"<{len(order) + 1}I", *order, 0xFFFFFFFF))


def test_registry_recent_docs():
    ext = K(".zip", values=[recent_value(0, "falcon.zip"), mru(0)], written=T1)
    root_key = K("RecentDocs", values=[recent_value(0, "falcon.zip"),
                                       recent_value(1, "designs"),
                                       recent_value(2, "plan.docx"), mru(1, 0, 2)],
                 subkeys=[ext], written=T2)
    ntuser = K("ROOT", subkeys=[nest("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer",
                                     root_key)])
    arts = [a for a in registry.artifacts_from_hive("ntuser", ntuser, "EV001",
                                                    "/Users/bilal/NTUSER.DAT")
            if a.extra.get("key") == "RecentDocs"]
    got = {a.extra["name"]: (a.timestamp, a.timestamp_desc, a.extra["mru_position"])
           for a in arts}
    assert got == {
        "designs": (T2, "Opened (RecentDocs newest)", 0),
        "falcon.zip": (T1, "Opened (newest of its type)", 1),
        "plan.docx": (T2, "Opened before (RecentDocs list)", 2),
    }
    assert all(a.user == "bilal" for a in arts)


# --------------------------------------------------------------------------- macOS

def _touch(path, when):
    os.utime(path, (when.timestamp(), when.timestamp()))


def bookmark(*parts) -> bytes:
    body = b""
    for p in parts:
        raw = p.encode()
        body += struct.pack("<II", len(raw), 0x0101) + raw + b"\0" * (-len(raw) % 4)
    return b"book" + struct.pack("<III", 0, 0, 48) + b"\0" * 32 + body


def test_macos_recent_items_old_plist_and_login_items(tmp_path):
    prefs = tmp_path / "Users" / "bilal" / "Library" / "Preferences"
    prefs.mkdir(parents=True)
    recent = prefs / "com.apple.recentitems.plist"
    recent.write_bytes(plistlib.dumps({
        "RecentDocuments": {"CustomListItems": [{"Name": "falcon_specs.pdf"},
                                                {"Name": "budget.numbers"}]},
        "RecentApplications": {"CustomListItems": [{"Name": "Terminal"}]},
    }))
    _touch(recent, T1)
    login = prefs / "com.apple.loginitems.plist"
    login.write_bytes(plistlib.dumps({"SessionItems": {"CustomListItems": [
        {"Name": "SyncHelper", "Alias": b"\0" * 10}]}}))
    _touch(login, T2)
    arts = macos_plist.parse(tmp_path, "EV005")
    recent_a = [a for a in arts if a.extra["plist_kind"] == "recent_items"]
    assert [a.extra["name"] for a in recent_a] == ["falcon_specs.pdf", "budget.numbers",
                                                   "Terminal"]
    assert recent_a[0].timestamp_desc == "File Modified (newest item)"
    assert recent_a[1].timestamp_desc == "File Modified (opened before)"
    assert all(a.timestamp == T1 and a.user == "bilal" for a in recent_a)
    login_a = [a for a in arts if a.extra["plist_kind"] == "login_items"]
    assert len(login_a) == 1 and login_a[0].timestamp == T2
    assert login_a[0].description == "macOS login item (starts at login): SyncHelper"
    assert all(a.source is SourcePlatform.MACOS for a in arts)


def test_macos_recent_items_sfl2(tmp_path):
    folder = (tmp_path / "Users" / "bilal" / "Library" / "Application Support"
              / "com.apple.sharedfilelist")
    folder.mkdir(parents=True)
    uid = plistlib.UID
    objects = [
        "$null",
        {"items": uid(2), "$class": uid(9)},
        {"NS.objects": [uid(3), uid(6)], "$class": uid(9)},
        {"Bookmark": uid(4), "uuid": uid(5), "$class": uid(8)},
        bookmark("Users", "bilal", "Desktop", "falcon.zip"),
        "1234-uuid",
        {"Name": uid(7), "uuid": uid(5), "$class": uid(8)},
        "rclone.conf",
        {"$classname": "SFLListItem"},
        {"$classname": "NSArray"},
    ]
    archive = {"$version": 100000, "$archiver": "NSKeyedArchiver", "$top": {"root": uid(1)},
               "$objects": objects}
    f = folder / "com.apple.LSSharedFileList.RecentDocuments.sfl2"
    f.write_bytes(plistlib.dumps(archive, fmt=plistlib.FMT_BINARY))
    _touch(f, T1)
    arts = macos_plist.parse(tmp_path, "EV005")
    assert [a.extra["name"] for a in arts] == ["/Users/bilal/Desktop/falcon.zip", "rclone.conf"]
    assert arts[0].extra["list"] == "RecentDocuments"
    assert all(a.timestamp == T1 for a in arts)


def test_linux_logs_archive_is_recognised_as_linux(tmp_path):
    import tarfile

    from uea.core.evidence import guess_platform

    logs = tmp_path / "src" / "var" / "log"
    logs.mkdir(parents=True)
    (logs / "auth.log").write_text("Dec  9 21:14:05 srv01 sshd[1]: Accepted password for x\n")
    archive = tmp_path / "srv01_logs.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(tmp_path / "src" / "var", arcname="var")
    with open_evidence(archive) as ev:
        assert guess_platform(ev) == "linux"


def test_linux_system_with_apps_folder_is_not_android(tmp_path):
    from uea.core.evidence import guess_platform

    (tmp_path / "usr" / "share" / "gnome" / "apps").mkdir(parents=True)
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n")
    with open_evidence(tmp_path) as ev:
        assert guess_platform(ev) == "linux"
