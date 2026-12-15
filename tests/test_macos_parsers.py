"""Tests for Safari, macOS plist and macOS unified-log parsers (synthetic data only)."""

import json
import os
import plistlib
import sqlite3
from datetime import datetime, timedelta, timezone

from uea.core.artifact import ArtifactType, SourcePlatform
from uea.parsers.browser_android_macos import macos_plist, macos_unified_log, safari
from uea.parsers.browser_android_macos._common import sha256_file

UTC = timezone.utc
T1 = datetime(2024, 5, 20, 8, 0, 0, tzinfo=UTC)
T2 = datetime(2024, 5, 20, 8, 15, 0, tzinfo=UTC)
T3 = datetime(2024, 5, 21, 22, 30, 0, tzinfo=UTC)
NAIVE = lambda dt: dt.replace(tzinfo=None)  # noqa: E731  plistlib stores naive UTC


def cocoa(dt):
    return dt.timestamp() - 978_307_200


def write_plist(path, data, fmt=plistlib.FMT_BINARY):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as fh:
        plistlib.dump(data, fh, fmt=fmt)
    return path


def check(arts):
    assert all(a.timestamp.utcoffset() == timedelta(0) for a in arts)
    assert [a.timestamp for a in arts] == sorted(a.timestamp for a in arts)
    for a in arts:
        json.dumps(a.extra)


# --------------------------------------------------------------------------- Safari


def test_safari_history_and_downloads(tmp_path):
    root = tmp_path / "mac"
    safari_dir = root / "Users/hafsah/Library/Safari"
    safari_dir.mkdir(parents=True)
    con = sqlite3.connect(safari_dir / "History.db")
    con.executescript("""
        CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, domain_expansion TEXT,
            visit_count INTEGER);
        CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER,
            visit_time REAL, title TEXT, load_successful BOOLEAN, redirect_source INTEGER,
            redirect_destination INTEGER, origin INTEGER);
    """)
    con.execute("INSERT INTO history_items VALUES (1,'https://www.apple.com/','apple',2)")
    con.execute("INSERT INTO history_visits VALUES (1,1,?,'Apple',1,NULL,NULL,0)",
                (cocoa(T2),))
    con.execute("INSERT INTO history_visits VALUES (2,1,?,NULL,1,NULL,NULL,0)", (cocoa(T1),))
    con.commit()
    con.close()
    write_plist(safari_dir / "Downloads.plist", {"DownloadHistory": [{
        "DownloadEntryURL": "https://example.com/setup.dmg",
        "DownloadEntryPath": "/Users/hafsah/Downloads/setup.dmg",
        "DownloadEntryDateAddedKey": NAIVE(T3),
        "DownloadEntryDateFinishedKey": NAIVE(T3 + timedelta(seconds=20)),
        "DownloadEntryProgressTotalToLoad": 5000,
        "DownloadEntryProgressBytesSoFar": 5000,
    }]})
    (root / "Users/hafsah/Library/History.db").write_bytes(b"not safari")  # wrong folder

    before = sha256_file(safari_dir / "History.db")
    arts = sorted(safari.parse(root, "EV200"), key=lambda a: a.timestamp)
    check(arts)
    assert sha256_file(safari_dir / "History.db") == before
    v1, v2, dl = arts
    assert v1.timestamp == T1 and "apple.com" in v1.description  # no title -> URL
    assert v2.description == "Safari visit: Apple"
    assert all(a.source is SourcePlatform.BROWSER and a.user == "hafsah" for a in arts)
    assert dl.artifact_type is ArtifactType.BROWSER_DOWNLOAD
    assert dl.description == "Safari download: setup.dmg (complete)"
    assert dl.extra["end_time"] == (T3 + timedelta(seconds=20)).isoformat()


# --------------------------------------------------------------------------- plists


def test_macos_plists(tmp_path):
    root = tmp_path / "mac"
    policy = plistlib.dumps({"creationTime": T1.timestamp(),
                             "passwordLastSetTime": T2.timestamp(),
                             "failedLoginCount": 2,
                             "failedLoginTimestamp": T3.timestamp()})
    write_plist(root / "private/var/db/dslocal/nodes/Default/users/hafsah.plist", {
        "name": ["hafsah"], "realname": ["Hafsah"], "uid": ["501"],
        "home": ["/Users/hafsah"], "shell": ["/bin/zsh"], "accountPolicyData": [policy]})
    write_plist(root / "private/var/db/dslocal/nodes/Default/users/_www.plist",
                {"name": ["_www"], "uid": ["70"]})  # service account: ignored
    write_plist(root / "Library/Preferences/com.apple.wifi.known-networks.plist", {
        "wifi.network.ssid.CampusWiFi": {"SSID": b"CampusWiFi", "AddedAt": NAIVE(T1),
                                         "JoinedByUserAt": NAIVE(T2)}})
    write_plist(
        root / "Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist",
        {"KnownNetworks": {"wifi.ssid.<4f6c64>": {"SSIDString": "OldNet",
                                                  "LastConnected": NAIVE(T3)}}},
        fmt=plistlib.FMT_XML)
    write_plist(root / "Library/Preferences/com.apple.Bluetooth.plist", {
        "PairedDevices": ["aa-bb-cc-dd-ee-ff"],
        "DeviceCache": {"aa-bb-cc-dd-ee-ff": {"Name": "AirPods",
                                              "LastNameUpdate": NAIVE(T1),
                                              "LastInquiryUpdate": NAIVE(T2)}}})
    agent = write_plist(root / "Users/hafsah/Library/LaunchAgents/com.evil.updater.plist", {
        "Label": "com.evil.updater",
        "ProgramArguments": ["/Users/hafsah/.hidden/updater", "--quiet"],
        "RunAtLoad": True}, fmt=plistlib.FMT_XML)
    os.utime(agent, (T3.timestamp(), T3.timestamp()))
    write_plist(root / "Library/Preferences/com.apple.unrelated.plist", {"x": 1})

    arts = macos_plist.parse(root, "EV201")
    check(arts)
    assert all(a.source is SourcePlatform.MACOS and a.artifact_type is ArtifactType.PLIST
               for a in arts)
    by = {}
    for a in arts:
        by.setdefault(a.extra["plist_kind"], []).append(a)

    users = by["user_account"]
    assert [u.timestamp_desc for u in users] == ["Account Created", "Password Last Set",
                                                 "Last Failed Login"]
    assert users[0].timestamp == T1 and users[0].user == "hafsah"
    assert users[0].extra["failed_login_count"] == 2

    wifi = by["wifi"]
    assert [(w.extra["ssid"], w.timestamp) for w in wifi] == [
        ("CampusWiFi", T1), ("CampusWiFi", T2), ("OldNet", T3)]

    bt = by["bluetooth"][0]
    assert bt.timestamp == T2 and bt.description == "Bluetooth device paired: AirPods"

    la = by["persistence"][0]
    assert la.timestamp == T3 and la.timestamp_desc == "File Modified"
    assert la.description.startswith("LaunchAgent (user) com.evil.updater")
    assert la.extra["run_at_load"] is True and la.user == "hafsah"


class FakeImage:
    def __init__(self, files, mtimes=None):
        self.files, self.mtimes = files, mtimes or {}

    def walk(self):
        return list(self.files)

    def open_file(self, path):
        return self.files[path]

    def stat(self, path):
        return {"mtime": self.mtimes[path]}


def test_launch_daemon_mtime_from_image_api():
    path = "/Library/LaunchDaemons/com.example.helper.plist"
    data = plistlib.dumps({"Label": "com.example.helper", "Program": "/usr/local/bin/helper"})
    arts = macos_plist.parse(FakeImage({path: data}, {path: T2.timestamp()}), "EV202")
    assert len(arts) == 1 and arts[0].timestamp == T2
    assert arts[0].description.startswith("LaunchDaemon (system) com.example.helper")


# --------------------------------------------------------------------------- unified log


def test_unified_log_ndjson_and_json(tmp_path):
    lines = [
        {"timestamp": "2024-05-20 13:00:00.250000+0500", "eventMessage": "Authentication "
         "failed for user hafsah", "processImagePath": "/usr/libexec/opendirectoryd",
         "processID": 120, "subsystem": "com.apple.opendirectoryd", "category": "auth",
         "messageType": "Error", "eventType": "logEvent"},
        {"timestamp": "2024-05-20 08:30:00.000000+0000", "eventMessage": "USB device "
         "attached", "processImagePath": "/System/Library/kernel", "messageType": "Default"},
        {"count": 2, "finished": 1},
    ]
    nd = tmp_path / "unified_log.ndjson"
    nd.write_text("\n".join(json.dumps(x) for x in lines) + "\n")
    js = tmp_path / "unified_log_show.json"
    js.write_text(json.dumps(lines[:2]))
    (tmp_path / "package.json").write_text("{}")  # not picked up

    arts = macos_unified_log.parse(tmp_path, "EV203")
    assert len(arts) == 4
    nd_arts = [a for a in arts if a.source_path.endswith(".ndjson")]
    check(nd_arts)
    auth, usb = nd_arts
    assert auth.timestamp == T1 + timedelta(milliseconds=250)  # 13:00 +05:00 = 08:00 UTC
    assert auth.description == ("[Error] opendirectoryd: Authentication failed for user "
                                "hafsah")
    assert auth.extra["subsystem"] == "com.apple.opendirectoryd"
    assert usb.timestamp == T1 + timedelta(minutes=30)
    assert all(a.artifact_type is ArtifactType.UNIFIED_LOG for a in arts)
