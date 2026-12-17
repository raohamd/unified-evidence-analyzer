"""Tests for the Windows parsers (synthetic data only)."""

import json
import os
import struct
from datetime import datetime, timedelta, timezone

import pytest
from wl_samples import cfb, destlist_v4, event_xml, filetime, lnk, mam, prefetch_v30

from uea.core.artifact import ArtifactType, SourcePlatform
from uea.core.evidence import open_evidence
from uea.parsers.windows_linux import event_logs, prefetch, registry
from uea.parsers.windows_linux import lnk as lnk_parser
from uea.parsers.windows_linux._xpress import decompress

UTC = timezone.utc
T1 = datetime(2026, 11, 21, 22, 30, 5, tzinfo=UTC)
T2 = datetime(2026, 11, 20, 9, 0, 0, tzinfo=UTC)


def check(arts):
    assert all(a.timestamp.utcoffset() == timedelta(0) for a in arts)
    for a in arts:
        json.dumps(a.extra)


# --------------------------------------------------------------------------- prefetch

PF_FILES = ["\\VOLUME{01d2}\\WINDOWS\\SYSTEM32\\NTDLL.DLL",
            "\\VOLUME{01d2}\\PROGRAM FILES\\7-ZIP\\7Z.EXE"]


def test_xpress_literals_round_trip():
    data = bytes(range(256)) * 3 + b"hello prefetch"
    packed = mam(data)
    assert decompress(packed[8:], len(data)) == data


def test_prefetch_uncompressed_and_compressed(tmp_path):
    raw = prefetch_v30("7Z.EXE", [T1, T2], 2, PF_FILES)
    pf_dir = tmp_path / "Windows" / "Prefetch"
    pf_dir.mkdir(parents=True)
    (pf_dir / "7Z.EXE-A1B2C3D4.pf").write_bytes(raw)
    (pf_dir / "RCLONE.EXE-11223344.pf").write_bytes(
        mam(prefetch_v30("RCLONE.EXE", [T1 + timedelta(minutes=5)], 1, PF_FILES)))
    (pf_dir / "BROKEN.EXE-00000000.pf").write_bytes(b"MAM\x04" + b"\0" * 60)

    with open_evidence(tmp_path) as ev:
        arts = prefetch.parse(ev, "EV001")
    check(arts)
    assert [a.timestamp for a in arts] == [T2, T1, T1 + timedelta(minutes=5)]
    assert all(a.artifact_type is ArtifactType.PREFETCH for a in arts)
    assert all(a.source is SourcePlatform.WINDOWS for a in arts)
    last = [a for a in arts if a.timestamp == T1][0]
    assert last.timestamp_desc == "Last Run" and last.description == "7Z.EXE executed (run 2 times)"
    assert last.extra["run_count"] == 2
    assert last.extra["path"].endswith("\\7Z.EXE")
    assert last.extra["volumes"][0]["serial"] == "1234ABCD"
    assert [a for a in arts if a.timestamp == T2][0].timestamp_desc == "Previous Run"
    assert arts[-1].extra["compressed"] is True and arts[-1].description.startswith("RCLONE.EXE")


def test_prefetch_skips_placeholder_samples(samples, caplog):
    with open_evidence(samples["dir"] / "windows_c_drive") as ev:
        assert prefetch.parse(ev, "EV001") == []
    assert "could not read /Windows/Prefetch/CMD.EXE-0BD30981.pf" in caplog.text


# --------------------------------------------------------------------------- event logs

def test_evtx_logon_and_service_install():
    logon = event_xml(4624, "Security", "2026-11-21T22:10:04.1234567Z", {
        "TargetUserName": "bob", "TargetDomainName": "CORP", "LogonType": "10",
        "IpAddress": "10.0.0.7"})
    art = event_logs.artifact_from_xml(logon, "EV001", "/Security.evtx", "abc")
    assert art.description == "Logon type 10 RemoteInteractive (RDP) by CORP\\bob from 10.0.0.7"
    assert art.timestamp == datetime(2026, 11, 21, 22, 10, 4, 123456, tzinfo=UTC)
    assert art.user == "bob" and art.artifact_type is ArtifactType.EVENT_LOG
    assert art.extra["event_id"] == 4624 and art.extra["data"]["IpAddress"] == "10.0.0.7"

    svc = event_xml(7045, "System", "2026-11-21T22:31:00Z", {
        "ServiceName": "PSEXESVC", "ImagePath": "%SystemRoot%\\PSEXESVC.exe"},
        provider="Service Control Manager")
    art = event_logs.artifact_from_xml(svc, "EV001")
    assert art.description == "Service installed: PSEXESVC (%SystemRoot%\\PSEXESVC.exe)"
    check([art])


def test_evtx_skips_noise_and_unknown_events():
    system_logon = event_xml(4624, "Security", "2026-11-21T22:10:04Z", {
        "TargetUserName": "SYSTEM", "TargetDomainName": "NT AUTHORITY", "LogonType": "5"})
    machine = event_xml(4624, "Security", "2026-11-21T22:10:04Z", {
        "TargetUserName": "WS01$", "TargetDomainName": "CORP", "LogonType": "3"})
    other = event_xml(5156, "Security", "2026-11-21T22:10:04Z", {})
    for xml in (system_logon, machine, other, "<not xml"):
        assert event_logs.artifact_from_xml(xml, "EV001") is None


def test_evtx_failed_logon_and_log_cleared():
    failed = event_xml(4625, "Security", "2026-11-21T22:00:00Z", {
        "TargetUserName": "admin", "TargetDomainName": "WS01", "LogonType": "3",
        "IpAddress": "203.0.113.5"})
    assert "Failed logon type 3 Network for WS01\\admin from 203.0.113.5" == \
        event_logs.artifact_from_xml(failed, "EV001").description
    cleared = event_xml(1102, "Security", "2026-11-21T23:00:00Z", {"SubjectUserName": "bob"},
                        provider="Microsoft-Windows-Eventlog")
    assert event_logs.artifact_from_xml(cleared, "EV001").description == \
        "Security log cleared by bob"


def test_evtx_parse_runs_on_folder_without_logs(samples):
    pytest.importorskip("Evtx")
    with open_evidence(samples["dir"] / "windows_c_drive") as ev:
        assert event_logs.parse(ev, "EV001") == []


# --------------------------------------------------------------------------- LNK / jump lists

def test_lnk_recent_and_jump_lists(tmp_path):
    user = tmp_path / "Users" / "bob" / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Recent"
    (user / "AutomaticDestinations").mkdir(parents=True)
    (user / "CustomDestinations").mkdir(parents=True)
    recent = user / "customers.xlsx.lnk"
    recent.write_bytes(lnk("E:\\exfil\\customers.xlsx", T2, serial=0xCAFEF00D))
    os.utime(recent, (T1.timestamp(), T1.timestamp()))
    item = lnk("E:\\exfil\\archive.7z", T2)
    (user / "AutomaticDestinations" / "f01b4d95cf55d32a.automaticDestinations-ms").write_bytes(
        cfb({"1": item, "DestList": destlist_v4([(1, "E:\\exfil\\archive.7z", T1, 4)])}))
    custom = user / "CustomDestinations" / "5afe4de1b92fc382.customDestinations-ms"
    custom.write_bytes(b"\x02\x00\x00\x00" + b"\0" * 16 + lnk("C:\\Tools\\rclone.exe", T2,
                                                               arguments="copy E: remote:"))
    os.utime(custom, (T2.timestamp(), T2.timestamp()))

    with open_evidence(tmp_path) as ev:
        arts = lnk_parser.parse(ev, "EV001")
    check(arts)
    assert all(a.artifact_type is ArtifactType.LNK and a.user == "bob" for a in arts)
    by_desc = {a.description: a for a in arts}
    opened = by_desc["Opened E:\\exfil\\customers.xlsx"]
    assert opened.timestamp == T1 and opened.timestamp_desc == "Last Opened (LNK modified)"
    assert opened.extra["drive_serial"] == "CAFEF00D" and opened.extra["machine_id"] == "ws01"
    jump = by_desc["Jump list: opened E:\\exfil\\archive.7z with Windows Explorer"]
    assert jump.timestamp == T1 and jump.extra["access_count"] == 4
    assert jump.extra["app_name"] == "Windows Explorer"
    assert jump.extra["app_id"] == "f01b4d95cf55d32a" and jump.extra["drive_type"] == "fixed"
    customs = [a for a in arts if a.extra.get("jump_list") == "custom"]
    assert len(customs) == 1 and customs[0].extra["arguments"] == "copy E: remote:"


def test_lnk_rejects_garbage():
    with pytest.raises(lnk_parser.LnkError):
        lnk_parser.parse_lnk(b"not a link" * 10)
    with pytest.raises(lnk_parser.LnkError):
        lnk_parser.read_cfb(b"\0" * 1024)


# --------------------------------------------------------------------------- registry

class FakeValue:
    def __init__(self, name, value=None, raw=None):
        self._name, self._value = name, value
        self._raw = raw if raw is not None else str(value).encode("utf-16-le")

    def name(self):
        return self._name

    def value(self):
        return self._value

    def raw_data(self):
        return self._raw


class FakeKey:
    def __init__(self, name, values=(), subkeys=(), written=T1):
        self._name, self._values, self._subkeys = name, list(values), list(subkeys)
        self._written = written.replace(tzinfo=None)  # python-registry gives naive UTC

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


def nest(path, leaf):
    """Wrap ``leaf`` in keys for each part of ``path`` (outermost first)."""
    parts = path.split("\\")
    key = leaf
    for part in reversed(parts):
        key = FakeKey(part, subkeys=[key])
    return key


def userassist_value(name, runs, when):
    data = bytearray(72)
    struct.pack_into("<IIII", data, 0, 0, runs, 2, 65_000)
    struct.pack_into("<Q", data, 60, filetime(when))
    import codecs
    return FakeValue(codecs.encode(name, "rot_13"), raw=bytes(data))


def file_entry_item(name):
    raw = bytearray(b"\0\0\x31\0" + b"\0" * 10) + name.encode() + b"\0"
    if len(raw) % 2:
        raw += b"\0"
    struct.pack_into("<HH", raw, 8, (46 << 9) | (11 << 5) | 21, (22 << 11) | (5 << 5))
    struct.pack_into("<H", raw, 0, len(raw))
    return bytes(raw)


def test_registry_ntuser_userassist_and_run_keys():
    ua = FakeKey("{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", subkeys=[FakeKey("Count", values=[
        userassist_value("{6D809377-6AF0-444B-8957-A3773F02200E}\\7-Zip\\7zFM.exe", 3, T1),
        userassist_value("UEME_CTLSESSION", 9, T1)])])
    run = FakeKey("Run", values=[FakeValue("Updater", "C:\\Users\\bob\\up.exe")], written=T2)
    current = FakeKey("CurrentVersion", subkeys=[FakeKey("Explorer", subkeys=[
        FakeKey("UserAssist", subkeys=[ua])]), run])
    root = FakeKey("ROOT", subkeys=[nest("Software\\Microsoft\\Windows", current)])
    arts = registry.artifacts_from_hive("ntuser", root, "EV001", "/Users/bob/NTUSER.DAT")
    check(arts)
    descs = sorted(a.description for a in arts)
    assert descs == [
        "Autostart (HKCU\\...\\Run): Updater = C:\\Users\\bob\\up.exe",
        "Program run (UserAssist): %ProgramFiles%\\7-Zip\\7zFM.exe (3 times)",
    ]
    assert {a.user for a in arts} == {"bob"}
    assert {a.timestamp for a in arts} == {T1, T2}


def test_registry_usb_devices_and_shellbags():
    props = FakeKey("Properties", subkeys=[FakeKey("{83da6326-97a6-4088-9453-a1923f573b29}",
        subkeys=[FakeKey(code, subkeys=[], values=[FakeValue("", raw=struct.pack(
            "<Q", filetime(when)))]) for code, when in (("0064", T2), ("0066", T1))])])
    inst = FakeKey("AA1234567890&0", values=[FakeValue("FriendlyName", "SanDisk Cruzer USB")],
                   subkeys=[props])
    system = FakeKey("ROOT", subkeys=[
        FakeKey("Select", values=[FakeValue("Current", 1)]),
        nest("ControlSet001\\Enum\\USBSTOR",
             FakeKey("Disk&Ven_SanDisk&Prod_Cruzer&Rev_1.00", subkeys=[inst])),
    ])
    arts = registry.artifacts_from_hive("system", system, "EV001",
                                        "/Windows/System32/config/SYSTEM")
    check(arts)
    assert sorted((a.timestamp_desc, a.timestamp) for a in arts) == [
        ("First Install", T2), ("Last Connected", T1)]
    assert arts[0].extra["serial"] == "AA1234567890" and arts[0].extra["vendor"] == "SanDisk"

    folder = FakeKey("0", values=[FakeValue("0", raw=file_entry_item("exfil"))], written=T1,
                     subkeys=[FakeKey("0", written=T1)])
    drive = FakeKey("0", subkeys=[folder], values=[FakeValue("0", raw=file_entry_item("exfil"))],
                    written=T2)
    bagmru = FakeKey("BagMRU", subkeys=[drive],
                     values=[FakeValue("0", raw=b"\x19\x00\x2f\x45:\\" + b"\0" * 19)])
    usrclass = FakeKey("ROOT", subkeys=[nest(
        "Local Settings\\Software\\Microsoft\\Windows\\Shell", bagmru)])
    arts = registry.artifacts_from_hive("usrclass", usrclass, "EV001",
                                        "/Users/bob/AppData/Local/Microsoft/Windows/UsrClass.dat")
    paths = [a.extra["path"] for a in arts]
    assert arts[0].description == "ShellBag entry: E:"
    assert all(a.timestamp_desc == "ShellBag Key Last Written" for a in arts)
    assert paths == ["E:", "E:\\exfil", "E:\\exfil\\exfil"]
    assert arts[1].extra["modified"] == "2026-11-21T22:05:00+00:00"
    assert all(a.user == "bob" for a in arts)


def test_registry_parse_skips_non_hives(samples):
    pytest.importorskip("Registry")
    with open_evidence(samples["dir"] / "windows_c_drive") as ev:
        assert registry.parse(ev, "EV001") == []


# --------------------------------------------------------------------------- review fixes

def test_damaged_files_are_logged_with_their_path(tmp_path, caplog):
    recent = tmp_path / "Users" / "bob" / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Recent"
    recent.mkdir(parents=True)
    (recent / "broken.lnk").write_bytes(b"not a shortcut")
    (tmp_path / "Users" / "bob" / "NTUSER.DAT").write_bytes(b"not a hive")
    with open_evidence(tmp_path) as ev:
        assert lnk_parser.parse(ev, "EV001") == []
        if registry_available():
            assert registry.parse(ev, "EV001") == []
    assert "LNK parser: could not read /Users/bob/AppData/Roaming/Microsoft/Windows/Recent/" \
        "broken.lnk" in caplog.text
    if registry_available():
        assert "Registry parser: /Users/bob/NTUSER.DAT is not a registry hive" in caplog.text


def test_evtx_damaged_file_is_logged(tmp_path, caplog):
    pytest.importorskip("Evtx")
    logs = tmp_path / "Windows" / "System32" / "winevt" / "Logs"
    logs.mkdir(parents=True)
    (logs / "Security.evtx").write_bytes(b"ElfFile\0" + b"\0" * 100)
    (logs / "System.evtx").write_bytes(b"MZ not a log")
    with open_evidence(tmp_path) as ev:
        assert event_logs.parse(ev, "EV001") == []
    assert "/Windows/System32/winevt/Logs/Security.evtx" in caplog.text
    assert "EVTX parser: /Windows/System32/winevt/Logs/System.evtx is not an event log" \
        in caplog.text


def test_evtx_finds_loose_exported_logs(tmp_path):
    logs = tmp_path / "Windows" / "System32" / "winevt" / "Logs"
    logs.mkdir(parents=True)
    for name in ("Security.evtx", "Application.evtx"):
        (logs / name).write_bytes(b"")
    (tmp_path / "exports").mkdir()
    (tmp_path / "exports" / "dc01-security-export.evtx").write_bytes(b"")
    with open_evidence(tmp_path) as ev:
        found = sorted(e.path for e in event_logs.evtx_files(ev))
    assert found == ["/Windows/System32/winevt/Logs/Security.evtx",
                     "/exports/dc01-security-export.evtx"]


def registry_available():
    try:
        import Registry  # noqa: F401
    except ImportError:
        return False
    return True
