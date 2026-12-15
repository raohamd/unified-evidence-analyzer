from datetime import timezone

import pytest

from uea.core.artifact import ArtifactType, SourcePlatform
from uea.importers import detect_format, import_timeline_csv
from uea.importers.timeline_csv import parse_time

L2T = (
    "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,"
    "filename,inode,notes,format,extra\n"
    "03/14/2024,09:15:02,UTC,M...,WEBHIST,Chrome History,Last Visited Time,ali,LAPTOP,"
    "visit,https://mega.nz/upload,2,/Users/ali/History,-,-,sqlite/chrome_27_history,-\n"
    "03/14/2024,09:16:00,UTC,..C.,EVT,WinEVTX,Creation Time,-,LAPTOP,"
    "logon,Event 4624 logon,2,C:/Windows/System32/winevt/Security.evtx,-,-,winevtx,-\n"
    "00/00/0000,00:00:00,UTC,....,FILE,OS,-,-,-,-,broken,2,-,-,-,filestat,-\n"
)
DYNAMIC = (
    "datetime,timestamp_desc,source,source_long,message,parser,display_name,tag\n"
    "2024-03-14T09:20:00.123456+00:00,Content Modification Time,FILE,File stat,"
    "secret.zip modified,filestat,OS:/home/ali/secret.zip,-\n"
)
EVTX = (
    "RecordNumber,TimeCreated,EventId,Level,Provider,Channel,Computer,UserName,"
    "MapDescription,PayloadData1,PayloadData2,PayloadData3,ExecutableInfo,SourceFile\n"
    "1,2024-03-14 09:30:00.1234567,4624,Info,Microsoft-Windows-Security-Auditing,"
    "Security,LAPTOP,CORP\\ali,Successful logon,Target: CORP\\ali,LogonType 10,,,"
    "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx\n"
)
MFT = (
    "EntryNumber,InUse,ParentPath,FileName,Extension,FileSize,Created0x10,"
    "LastModified0x10,Copied,Timestomped\n"
    "42,False,.\\Users\\ali\\Desktop,plans.docx,.docx,2048,2024-03-14 08:00:00.0000000,"
    "2024-03-14 08:05:00.0000000,False,True\n"
)
PECMD = (
    "SourceFilename,ExecutableName,RunCount,LastRun,Hash\n"
    "C:\\Windows\\Prefetch\\RCLONE.EXE-1A2B.pf,RCLONE.EXE,3,2024-03-14 10:00:00,1A2B\n"
)


def _write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


@pytest.mark.parametrize("text,fmt", [
    (L2T, "plaso_l2tcsv"), (DYNAMIC, "plaso_dynamic"), (EVTX, "evtxecmd"),
    (MFT, "mftecmd"), (PECMD, "pecmd"),
])
def test_detect(text, fmt):
    assert detect_format(text.splitlines()[0].split(",")) == fmt


def test_l2tcsv(tmp_path):
    r = import_timeline_csv(_write(tmp_path, "l2t.csv", L2T), "EV005")
    assert r.rows == 3 and r.skipped == 1 and len(r.artifacts) == 2
    web = r.artifacts[0]
    assert web.artifact_type == ArtifactType.BROWSER_HISTORY
    assert web.source == SourcePlatform.BROWSER
    assert web.timestamp.tzinfo == timezone.utc and web.user == "ali"
    assert r.artifacts[1].artifact_type == ArtifactType.EVENT_LOG
    assert all(a.source_hash and a.evidence_id == "EV005" for a in r.artifacts)


def test_dynamic_and_kape(tmp_path):
    d = import_timeline_csv(_write(tmp_path, "d.csv", DYNAMIC), "EV005").artifacts[0]
    assert d.source_path == "/home/ali/secret.zip"
    e = import_timeline_csv(_write(tmp_path, "e.csv", EVTX), "EV005").artifacts[0]
    assert e.extra["event_id"] == "4624" and e.user == "CORP\\ali"
    m = import_timeline_csv(_write(tmp_path, "m.csv", MFT), "EV005").artifacts[0]
    assert m.extra["deleted"] and m.extra["timestomped"]
    assert m.source_path.endswith("Desktop\\plans.docx")
    p = import_timeline_csv(_write(tmp_path, "p.csv", PECMD), "EV005").artifacts[0]
    assert p.artifact_type == ArtifactType.PREFETCH and "RCLONE" in p.description


def test_unknown_csv_rejected(tmp_path):
    with pytest.raises(ValueError):
        import_timeline_csv(_write(tmp_path, "x.csv", "a,b\n1,2\n"), "EV005")


def test_parse_time_local_zone():
    t = parse_time("2024-03-14 14:00:00", "Asia/Karachi")
    assert t.hour == 9 and t.tzinfo == timezone.utc
    assert parse_time("1601-01-01 00:00:00") is None


def test_parse_time_unknown_zone_is_an_error():
    with pytest.raises(ValueError, match="unknown time zone"):
        parse_time("2024-03-14 14:00:00", "Mars/Olympus_Mons")


def test_l2tcsv_unknown_zone_row_is_skipped_and_reported(tmp_path):
    bad = L2T.replace("03/14/2024,09:15:02,UTC", "03/14/2024,09:15:02,Nowhere/Land")
    r = import_timeline_csv(_write(tmp_path, "l2t.csv", bad), "EV005")
    assert len(r.artifacts) == 1 and r.skipped == 2
    assert any("unknown time zone 'Nowhere/Land'" in e for e in r.errors)
