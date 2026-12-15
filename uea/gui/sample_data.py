"""Fake case data for building and demoing the GUI and reports.

Used until the real parsers and evidence loader are ready. Everything here is
invented: the "story" is a small insider data-theft scenario spread across four
devices so the timeline shows every platform side by side.

    from uea.gui.sample_data import sample_artifacts, populate_case_db
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.case_db import CaseDB, EvidenceRecord

PKT = timezone(timedelta(hours=5))  # some devices recorded local Pakistan time
UTC = timezone.utc

SAMPLE_CASE = {
    "case_number": "UEA-2024-001 (SAMPLE)",
    "case_name": "Sample case: suspected data exfiltration",
    "examiner": "Ali",
    "organisation": "Unified Evidence Analyzer team",
    "notes": "Synthetic data for development only. Not real evidence.",
}


def _fake_hash(label: str, algo: str) -> str:
    return hashlib.new(algo, f"sample:{label}".encode()).hexdigest()


SAMPLE_EVIDENCE = [
    {"evidence_id": "EV001", "path": "evidence/jdoe-laptop.E01", "kind": "e01"},
    {"evidence_id": "EV002", "path": "evidence/fileserver-01.dd", "kind": "raw"},
    {"evidence_id": "EV003", "path": "evidence/jdoe-pixel7.tar", "kind": "android_backup"},
    {"evidence_id": "EV004", "path": "evidence/jdoe-macbook.dd", "kind": "raw"},
]
for _e in SAMPLE_EVIDENCE:
    for _algo in ("md5", "sha1", "sha256"):
        _e[_algo] = _fake_hash(_e["evidence_id"], _algo)


def sample_artifacts() -> list[Artifact]:
    """Return ~30 fake artifacts covering every platform and most artifact types."""
    W, L, M, A, B = (SourcePlatform.WINDOWS, SourcePlatform.LINUX, SourcePlatform.MACOS,
                     SourcePlatform.ANDROID, SourcePlatform.BROWSER)
    T = ArtifactType
    rows = [
        # (timestamp, platform, type, description, evidence, path, ts_desc, user, extra)
        (datetime(2024, 3, 1, 9, 2, tzinfo=PKT), W, T.EVENT_LOG,
         "Logon success (4624), logon type 2 (interactive)", "EV001",
         "/Windows/System32/winevt/Logs/Security.evtx", "Event Recorded", "jdoe",
         {"event_id": 4624, "logon_type": 2}),
        (datetime(2024, 3, 1, 9, 15, tzinfo=PKT), B, T.BROWSER_HISTORY,
         "Visited https://mail.example.com/inbox", "EV001",
         "/Users/jdoe/AppData/Local/Google/Chrome/User Data/Default/History", "Last Visited",
         "jdoe", {"browser": "Chrome", "visit_count": 14}),
        (datetime(2024, 3, 1, 11, 40, tzinfo=UTC), L, T.AUTH_LOG,
         "Accepted password for jdoe from 10.0.0.23 port 51122 ssh2", "EV002",
         "/var/log/auth.log", "Event Recorded", "jdoe", {"src_ip": "10.0.0.23"}),
        (datetime(2024, 3, 1, 11, 42, tzinfo=UTC), L, T.SHELL_HISTORY,
         "tar czf /tmp/q1.tgz /srv/finance/reports/2024-Q1", "EV002",
         "/home/jdoe/.bash_history", "Approximate (order only)", "jdoe", {"line": 212}),
        (datetime(2024, 3, 1, 11, 44, tzinfo=UTC), L, T.SHELL_HISTORY,
         "scp /tmp/q1.tgz jdoe@10.0.0.23:/Users/jdoe/Downloads/", "EV002",
         "/home/jdoe/.bash_history", "Approximate (order only)", "jdoe", {"line": 213}),
        (datetime(2024, 3, 1, 11, 45, tzinfo=UTC), L, T.SHELL_HISTORY,
         "rm /tmp/q1.tgz && history -c", "EV002",
         "/home/jdoe/.bash_history", "Approximate (order only)", "jdoe", {"line": 214}),
        (datetime(2024, 3, 1, 11, 46, tzinfo=UTC), L, T.SYSLOG,
         "pam_unix(sshd:session): session closed for user jdoe", "EV002",
         "/var/log/syslog", "Event Recorded", "jdoe", {}),
        (datetime(2024, 3, 1, 16, 47, tzinfo=PKT), M, T.UNIFIED_LOG,
         "scp-received file q1.tgz written to ~/Downloads", "EV004",
         "/private/var/db/diagnostics", "Event Recorded", "jdoe", {"subsystem": "com.openssh"}),
        (datetime(2024, 3, 1, 16, 50, tzinfo=PKT), M, T.PLIST,
         "Recent item: q1.tgz opened with Archive Utility", "EV004",
         "/Users/jdoe/Library/Application Support/com.apple.sharedfilelist/"
         "com.apple.LSSharedFileList.RecentDocuments.sfl2",
         "Last Opened", "jdoe", {"app": "Archive Utility"}),
        (datetime(2024, 3, 2, 10, 3, tzinfo=PKT), W, T.REGISTRY,
         "USB device connected: SanDisk Ultra USB 3.0 (serial 4C530001230517)", "EV001",
         "/Windows/System32/config/SYSTEM", "First Connected", None,
         {"key": r"ControlSet001\Enum\USBSTOR", "serial": "4C530001230517"}),
        (datetime(2024, 3, 2, 10, 4, tzinfo=PKT), W, T.EVENT_LOG,
         "New service installed (7045): UsbSyncHelper", "EV001",
         "/Windows/System32/winevt/Logs/System.evtx", "Event Recorded", "jdoe",
         {"event_id": 7045, "service": "UsbSyncHelper"}),
        (datetime(2024, 3, 2, 10, 5, tzinfo=PKT), W, T.PREFETCH,
         "CMD.EXE executed (run count 7)", "EV001",
         "/Windows/Prefetch/CMD.EXE-0BD30981.pf", "Last Run", "jdoe", {"run_count": 7}),
        (datetime(2024, 3, 2, 10, 6, tzinfo=PKT), W, T.PREFETCH,
         "ROBOCOPY.EXE executed (run count 1)", "EV001",
         "/Windows/Prefetch/ROBOCOPY.EXE-5A4C1F0B.pf", "Last Run", "jdoe", {"run_count": 1}),
        (datetime(2024, 3, 2, 10, 9, tzinfo=PKT), W, T.LNK,
         "Shortcut to E:\\Backup\\Q1-finance.zip", "EV001",
         "/Users/jdoe/AppData/Roaming/Microsoft/Windows/Recent/Q1-finance.zip.lnk",
         "Target Accessed", "jdoe", {"volume_serial": "A41E-77C2", "drive_type": "removable"}),
        (datetime(2024, 3, 2, 10, 10, tzinfo=PKT), W, T.REGISTRY,
         "RecentDocs: Q1-finance.zip", "EV001",
         "/Users/jdoe/NTUSER.DAT", "Key Last Written", "jdoe",
         {"key": r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs\.zip"}),
        (datetime(2024, 3, 2, 10, 12, tzinfo=PKT), W, T.REGISTRY,
         "UserAssist: sdelete64.exe launched (count 2)", "EV001",
         "/Users/jdoe/NTUSER.DAT", "Last Run", "jdoe", {"count": 2}),
        (datetime(2024, 3, 2, 10, 14, tzinfo=PKT), W, T.FILE_SYSTEM,
         "File deleted: C:\\Users\\jdoe\\Documents\\Q1-finance.zip", "EV001",
         "/$MFT", "MFT Entry Modified", "jdoe", {"mft_entry": 88231}),
        (datetime(2024, 3, 2, 10, 20, tzinfo=PKT), W, T.EVENT_LOG,
         "Security log cleared (1102)", "EV001",
         "/Windows/System32/winevt/Logs/Security.evtx", "Event Recorded", "jdoe",
         {"event_id": 1102}),
        (datetime(2024, 3, 2, 13, 31, tzinfo=PKT), B, T.BROWSER_HISTORY,
         "Visited https://filedrop.example.net/upload", "EV001",
         "/Users/jdoe/AppData/Roaming/Mozilla/Firefox/Profiles/x1.default/places.sqlite",
         "Last Visited", "jdoe", {"browser": "Firefox", "visit_count": 2}),
        (datetime(2024, 3, 2, 13, 33, tzinfo=PKT), B, T.BROWSER_COOKIE,
         "Cookie set for filedrop.example.net (session_id)", "EV001",
         "/Users/jdoe/AppData/Roaming/Mozilla/Firefox/Profiles/x1.default/cookies.sqlite",
         "Created", "jdoe", {"browser": "Firefox", "host": "filedrop.example.net"}),
        (datetime(2024, 3, 2, 13, 38, tzinfo=PKT), B, T.BROWSER_DOWNLOAD,
         "Downloaded share-receipt.pdf from filedrop.example.net", "EV001",
         "/Users/jdoe/AppData/Local/Google/Chrome/User Data/Default/History", "Download Completed",
         "jdoe", {"browser": "Chrome", "bytes": 48211}),
        (datetime(2024, 3, 2, 13, 52, tzinfo=PKT), A, T.SMS,
         "SMS to +92 300 0000000: \"done, sent the files\"", "EV003",
         "/data/data/com.android.providers.telephony/databases/mmssms.db", "Sent", "jdoe",
         {"direction": "outgoing", "thread_id": 41}),
        (datetime(2024, 3, 2, 13, 55, tzinfo=PKT), A, T.SMS,
         "SMS from +92 300 0000000: \"got them, delete everything\"", "EV003",
         "/data/data/com.android.providers.telephony/databases/mmssms.db", "Received", "jdoe",
         {"direction": "incoming", "thread_id": 41}),
        (datetime(2024, 3, 2, 14, 2, tzinfo=PKT), A, T.CALL_LOG,
         "Outgoing call to +92 300 0000000 (3 min 12 s)", "EV003",
         "/data/data/com.android.providers.contacts/databases/calllog.db", "Call Started",
         "jdoe", {"duration_s": 192, "direction": "outgoing"}),
        (datetime(2024, 3, 2, 14, 10, tzinfo=PKT), A, T.CONTACT,
         "Contact \"R. Khan\" (+92 300 0000000) modified", "EV003",
         "/data/data/com.android.providers.contacts/databases/contacts2.db", "Last Modified",
         "jdoe", {"display_name": "R. Khan"}),
        (datetime(2024, 3, 3, 8, 0, tzinfo=PKT), M, T.PLIST,
         "Login item added: UsbSyncHelper.app", "EV004",
         "/Users/jdoe/Library/Application Support/com.apple.backgroundtaskmanagementagent/"
         "backgrounditems.btm", "Created", "jdoe", {"bundle": "com.example.usbsync"}),
        (datetime(2024, 3, 3, 8, 30, tzinfo=PKT), W, T.EVENT_LOG,
         "Logon failure (4625) for administrator", "EV001",
         "/Windows/System32/winevt/Logs/Security.evtx", "Event Recorded", "administrator",
         {"event_id": 4625, "failure_reason": "Unknown user name or bad password"}),
        (datetime(2024, 3, 3, 9, 0, tzinfo=UTC), L, T.AUTH_LOG,
         "sudo: jdoe : TTY=pts/0 ; COMMAND=/usr/bin/journalctl --vacuum-time=1s", "EV002",
         "/var/log/auth.log", "Event Recorded", "jdoe", {"command": "journalctl"}),
        (datetime(2024, 3, 3, 9, 5, tzinfo=UTC), SourcePlatform.UNKNOWN, T.OTHER,
         "Unrecognised file with high entropy: /srv/tmp/.cache.bin", "EV002",
         "/srv/tmp/.cache.bin", "Modified", None, {"entropy": 7.98}),
    ]
    out = []
    for ts, src, typ, desc, ev, path, ts_desc, user, extra in rows:
        out.append(Artifact(
            timestamp=ts, source=src, artifact_type=typ, description=desc, evidence_id=ev,
            source_path=path, source_hash=_fake_hash(path, "sha256"),
            parser="uea.gui.sample_data", timestamp_desc=ts_desc, user=user, extra=extra,
        ))
    out.sort(key=lambda a: a.timestamp)
    return out


def populate_case_db(db: CaseDB, examiner: str = "Ali") -> None:
    """Fill an (empty) CaseDB with the sample evidence, custody log and artifacts."""
    start = datetime(2024, 3, 10, 9, 0, tzinfo=UTC)
    db.log_custody("Case created", examiner=examiner, notes="Sample case")
    for i, e in enumerate(SAMPLE_EVIDENCE):
        added = (start + timedelta(minutes=20 * i)).isoformat()
        db.add_evidence(EvidenceRecord(
            evidence_id=e["evidence_id"], path=e["path"], kind=e["kind"], md5=e["md5"],
            sha1=e["sha1"], sha256=e["sha256"], added_at=added, examiner=examiner,
        ), replace=True)
        db.log_custody("Evidence added and hashed", evidence_id=e["evidence_id"],
                       examiner=examiner, notes=e["path"])
    db.conn.commit()
    db.add_artifacts(sample_artifacts())
    db.log_custody("Parsers run (sample data)", examiner=examiner)
