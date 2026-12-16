import sqlite3

import pytest

from uea.core.evidence import (
    AndroidBackupEvidence,
    DiskImageEvidence,
    FolderEvidence,
    ZipEvidence,
    detect_kind,
    guess_platform,
    open_evidence,
)


def test_detect_kind_by_signature(samples):
    d = samples["dir"]
    assert detect_kind(d / "windows_c_drive") == "folder"
    assert detect_kind(d / "macos_collection.zip") == "zip"
    assert detect_kind(d / "android_backup.ab") == "android_backup"
    if samples["has_image"]:
        assert detect_kind(d / "linux_disk.img") == "raw"


def test_folder_evidence(samples):
    with open_evidence(samples["dir"] / "windows_c_drive") as ev:
        assert isinstance(ev, FolderEvidence)
        pf = ev.find("*/prefetch/*.pf")  # case-insensitive glob
        assert sorted(e.name for e in pf) == ["7Z.EXE-A1B2C3D4.pf", "CMD.EXE-0BD30981.pf"]
        assert ev.read_file("/Windows/System32/drivers/etc/hosts").startswith(b"127.0.0.1")
        assert ev.stat("/Windows/Prefetch/CMD.EXE-0BD30981.pf").mtime.isoformat() \
            == "2026-11-21T22:30:00+00:00"
        assert guess_platform(ev) == "windows"


def test_folder_evidence_blocks_path_escape(samples):
    with open_evidence(samples["dir"] / "windows_c_drive") as ev:
        with pytest.raises(FileNotFoundError):
            ev.read_file("/../macos_collection.zip")


def test_zip_evidence(samples):
    with open_evidence(samples["dir"] / "macos_collection.zip") as ev:
        assert isinstance(ev, ZipEvidence)
        assert ev.exists("/Users/carol/Desktop/notes.txt")
        assert ev.stat("/Users").is_dir
        assert b"bob" in ev.read_file("/Users/carol/Desktop/notes.txt")
        assert guess_platform(ev) == "macos"


def test_android_backup_evidence(samples, tmp_path):
    with open_evidence(samples["dir"] / "android_backup.ab") as ev:
        assert isinstance(ev, AndroidBackupEvidence)
        assert ev.header["compressed"] is True
        data = ev.read_file("/apps/com.android.providers.telephony/db/mmssms.db")
    db = tmp_path / "sms.db"
    db.write_bytes(data)
    bodies = [r[0] for r in sqlite3.connect(db).execute("SELECT body FROM sms ORDER BY date")]
    assert bodies[-1] == "Uploaded. Delete this chat."


def test_disk_image_partitions_and_files(samples):
    if not samples["has_image"]:
        pytest.skip("mkfs.ext4/debugfs not available")
    with open_evidence(samples["dir"] / "linux_disk.img") as ev:
        assert isinstance(ev, DiskImageEvidence)
        assert ev.partition_table == "DOS"
        linux = [p for p in ev.partitions if p.fs_type]
        assert len(linux) == 1 and linux[0].fs_type == "EXT4" and linux[0].start_sector == 2048
        assert b"scp /tmp/db.tgz" in ev.read_file("/home/alice/.bash_history")
        deleted = [e for e in ev.walk() if e.deleted]
        assert [e.path for e in deleted] == ["/home/alice/secret_plan.txt"]
        assert guess_platform(ev) == "linux"


def test_disk_image_walk_is_cached_and_subtrees_match(samples):
    if not samples["has_image"]:
        pytest.skip("mkfs.ext4/debugfs not available")
    with open_evidence(samples["dir"] / "linux_disk.img") as ev:
        fresh = [e.path for e in ev.walk("/home")]
        first = [e.path for e in ev.walk()]
        calls = []
        ev._walk_uncached = lambda root: calls.append(root) or iter(())
        assert [e.path for e in ev.walk()] == first
        assert [e.path for e in ev.walk("/home")] == fresh
        assert [e.path for e in ev.walk("/HOME")] == fresh
        assert calls == []
