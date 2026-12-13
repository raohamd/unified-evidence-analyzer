"""Raw and E01 disk images. The images are built in Python, so these run on every OS."""

import shutil

import pytest

from uea.cli import main
from uea.core.evidence import DiskImageEvidence, detect_kind, open_evidence


@pytest.mark.parametrize("name, kind", [("usb_stick.dd", "raw"), ("usb_stick.E01", "e01")])
def test_partitions_files_and_deleted_file(samples, name, kind):
    path = samples["dir"] / name
    assert detect_kind(path) == kind
    with open_evidence(path) as ev:
        assert isinstance(ev, DiskImageEvidence) and ev.kind == kind
        assert ev.partition_table == "DOS"
        part, = [p for p in ev.partitions if p.fs_type]
        assert part.fs_type == "FAT16" and part.start_sector == 2048 and part.mount == "/"
        assert ev.read_file("/README.TXT") == b"Bob's USB stick\r\n"
        assert ev.read_file("/BACKUP/CUSTLIST.7Z") == \
            b"7z\xbc\xaf\x27\x1c" + bytes(range(256)) * 40
        assert [e.path for e in ev.find("*/backup/*.7z")] == ["/BACKUP/CUSTLIST.7Z"]
        deleted, = [e for e in ev.walk() if e.deleted]
        assert deleted.path == "/BACKUP/_LAN.TXT"  # FAT loses the first letter of the name
        assert ev.read_entry(deleted) == b"wipe this stick on saturday\r\n"
        with pytest.raises(FileNotFoundError):
            ev.read_file("/missing.txt")


def test_e01_has_same_contents_as_raw(samples):
    with open_evidence(samples["dir"] / "usb_stick.dd") as raw, \
            open_evidence(samples["dir"] / "usb_stick.E01") as e01:
        assert raw.img.get_size() == e01.img.get_size()
        assert raw.stored_hashes == {}
        assert set(e01.stored_hashes) == {"md5", "sha1"}
        assert e01.media_hashes() == raw.media_hashes() == e01.stored_hashes


def test_fat_times_do_not_depend_on_the_pc_time_zone(samples):
    with open_evidence(samples["dir"] / "usb_stick.dd") as ev:
        entry = ev.stat("/BACKUP/CUSTLIST.7Z")
        assert entry.mtime.isoformat() == "2026-11-21T22:50:00+00:00"
        assert entry.extra["local_time"] is True


def test_verify_image_command(samples, tmp_path, capsys):
    assert main(["verify-image", str(samples["dir"] / "usb_stick.E01")]) == 0
    assert capsys.readouterr().out.count("MATCH") == 2
    assert main(["verify-image", str(samples["dir"] / "usb_stick.dd")]) == 1


def test_damaged_e01_is_not_silently_accepted(samples, tmp_path):
    bad = tmp_path / "bad.E01"
    shutil.copy(samples["dir"] / "usb_stick.E01", bad)
    data = bytearray(bad.read_bytes())
    start = data.index(b"sectors\0") + 76
    data[start + 10:start + 40] = b"\xff" * 30
    bad.write_bytes(data)
    assert main(["verify-image", str(bad)]) != 0
