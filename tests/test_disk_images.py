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


# ---------------------------------------------------------------- image names (.001, .dd)

def test_e01_with_any_name_opens(samples, tmp_path):
    """An E01 saved as disk.001 or disk.dd is found by signature and opened on its own,
    instead of failing in pyewf.glob ("unsupported extension")."""
    for name in ("Siezed_Evidence.001", "image.dd"):
        path = tmp_path / name
        shutil.copy(samples["dir"] / "usb_stick.E01", path)
        assert detect_kind(path) == "e01"
        with open_evidence(path) as ev:
            assert ev.read_file("/README.TXT") == b"Bob's USB stick\r\n"


def test_single_raw_001_opens(samples, tmp_path):
    path = tmp_path / "Siezed_Evidence.001"
    shutil.copy(samples["dir"] / "usb_stick.dd", path)
    (tmp_path / "Siezed_Evidence.001.txt").write_text("FTK Imager log")  # not a segment
    assert detect_kind(path) == "raw"
    with open_evidence(path) as ev:
        assert ev.read_file("/README.TXT") == b"Bob's USB stick\r\n"


def _split(src, folder, piece):
    data = src.read_bytes()
    parts = [data[i:i + piece] for i in range(0, len(data), piece)]
    for n, part in enumerate(parts, 1):
        (folder / f"disk.{n:03d}").write_bytes(part)
    return folder / "disk.001", len(parts)


def test_split_raw_reads_as_one_disk(samples, tmp_path):
    from uea.core.hashing import evidence_files, hash_evidence, hash_file
    src = samples["dir"] / "usb_stick.dd"
    first, count = _split(src, tmp_path, 1_000_003)  # odd size: reads cross segment ends
    assert count > 1
    assert evidence_files(first) == [tmp_path / f"disk.{n:03d}" for n in range(1, count + 1)]
    assert hash_evidence(first) == hash_file(src)
    with open_evidence(first) as split, open_evidence(src) as whole:
        assert split.kind == "raw"
        assert split.img.get_size() == whole.img.get_size()
        assert split.media_hashes() == whole.media_hashes()
        assert split.read_file("/BACKUP/CUSTLIST.7Z") == whole.read_file("/BACKUP/CUSTLIST.7Z")


def test_split_raw_reader_boundaries(tmp_path):
    from uea.core.evidence import SplitRawReader
    data = bytes(range(256)) * 4
    for n, i in enumerate(range(0, len(data), 300), 1):
        (tmp_path / f"x.{n:03d}").write_bytes(data[i:i + 300])
    from uea.core.hashing import split_raw_segments
    reader = SplitRawReader(split_raw_segments(tmp_path / "x.001"))
    try:
        assert reader.size == len(data)
        for offset, size in [(0, 10), (295, 10), (290, 620), (1000, 100), (0, 5000), (2000, 5)]:
            assert reader.read(offset, size) == data[offset:offset + size]
    finally:
        reader.close()


def test_only_first_segment_starts_a_split_set(tmp_path):
    from uea.core.hashing import split_raw_segments
    for n in (1, 2, 4):  # .003 missing: the set stops at .002
        (tmp_path / f"d.{n:03d}").write_bytes(b"x")
    assert split_raw_segments(tmp_path / "d.001") == [tmp_path / "d.001", tmp_path / "d.002"]
    assert split_raw_segments(tmp_path / "d.002") == [tmp_path / "d.002"]
    assert split_raw_segments(tmp_path / "d.dd") == [tmp_path / "d.dd"]


def test_raw_named_e01_opens_as_raw(samples, tmp_path):
    """A raw image renamed to .E01 has no EWF signature, so it is raw, not e01."""
    path = tmp_path / "Siezed_Evidence.E01"
    shutil.copy(samples["dir"] / "usb_stick.dd", path)
    assert detect_kind(path) == "raw"
    with open_evidence(path) as ev:
        assert ev.read_file("/README.TXT") == b"Bob's USB stick\r\n"
