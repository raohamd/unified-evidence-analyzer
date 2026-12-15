import hashlib

from uea.core.hashing import hash_evidence, hash_file, hash_folder, verify


def test_hash_file_matches_hashlib(tmp_path):
    data = b"evidence" * 300_000  # > 1 chunk
    f = tmp_path / "img.dd"
    f.write_bytes(data)
    h = hash_file(f)
    assert h["md5"] == hashlib.md5(data).hexdigest()
    assert h["sha1"] == hashlib.sha1(data).hexdigest()
    assert h["sha256"] == hashlib.sha256(data).hexdigest()


def test_progress_callback_reports_all_bytes(tmp_path):
    f = tmp_path / "x.bin"
    f.write_bytes(b"\0" * 2_500_000)
    seen = []
    hash_file(f, progress=seen.append)
    assert seen[-1] == 2_500_000


def test_folder_hash_detects_any_change(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "one.txt").write_text("1")
    (tmp_path / "two.txt").write_text("2")
    before = hash_folder(tmp_path)
    assert hash_folder(tmp_path) == before          # stable
    (tmp_path / "two.txt").write_text("changed")
    assert hash_folder(tmp_path) != before          # modified
    (tmp_path / "two.txt").write_text("2")
    assert hash_folder(tmp_path) == before
    (tmp_path / "two.txt").rename(tmp_path / "three.txt")
    assert hash_folder(tmp_path) != before          # renamed


def test_verify_passes_then_fails_after_tampering(tmp_path):
    f = tmp_path / "img.dd"
    f.write_bytes(b"original")
    recorded = hash_evidence(f)
    assert verify(f, recorded).ok
    f.write_bytes(b"tampered")
    res = verify(f, recorded)
    assert not res.ok
    assert set(res.mismatched) == {"md5", "sha1", "sha256"}
