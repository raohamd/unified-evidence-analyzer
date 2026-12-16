"""Regression tests for the 7 bugs found by the end-to-end simulation (15 Dec 2026)."""

import binascii
import struct
import zipfile

import pytest

from uea.cli import main
from uea.core.case import Case, DuplicateEvidenceError
from uea.core.evidence import open_evidence
from uea.reporting.report import verify_evidence


def _case_with_folder(tmp_path, samples):
    case = Case.create(tmp_path / "CASE", "Sim", "Hamd", "SIM-1")
    case.add_evidence(samples["dir"] / "windows_c_drive", label="C: drive")
    return case


# 1. report said folder evidence was "not available"
def test_report_reverifies_folder_evidence(tmp_path, samples):
    case = _case_with_folder(tmp_path, samples)
    ev = [dict(path=e.path, sha256=e.sha256) for e in case.db.list_evidence()]
    verify_evidence(ev)
    assert ev[0]["verify"] == "verified"
    assert ev[0]["verify_hash"] == case.db.get_evidence("EV001").sha256

    other = [{"path": "", "sha256": None}, {"path": str(tmp_path / "gone"), "sha256": "ab"}]
    verify_evidence(other)
    assert [e["verify"] for e in other] == ["missing", "missing"]


def test_report_flags_changed_folder(tmp_path):
    folder = tmp_path / "triage"
    folder.mkdir()
    (folder / "a.txt").write_text("original")
    case = Case.create(tmp_path / "c", "t", "Hamd")
    rec = case.add_evidence(folder)
    (folder / "a.txt").write_text("changed")
    ev = [dict(path=rec.path, sha256=rec.sha256)]
    verify_evidence(ev)
    assert ev[0]["verify"] == "mismatch"


# 2. false "damaged header" on Windows 10/11 event logs (format 3.2)
def _evtx_header(minor=2, major=3, good_crc=True) -> bytes:
    h = bytearray(0x1000)
    h[0:8] = b"ElfFile\0"
    struct.pack_into("<IHHH", h, 0x20, 0x80, minor, major, 0x1000)
    crc = binascii.crc32(bytes(h[:0x78])) & 0xFFFFFFFF
    struct.pack_into("<I", h, 0x7C, crc if good_crc else crc ^ 1)
    return bytes(h)


def test_evtx_header_accepts_windows_11_format():
    FileHeader = pytest.importorskip("Evtx.Evtx").FileHeader
    from uea.parsers.windows_linux.event_logs import header_ok

    def check(**kw):
        return header_ok(FileHeader(_evtx_header(**kw), 0))

    assert check(minor=1) and check(minor=2)
    assert not FileHeader(_evtx_header(minor=2), 0).verify()  # the library's own check
    assert not check(good_crc=False)
    assert not check(major=4)


# 3. CLI had no report command
def test_cli_report_command(tmp_path, samples, capsys):
    pytest.importorskip("jinja2")
    case = _case_with_folder(tmp_path, samples)
    case.run_parsers("EV001")
    case.close()
    out = tmp_path / "out" / "case.html"
    assert main(["report", str(tmp_path / "CASE"), "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert "Report written" in text and "not re-verified" not in text
    html = out.read_text(encoding="utf-8")
    assert "file not available on this workstation" not in html
    assert (tmp_path / "out" / "case.html.sha256").exists()
    with Case.open(tmp_path / "CASE") as c:
        assert c.db.custody()[-1]["action"] == "Report written (HTML)"

    assert main(["report", str(tmp_path / "CASE"), "-o", str(tmp_path / "x.txt")]) == 2


def test_cli_report_docx(tmp_path, samples):
    pytest.importorskip("docx")
    _case_with_folder(tmp_path, samples).close()
    out = tmp_path / "case.docx"
    assert main(["report", str(tmp_path / "CASE"), "-o", str(out), "--no-verify"]) == 0
    assert out.stat().st_size > 0


# 4. the same evidence could be added twice
def test_duplicate_evidence_refused(tmp_path, samples, capsys):
    case = _case_with_folder(tmp_path, samples)
    with pytest.raises(DuplicateEvidenceError, match="EV001"):
        case.add_evidence(samples["dir"] / "windows_c_drive")
    assert [e.evidence_id for e in case.db.list_evidence()] == ["EV001"]
    rec = case.add_evidence(samples["dir"] / "windows_c_drive", allow_duplicate=True)
    assert rec.evidence_id == "EV002"
    assert case.db.custody()[-1]["action"] == "Duplicate evidence added"
    case.close()

    path = str(samples["dir"] / "windows_c_drive")
    assert main(["add-evidence", str(tmp_path / "CASE"), path]) == 2
    assert "duplicate" in capsys.readouterr().err
    assert main(["add-evidence", str(tmp_path / "CASE"), path, "--allow-duplicate"]) == 0


# 5. bad --from date crashed; unknown --source silently gave 0 rows
@pytest.mark.parametrize("args", [["--from", "not-a-date"], ["--to", "31/12/2026"],
                                  ["--source", "nonsense"], ["--type", "nonsense"]])
def test_bad_filters_are_clean_errors(tmp_path, samples, capsys, args):
    _case_with_folder(tmp_path, samples).close()
    with pytest.raises(SystemExit) as e:
        main(["timeline", str(tmp_path / "CASE"), *args])
    assert e.value.code == 2
    err = capsys.readouterr().err
    assert "Traceback" not in err and "error:" in err and ("invalid" in err or "ISO format" in err)


def test_unknown_evidence_id_is_an_error(tmp_path, samples, capsys):
    _case_with_folder(tmp_path, samples).close()
    assert main(["timeline", str(tmp_path / "CASE"), "--evidence", "EV009"]) == 2
    assert "no evidence EV009" in capsys.readouterr().err


def test_dates_with_zone_still_work(tmp_path, samples, capsys):
    _case_with_folder(tmp_path, samples).close()
    assert main(["timeline", str(tmp_path / "CASE"), "--from", "2026-11-01T00:00+05:00",
                 "--to", "2026-12-31"]) == 0


# 6. timeline cut at 50 rows without saying so
def test_timeline_says_when_rows_are_cut(tmp_path, samples, capsys):
    case = _case_with_folder(tmp_path, samples)
    case.run_parsers("EV001")
    total = case.db.count_artifacts()
    case.close()
    assert total > 3
    assert main(["timeline", str(tmp_path / "CASE"), "--limit", "3"]) == 0
    out = capsys.readouterr().out
    assert f"3 of {total} event(s) shown" in out and "--limit 0" in out
    assert main(["timeline", str(tmp_path / "CASE"), "--limit", "0"]) == 0
    out = capsys.readouterr().out
    assert f"{total} event(s) shown" in out and " of " not in out.splitlines()[-1]


# 7. the macOS sample gave no macOS artifacts
def test_macos_sample_gives_macos_artifacts(samples):
    from uea.parsers.browser_android_macos import macos_plist

    with open_evidence(samples["dir"] / "macos_collection.zip", "EV001") as ev:
        arts = macos_plist.parse(ev, "EV001")
    kinds = {a.extra["plist_kind"] for a in arts}
    assert kinds == {"user_account", "wifi", "bluetooth", "persistence"}
    assert all(a.source.value == "macos" for a in arts)
    assert any("CoffeeShop_Free" in a.description for a in arts)


def test_macos_sample_zip_is_valid(samples):
    with zipfile.ZipFile(samples["dir"] / "macos_collection.zip") as z:
        assert "Users/carol/Desktop/notes.txt" in z.namelist()
