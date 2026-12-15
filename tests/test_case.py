from datetime import datetime, timezone

import pytest

from uea.cli import main
from uea.core import runner
from uea.core.artifact import Artifact
from uea.core.case import Case, CaseError
from uea.core.runner import ParserInfo


def test_case_lifecycle(tmp_path, samples):
    case = Case.create(tmp_path / "CASE-001", "Test case", "Hamd", "2026-001")
    rec = case.add_evidence(samples["dir"] / "windows_c_drive", label="C: drive")
    assert rec.evidence_id == "EV001" and rec.kind == "folder" and len(rec.sha256) == 64
    results = case.run_parsers("EV001")
    fs = [r for r in results if r.parser.endswith("filesystem_timeline")][0]
    assert fs.status == "ok" and len(fs.artifacts) >= 6
    tl = case.db.timeline(source="windows", search="Prefetch")
    assert {a.source_path for a in tl} == {"/Windows/Prefetch/CMD.EXE-0BD30981.pf",
                                           "/Windows/Prefetch/7Z.EXE-A1B2C3D4.pf"}
    assert [a.timestamp for a in tl] == sorted(a.timestamp for a in tl)
    actions = [c["action"] for c in case.db.custody()]
    assert actions[:3] == ["Case created", "Evidence acquired", "Hashes recorded"]
    assert "Parsing finished" in actions
    case.close()
    with pytest.raises(CaseError):
        Case.create(tmp_path / "CASE-001", "dup", "Hamd")


def test_parser_crash_is_isolated(tmp_path, samples, monkeypatch):
    def broken(ev, eid):
        raise RuntimeError("boom")

    def good(ev, eid):
        return [Artifact(timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc), source="linux",
                         artifact_type="other", description="ok", evidence_id=eid)]

    monkeypatch.setattr("uea.core.case.discover_parsers", lambda: [
        ParserInfo("x.broken", "broken", broken), ParserInfo("x.good", "good", good)])
    case = Case.create(tmp_path / "c", "t", "Hamd")
    case.add_evidence(samples["dir"] / "macos_collection.zip")
    res = case.run_parsers("EV001")
    assert [r.status for r in res] == ["error", "ok"]
    assert "boom" in res[0].error
    assert case.db.count_artifacts() == 1
    runs = case.db.parser_runs()
    assert [r["status"] for r in runs] == ["error", "ok"]


def test_verify_detects_tampering(tmp_path):
    img = tmp_path / "copy.zip"
    import zipfile
    with zipfile.ZipFile(img, "w") as z:
        z.writestr("a.txt", "original")
    case = Case.create(tmp_path / "c", "t", "Hamd")
    case.add_evidence(img)
    assert case.verify_evidence("EV001").ok
    with zipfile.ZipFile(img, "a") as z:
        z.writestr("b.txt", "added later")
    assert not case.verify_evidence("EV001").ok
    assert case.db.custody()[-1]["action"].startswith("Integrity check FAILED")


def test_discovery_finds_filesystem_parser_and_skips_example():
    mods = [p.module for p in runner.discover_parsers()]
    assert "uea.parsers.filesystem_timeline" in mods
    assert not any("example" in m for m in mods)


def test_cli_end_to_end(tmp_path, samples, capsys):
    case = str(tmp_path / "CASE")
    assert main(["new-case", case, "--name", "CLI", "--examiner", "Hamd"]) == 0
    assert main(["add-evidence", case, str(samples["dir"] / "android_backup.ab")]) == 0
    assert main(["parse", case, "--all"]) == 0
    assert main(["timeline", case, "--search", "mmssms",
                 "--type", "file_system"]) == 0
    out = capsys.readouterr().out
    assert "/apps/com.android.providers.telephony" in out and "1 event(s) shown" in out
    csv_path = tmp_path / "t.csv"
    assert main(["export", case, "--format", "csv", "-o", str(csv_path)]) == 0
    assert csv_path.read_text().splitlines()[0].startswith("artifact_id,evidence_id,timestamp")
    assert main(["verify", case]) == 0
    assert main(["info", str(tmp_path / "missing")]) == 2


def test_entry_point_version(capsys):
    """python -m uea <command> goes to the core CLI, anything else to the GUI options."""
    import pytest

    import uea.__main__ as entry

    with pytest.raises(SystemExit):
        entry.main(["--version"])
    assert "uea" in capsys.readouterr().out


def test_entry_point_gui_default(monkeypatch):
    import uea.__main__ as entry
    import uea.gui.app

    called = {}
    monkeypatch.setattr(uea.gui.app, "run", lambda **kw: called.update(kw) or 0)
    assert entry.main([]) == 0
    assert called == {"case_path": None, "sample": False}
    assert entry.main(["--sample"]) == 0
    assert called == {"case_path": None, "sample": True}


def test_entry_point_cli_command(tmp_path):
    import uea.__main__ as entry

    case = tmp_path / "C1"
    assert entry.main(["new-case", str(case), "--name", "T", "--examiner", "H"]) == 0
    assert (case / "case.db").exists()
