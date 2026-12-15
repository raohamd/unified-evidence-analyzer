from datetime import datetime, timezone

from uea.core.artifact import Artifact
from uea.core.case_db import CaseDB
from uea.gui.filters import TimelineFilter
from uea.gui.sample_data import sample_artifacts
from uea.reporting.analysis import TACTIC_ORDER, kill_chain
from uea.reporting.audit import AuditLog
from uea.reporting.integrity import data_fingerprint, write_sidecar
from uea.reporting.intel import (
    EntityIndex,
    WorkHours,
    correlate,
    detect_anomalies,
    entities,
    extract_iocs,
    short_label,
    write_iocs_csv,
)


def _one(desc, **extra):
    return Artifact(timestamp=datetime(2024, 3, 4, 6, 0, tzinfo=timezone.utc), source="linux",
                    artifact_type="other", evidence_id="EV9", description=desc, extra=extra)


def test_entities_by_kind():
    found = {(k, v) for k, v, _ in entities(_one(
        "Visited https://evil.example.com/a.zip from 192.168.1.20 and mailed bob@corp.example.org "
        "about q1.tgz, hash d41d8cd98f00b204e9800998ecf8427e, call +92 300 1234567",
        serial="ABCD12345678"))}
    assert ("url", "https://evil.example.com/a.zip") in found
    assert ("ipv4", "192.168.1.20") in found
    assert ("email", "bob@corp.example.org") in found
    assert ("file", "q1.tgz") in found
    assert ("md5", "d41d8cd98f00b204e9800998ecf8427e") in found
    assert ("phone", "+923001234567") in found
    assert ("usb_serial", "ABCD12345678") in found
    assert ("domain", "corp.example.org") not in found   # part of the email, not separate
    assert not any(k == "ipv4" for k, v in found if v == "999.1.1.1")


def test_invalid_ip_ignored():
    assert not [k for k, _, _ in entities(_one("version 999.1.1.1")) if k == "ipv4"]


def test_iocs_from_sample():
    iocs = extract_iocs(sample_artifacts())
    by = {(i.kind, i.value): i for i in iocs}
    assert by[("phone", "+923000000000")].count == 4
    assert by[("usb_serial", "4C530001230517")].evidence_ids == {"EV001"}
    assert ("domain", "filedrop.example.net") in by
    assert ("domain", "usbsynchelper.app") not in by      # a file name, not a domain
    assert by[("file", "q1.tgz")].evidence_ids == {"EV002", "EV004"}


def test_correlation_links_devices():
    linked = correlate(sample_artifacts())
    values = {i.value for i in linked}
    assert "q1.tgz" in values and "jdoe" in values
    assert all(len(i.evidence_ids) > 1 or len(i.platforms) > 1 for i in linked)


def test_related_events():
    arts = sample_artifacts()
    idx = EntityIndex(arts)
    tar = next(a for a in arts if "tar czf" in a.description)
    related = idx.related(tar.artifact_id)
    descs = [a.description for a, _ in related]
    assert any("scp-received" in d for d in descs)          # the Mac side of the copy
    assert all(tar.artifact_id != a.artifact_id for a, _ in related)


def test_anomalies():
    arts = sample_artifacts()
    odd = detect_anomalies(arts, WorkHours(utc_offset_hours=5, weekend=(5, 6)))
    texts = [n for notes in odd.values() for n in notes]
    assert any(t.startswith("First use of USB device 4C530001230517") for t in texts)
    assert any(t.startswith("Log cleared") for t in texts)
    assert any(t.startswith("Weekend") for t in texts)      # 2 March 2024 was a Saturday
    # a Monday 11:00 PKT event is normal working time
    monday = _one("normal work")
    monday.timestamp = datetime(2024, 3, 4, 6, 0, tzinfo=timezone.utc)
    assert detect_anomalies([monday]) == {}
    night = _one("night work")
    night.timestamp = datetime(2024, 3, 4, 20, 0, tzinfo=timezone.utc)   # 01:00 PKT
    assert short_label(detect_anomalies([night])[night.artifact_id][0]) == "Off-hours"


def test_anomalies_filter():
    arts = sample_artifacts()
    odd = detect_anomalies(arts)
    got = TimelineFilter(anomalies_only=True).apply(arts, anomalous_ids=odd.keys())
    assert {a.artifact_id for a in got} == set(odd)
    ev = TimelineFilter(evidence_ids={"EV003"}).apply(arts)
    assert ev and all(a.evidence_id == "EV003" for a in ev)


def test_kill_chain_order():
    chain = kill_chain(sample_artifacts())
    assert [s.first_seen for s in chain] == sorted(s.first_seen for s in chain)
    tactics = [s.tactic for s in chain]
    assert "Exfiltration" in tactics and "Defense Evasion" in tactics
    assert all(t in TACTIC_ORDER for t in tactics)


def test_fingerprint_and_sidecar(tmp_path):
    arts = sample_artifacts()
    ev = [{"evidence_id": "EV1", "sha256": "AB"}]
    fp = data_fingerprint(arts, ev)
    assert fp == data_fingerprint(list(reversed(arts)), ev)     # order does not matter
    arts[0].description += " (edited)"
    assert fp != data_fingerprint(arts, ev)                     # any edit changes it
    f = tmp_path / "r.html"
    f.write_text("x")
    side = write_sidecar(f, "abc")
    assert side.read_text() == "abc  r.html\n"


def test_ioc_csv(tmp_path):
    sha = write_iocs_csv(extract_iocs(sample_artifacts()), tmp_path / "iocs.csv")
    text = (tmp_path / "iocs.csv").read_text(encoding="utf-8-sig")
    assert text.startswith("type,value,occurrences")
    assert "4C530001230517" in text
    assert (tmp_path / "iocs.csv.sha256").read_text().startswith(sha)


def test_audit_log():
    db = CaseDB(":memory:")
    log = AuditLog(db)
    log.log("Case opened", "x.db", "Ali")
    log.log("Bookmark added", "USB event", "Ali")
    assert [e["action"] for e in log.entries()] == ["Case opened", "Bookmark added"]
    db.close()
