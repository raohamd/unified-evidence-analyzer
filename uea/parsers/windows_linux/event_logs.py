"""Windows event log (.evtx) parser (owner: Ahmed).

Reads ``C:\\Windows\\System32\\winevt\\Logs\\*.evtx`` with python-evtx and keeps the events
that matter most on a timeline: logons and logoffs, failed logons, account changes,
service and scheduled-task installs, log clearing, process creation, PowerShell script
blocks and RDP connections. Everything else is skipped to keep the timeline readable.
Routine logons by SYSTEM, service and computer accounts are skipped too.
"""

from __future__ import annotations

import logging
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.core.evidence import Evidence
from uea.core.hashing import hash_bytes

NAME = "Windows Event Logs (EVTX)"
log = logging.getLogger(__name__)

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

LOGON_TYPES = {
    2: "Interactive", 3: "Network", 4: "Batch", 5: "Service", 7: "Unlock",
    8: "NetworkCleartext", 9: "NewCredentials", 10: "RemoteInteractive (RDP)",
    11: "CachedInteractive", 12: "CachedRemoteInteractive", 13: "CachedUnlock",
}
_NOISE_USERS = {"system", "local service", "network service", "anonymous logon", "-", ""}

# (channel, event id) -> description template; fields come from EventData/UserData.
EVENTS: dict[tuple[str, int], str] = {
    ("security", 4624): "Logon type {LogonTypeName} by {TargetDomainName}\\{TargetUserName}"
                        " from {IpAddress}",
    ("security", 4625): "Failed logon type {LogonTypeName} for {TargetDomainName}\\"
                        "{TargetUserName} from {IpAddress}",
    ("security", 4634): "Logoff of {TargetDomainName}\\{TargetUserName}",
    ("security", 4647): "User-initiated logoff of {TargetDomainName}\\{TargetUserName}",
    ("security", 4648): "Logon with explicit credentials as {TargetDomainName}\\"
                        "{TargetUserName} by {SubjectUserName} to {TargetServerName}",
    ("security", 4672): "Admin privileges assigned to {SubjectDomainName}\\{SubjectUserName}",
    ("security", 4688): "Process created: {NewProcessName} by {SubjectUserName}",
    ("security", 4697): "Service installed: {ServiceName} ({ServiceFileName})",
    ("security", 4698): "Scheduled task created: {TaskName} by {SubjectUserName}",
    ("security", 4720): "User account created: {TargetUserName} by {SubjectUserName}",
    ("security", 4722): "User account enabled: {TargetUserName} by {SubjectUserName}",
    ("security", 4724): "Password reset for {TargetUserName} by {SubjectUserName}",
    ("security", 4726): "User account deleted: {TargetUserName} by {SubjectUserName}",
    ("security", 4732): "{MemberName} added to group {TargetUserName} by {SubjectUserName}",
    ("security", 4740): "User account locked out: {TargetUserName}",
    ("security", 4776): "Credential validation for {TargetUserName} from {Workstation}",
    ("security", 1102): "Security log cleared by {SubjectUserName}",
    ("system", 7045): "Service installed: {ServiceName} ({ImagePath})",
    ("system", 104): "Event log cleared: {Channel} by {SubjectUserName}",
    ("system", 6005): "Event log service started (system boot)",
    ("system", 6006): "Event log service stopped (shutdown)",
    ("system", 1074): "Shutdown/restart requested by {param7} ({param1})",
    ("microsoft-windows-powershell/operational", 4104):
        "PowerShell script block: {ScriptBlockText}",
    ("windows powershell", 400): "PowerShell engine started",
    ("microsoft-windows-taskscheduler/operational", 106): "Scheduled task registered: {TaskName}"
                                                          " by {UserContext}",
    ("microsoft-windows-taskscheduler/operational", 200): "Scheduled task action ran: {TaskName}"
                                                          " ({ActionName})",
    ("microsoft-windows-terminalservices-remoteconnectionmanager/operational", 1149):
        "RDP authentication succeeded for {Param2}\\{Param1} from {Param3}",
    ("microsoft-windows-terminalservices-localsessionmanager/operational", 21):
        "RDP session logon: {User} from {Address}",
    ("microsoft-windows-terminalservices-localsessionmanager/operational", 24):
        "RDP session disconnected: {User} from {Address}",
    ("microsoft-windows-terminalservices-localsessionmanager/operational", 25):
        "RDP session reconnected: {User} from {Address}",
    ("microsoft-windows-windows defender/operational", 1116): "Defender detected {Threat Name}"
                                                              " in {Path}",
}
MAX_TEXT = 500


class _Fields(dict):
    def __missing__(self, key):
        return "-"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _event_fields(root: ET.Element) -> dict[str, str]:
    """Named fields from EventData (``<Data Name=..>``) or UserData (child elements)."""
    fields: dict[str, str] = {}
    data = root.find(f"{_NS}EventData")
    if data is not None:
        for i, d in enumerate(data):
            name = d.get("Name") or f"param{i + 1}"
            fields[name] = (d.text or "").strip()
    user = root.find(f"{_NS}UserData")
    if user is not None:
        for container in user:
            for child in container:
                fields[_local(child.tag)] = (child.text or "").strip()
    return fields


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    value = value.strip().replace("Z", "+00:00")
    if "." in value:  # python-evtx can give 7 fractional digits
        head, _, tail = value.partition(".")
        frac = "".join(c for c in tail if c.isdigit())
        zone = tail[len(frac):] or "+00:00"
        value = f"{head}.{frac[:6]}{zone}"
    try:
        ts = datetime.fromisoformat(value)
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def artifact_from_xml(xml: str, evidence_id: str, source_path: str | None = None,
                      source_hash: str | None = None) -> Artifact | None:
    """Turn one event's XML into an Artifact, or None if it is not an event we keep."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    system = root.find(f"{_NS}System")
    if system is None:
        return None
    try:
        event_id = int((system.findtext(f"{_NS}EventID") or "").strip())
    except ValueError:
        return None
    channel = (system.findtext(f"{_NS}Channel") or "").strip()
    template = EVENTS.get((channel.lower(), event_id))
    if template is None:
        return None
    created = system.find(f"{_NS}TimeCreated")
    ts = _parse_time(created.get("SystemTime") if created is not None else None)
    if ts is None:
        return None

    fields = _event_fields(root)
    user = (fields.get("TargetUserName") or fields.get("SubjectUserName") or fields.get("User")
            or fields.get("Param1"))
    if event_id in (4624, 4634, 4672) and channel.lower() == "security":
        name = (user or "").lower()
        if name in _NOISE_USERS or name.endswith("$") or name.startswith(("dwm-", "umfd-")):
            return None
    if "LogonType" in fields:
        try:
            lt = int(fields["LogonType"])
            fields["LogonTypeName"] = f"{lt} {LOGON_TYPES.get(lt, '')}".strip()
        except ValueError:
            fields["LogonTypeName"] = fields["LogonType"]
    description = re.sub(r" from -?$", "", template.format_map(_Fields(fields)))
    if len(description) > MAX_TEXT:
        description = description[:MAX_TEXT] + "..."

    extra = {
        "event_id": event_id,
        "channel": channel,
        "provider": (system.find(f"{_NS}Provider").get("Name")
                     if system.find(f"{_NS}Provider") is not None else None),
        "computer": system.findtext(f"{_NS}Computer"),
        "record_id": system.findtext(f"{_NS}EventRecordID"),
        "data": {k: (v[:2000] if v else v) for k, v in fields.items()},
    }
    return Artifact(
        timestamp=ts,
        source=SourcePlatform.WINDOWS,
        artifact_type=ArtifactType.EVENT_LOG,
        description=description,
        evidence_id=evidence_id,
        source_path=source_path,
        source_hash=source_hash,
        timestamp_desc="Event Logged",
        user=user if user and user != "-" else None,
        extra=extra,
    )


def _wanted_file(name: str) -> bool:
    n = name.lower()
    return n in {"security.evtx", "system.evtx", "windows powershell.evtx"} or any(
        key in n for key in ("powershell%4operational", "taskscheduler%4operational",
                             "terminalservices-", "windows defender%4operational"))


def header_ok(header) -> bool:
    """Sanity-check an EVTX file header.

    python-evtx's ``FileHeader.verify()`` only accepts format version 3.1, but Windows 10
    and 11 write 3.2, so it called every modern log damaged. Here we check the same things
    (magic, major version 3, 4 KiB header, CRC32 of the first 0x78 bytes) and accept
    minor version 1 or 2.
    """
    try:
        return bool(header.check_magic()
                    and header.major_version() == 3
                    and header.minor_version() in (1, 2)
                    and header.header_chunk_size() == 0x1000
                    and header.checksum() == header.calculate_checksum())
    except Exception:  # noqa: BLE001 - a header too short to read is damaged
        return False


def evtx_files(evidence: Evidence) -> list:
    """Event logs to read: the useful ones in winevt/Logs, plus any .evtx file elsewhere
    (for example a folder of exported logs), whatever its name."""
    out = []
    for entry in evidence.find("*.evtx"):
        if "/winevt/logs/" in entry.path.lower() and not _wanted_file(entry.name):
            continue
        out.append(entry)
    return out


def parse(evidence: Evidence, evidence_id: str) -> list[Artifact]:
    try:
        from Evtx.Evtx import Evtx
    except ImportError as e:  # pragma: no cover - depends on install
        raise RuntimeError("python-evtx is not installed: pip install python-evtx") from e

    artifacts: list[Artifact] = []
    for entry in evtx_files(evidence):
        bad = 0
        try:
            data = evidence.read_file(entry.path)
            if not data.startswith(b"ElfFile\0"):
                log.warning("EVTX parser: %s is not an event log (no ElfFile header)", entry.path)
                continue
            digest = hash_bytes(data)
            with evidence.temp_copy(entry.path) as real, Evtx(str(real)) as evtx_log:
                if not header_ok(evtx_log.get_file_header()):
                    log.warning("EVTX parser: %s has a damaged header, reading what is left",
                                entry.path)
                for record in evtx_log.records():
                    try:
                        art = artifact_from_xml(record.xml(), evidence_id, entry.path, digest)
                    except Exception:  # noqa: BLE001 - one damaged record must not stop the file
                        bad += 1
                        continue
                    if art is not None:
                        artifacts.append(art)
        except Exception as exc:  # noqa: BLE001 - damaged or truncated log file: skip the rest
            log.warning("EVTX parser: could not read %s: %s", entry.path, exc)
        if bad:
            log.warning("EVTX parser: skipped %d damaged records in %s", bad, entry.path)
    artifacts.sort(key=lambda a: a.timestamp)
    return artifacts
