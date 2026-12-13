"""Android SMS and MMS messages (owner: Hafsah).

Source file: ``mmssms.db``, usually at
    /data/data/com.android.providers.telephony/databases/mmssms.db
    /data/user_de/0/com.android.providers.telephony/databases/mmssms.db   (Android 7+)

Tables used:
    sms                 one artifact per text message
    pdu + addr + part   one artifact per MMS (picture/group message)

``sms.date`` is Unix milliseconds; ``pdu.date`` is Unix *seconds*. Both converted to UTC.
"""

from __future__ import annotations

import logging
from pathlib import Path

from uea.core.artifact import Artifact, ArtifactType, SourcePlatform
from uea.parsers.browser_android_macos._common import (
    has_tables,
    is_sqlite,
    open_sqlite_copy,
    parse_named_sqlite,
    sha256_file,
    shorten,
    table_columns,
    unix_ms_to_utc,
    unix_s_to_utc,
)

log = logging.getLogger(__name__)

FILENAMES = ["mmssms.db"]

# sms.type
_SMS_TYPES = {1: "received", 2: "sent", 3: "draft", 4: "outbox", 5: "failed", 6: "queued"}
# pdu.msg_box
_MMS_BOXES = {1: "received", 2: "sent", 3: "draft", 4: "outbox", 5: "failed"}
# addr.type (PduHeaders)
_ADDR_FROM, _ADDR_TO, _ADDR_CC, _ADDR_BCC = 137, 151, 130, 129


def parse(evidence, evidence_id: str) -> list[Artifact]:
    """Find every ``mmssms.db`` in the evidence and return its messages."""
    return parse_named_sqlite(evidence, evidence_id, FILENAMES, parse_mmssms_db, log)


def parse_mmssms_db(path: str | Path, evidence_id: str,
                    source_path: str | None = None) -> list[Artifact]:
    path = Path(path)
    if not is_sqlite(path):
        return []
    base = dict(
        source=SourcePlatform.ANDROID,
        artifact_type=ArtifactType.SMS,
        evidence_id=evidence_id,
        source_path=source_path or str(path),
        source_hash=sha256_file(path),
        parser=__name__,
    )
    out: list[Artifact] = []
    with open_sqlite_copy(path) as conn:
        if has_tables(conn, ["sms"]):
            out.extend(_sms(conn, base))
        if has_tables(conn, ["pdu"]):
            out.extend(_mms(conn, base))
    out.sort(key=lambda a: a.timestamp)
    return out


def _sms(conn, base: dict) -> list[Artifact]:
    cols = table_columns(conn, "sms")
    wanted = ["_id", "thread_id", "address", "person", "date", "date_sent", "read", "seen",
              "status", "type", "subject", "body", "service_center", "locked"]
    select = ", ".join(c if c in cols else f"NULL AS {c}" for c in wanted)
    out = []
    for r in conn.execute(f"SELECT {select} FROM sms"):
        ts = unix_ms_to_utc(r["date"])
        if ts is None:
            continue
        direction = _SMS_TYPES.get(r["type"], str(r["type"]))
        arrow = "from" if direction == "received" else "to"
        sent = unix_ms_to_utc(r["date_sent"])
        out.append(Artifact(
            timestamp=ts,
            description=f"SMS {direction} {arrow} {r['address'] or 'unknown'}: "
                        f"{shorten(r['body'], 80)}",
            timestamp_desc="Received" if direction == "received" else "Sent",
            extra={
                "message_kind": "sms",
                "message_id": r["_id"],
                "thread_id": r["thread_id"],
                "address": r["address"],
                "direction": direction,
                "body": r["body"],
                "subject": r["subject"],
                "date_sent": sent.isoformat() if sent else None,
                "read": _bool(r["read"]),
                "seen": _bool(r["seen"]),
                "status": r["status"],
                "service_center": r["service_center"],
                "locked": _bool(r["locked"]),
            },
            **base,
        ))
    return out


def _mms(conn, base: dict) -> list[Artifact]:
    # addresses per message
    addrs: dict[int, dict[str, list[str]]] = {}
    if has_tables(conn, ["addr"]):
        for r in conn.execute("SELECT msg_id, address, type FROM addr"):
            role = {_ADDR_FROM: "from", _ADDR_TO: "to", _ADDR_CC: "cc", _ADDR_BCC: "bcc"}.get(
                r["type"])
            if role and r["address"] and r["address"] != "insert-address-token":
                addrs.setdefault(r["msg_id"], {}).setdefault(role, []).append(r["address"])

    # text and attachments per message
    texts: dict[int, list[str]] = {}
    attachments: dict[int, list[dict]] = {}
    if has_tables(conn, ["part"]):
        pcols = table_columns(conn, "part")
        name_col = "cl" if "cl" in pcols else "NULL"
        data_col = "_data" if "_data" in pcols else "NULL"
        for r in conn.execute(
            f"SELECT mid, ct, text, {name_col} AS name, {data_col} AS data FROM part"
        ):
            if r["ct"] == "text/plain" and r["text"]:
                texts.setdefault(r["mid"], []).append(r["text"])
            elif r["ct"] and r["ct"] != "application/smil":
                attachments.setdefault(r["mid"], []).append(
                    {"content_type": r["ct"], "name": r["name"], "path": r["data"]})

    pcols = table_columns(conn, "pdu")
    wanted = ["_id", "thread_id", "date", "date_sent", "msg_box", "read", "sub", "m_type"]
    select = ", ".join(c if c in pcols else f"NULL AS {c}" for c in wanted)
    out = []
    for r in conn.execute(f"SELECT {select} FROM pdu"):
        ts = unix_s_to_utc(r["date"])
        if ts is None:
            continue
        mid = r["_id"]
        direction = _MMS_BOXES.get(r["msg_box"], str(r["msg_box"]))
        a = addrs.get(mid, {})
        other = a.get("from") if direction == "received" else a.get("to")
        body = "\n".join(texts.get(mid, []))
        att = attachments.get(mid, [])
        summary = shorten(body, 60) or f"{len(att)} attachment(s)"
        sent = unix_s_to_utc(r["date_sent"])
        out.append(Artifact(
            timestamp=ts,
            description=f"MMS {direction} {'from' if direction == 'received' else 'to'} "
                        f"{', '.join(other or ['unknown'])}: {summary}",
            timestamp_desc="Received" if direction == "received" else "Sent",
            extra={
                "message_kind": "mms",
                "message_id": mid,
                "thread_id": r["thread_id"],
                "direction": direction,
                "from": a.get("from", []),
                "to": a.get("to", []),
                "cc": a.get("cc", []),
                "subject": r["sub"],
                "body": body,
                "attachments": att,
                "date_sent": sent.isoformat() if sent else None,
                "read": _bool(r["read"]),
            },
            **base,
        ))
    return out


def _bool(v):
    return None if v is None else bool(v)
