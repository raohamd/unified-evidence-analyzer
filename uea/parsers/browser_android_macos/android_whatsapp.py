"""WhatsApp messages on Android (owner: Hafsah).

Source file: ``msgstore.db`` (unencrypted), from
    /data/data/com.whatsapp/databases/msgstore.db

Encrypted backups (``msgstore.db.crypt14`` / ``.crypt15`` on the SD card) cannot be read
without the key file, so they are skipped. Supports both schemas:

    new (2022+)  ``message`` + ``chat`` + ``jid``
    legacy       ``messages`` (key_remote_jid, key_from_me, data, ...)

Timestamps are Unix milliseconds, converted to UTC.

Note: ``ArtifactType`` has no instant-messaging value yet, so messages use
``ArtifactType.OTHER`` with ``extra["message_kind"] == "whatsapp"``. If the team adds an
``INSTANT_MESSAGE`` type, change ``_TYPE`` below.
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
)

log = logging.getLogger(__name__)

FILENAMES = ["msgstore.db"]
_TYPE = ArtifactType.INSTANT_MESSAGE

# message_type (new) / media_wa_type (legacy)
_MEDIA = {0: "text", 1: "image", 2: "audio", 3: "video", 4: "contact", 5: "location",
          7: "system", 8: "call", 9: "document", 13: "gif", 15: "deleted", 16: "live_location",
          20: "sticker"}


def parse(evidence, evidence_id: str) -> list[Artifact]:
    """Find every ``msgstore.db`` in the evidence and return its messages."""
    return parse_named_sqlite(evidence, evidence_id, FILENAMES, parse_msgstore_db, log)


def parse_msgstore_db(path: str | Path, evidence_id: str,
                      source_path: str | None = None) -> list[Artifact]:
    path = Path(path)
    if not is_sqlite(path):
        return []
    with open_sqlite_copy(path) as conn:
        if has_tables(conn, ["message", "chat", "jid"]):
            rows = _new_schema(conn)
        elif has_tables(conn, ["messages"]):
            rows = _legacy_schema(conn)
        else:
            return []

    base = dict(
        source=SourcePlatform.ANDROID,
        artifact_type=_TYPE,
        evidence_id=evidence_id,
        source_path=source_path or str(path),
        source_hash=sha256_file(path),
        parser=__name__,
    )
    out = []
    for m in rows:
        ts = unix_ms_to_utc(m["timestamp"])
        if ts is None:
            continue
        try:
            media_code = int(m["media_type"] or 0)  # legacy schema stores it as TEXT
        except (TypeError, ValueError):
            media_code = -1
        kind = _MEDIA.get(media_code, f"type_{m['media_type']}")
        chat = m["chat_jid"] or "unknown"
        is_group = chat.endswith("@g.us")
        chat_label = m["chat_subject"] or chat.split("@")[0]
        if m["from_me"]:
            direction, who = "sent", f"to {chat_label}"
        else:
            sender = (m["sender_jid"] or chat).split("@")[0]
            direction = "received"
            who = f"from {sender}" + (f" in {chat_label}" if is_group else "")
        text = m["text"] or (f"[{kind}]" if kind != "text" else "")
        out.append(Artifact(
            timestamp=ts,
            description=f"WhatsApp {direction} {who}: {shorten(text, 80)}",
            timestamp_desc="Sent" if m["from_me"] else "Received",
            extra={
                "message_kind": "whatsapp",
                "message_id": m["key_id"],
                "chat_jid": m["chat_jid"],
                "chat_subject": m["chat_subject"],
                "group_chat": is_group,
                "sender_jid": m["sender_jid"] if not m["from_me"] else None,
                "direction": direction,
                "text": m["text"],
                "media_type": kind,
                "media_name": m["media_name"],
                "starred": bool(m["starred"]) if m["starred"] is not None else None,
            },
            **base,
        ))
    out.sort(key=lambda a: a.timestamp)
    return out


def _sel(cols: set[str], table: str, name: str, alias: str) -> str:
    return f"{table}.{name} AS {alias}" if name in cols else f"NULL AS {alias}"


def _new_schema(conn) -> list:
    mc = table_columns(conn, "message")
    media_join = ""
    media_name = "NULL AS media_name"
    if has_tables(conn, ["message_media"]):
        media_join = "LEFT JOIN message_media mm ON mm.message_row_id = m._id"
        media_name = "mm.media_name AS media_name"
    text_col = "text_data" if "text_data" in mc else "data"
    return conn.execute(
        f"""
        SELECT m.key_id, m.from_me, m.timestamp, m.{text_col} AS text,
               {_sel(mc, 'm', 'message_type', 'media_type')},
               {_sel(mc, 'm', 'starred', 'starred')},
               cj.raw_string AS chat_jid, c.subject AS chat_subject,
               sj.raw_string AS sender_jid, {media_name}
        FROM message m
        LEFT JOIN chat c ON m.chat_row_id = c._id
        LEFT JOIN jid cj ON c.jid_row_id = cj._id
        LEFT JOIN jid sj ON m.sender_jid_row_id = sj._id
        {media_join}
        WHERE m.timestamp > 0
        """
    ).fetchall()


def _legacy_schema(conn) -> list:
    mc = table_columns(conn, "messages")
    subject = "NULL AS chat_subject"
    join = ""
    if has_tables(conn, ["chat_list"]) and "subject" in table_columns(conn, "chat_list"):
        join = "LEFT JOIN chat_list cl ON cl.key_remote_jid = messages.key_remote_jid"
        subject = "cl.subject AS chat_subject"
    return conn.execute(
        f"""
        SELECT messages.key_id, messages.key_from_me AS from_me, messages.timestamp,
               messages.data AS text,
               {_sel(mc, 'messages', 'media_wa_type', 'media_type')},
               {_sel(mc, 'messages', 'starred', 'starred')},
               {_sel(mc, 'messages', 'media_name', 'media_name')},
               messages.key_remote_jid AS chat_jid,
               {_sel(mc, 'messages', 'remote_resource', 'sender_jid')},
               {subject}
        FROM messages {join}
        WHERE messages.key_remote_jid != '-1' AND messages.timestamp > 0
        """
    ).fetchall()
